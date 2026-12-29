//! ransomware_defense.rs — Privacy-preserving, metadata-only File Operation
//! Lifecycle, Identity (`dev`, `ino`), Canary Decoy, and Ransomware Defense Engine.
//!
//! Goes far beyond static ransomware extensions or bare op counters:
//! 1. **File Identity Tracking `(dev, ino)`** — tracks files by kernel device &
//!    inode metadata (ZERO file content reads; strict privacy invariant).
//! 2. **File Operation Lifecycle Correlation** — detects multi-stage encryption
//!    lifecycles (`Write/Truncate -> Rename`, `Create -> Rename -> Unlink`,
//!    `Setattr -> Truncate/Unlink`) across >= 3 distinct files.
//! 3. **Extension-Agnostic Uniform Rename & Truncate Anomaly** — catches zero-day
//!    ransomware appending *any* new uniform suffix across >= 5 files, or rapid
//!    truncate bursts, even when the suffix is unknown.
//! 4. **Mass File Modification & Multi-Directory Sweep** — tracks velocity and
//!    cross-directory fan-out per anchored writer `(pid, starttime)`.
//! 5. **Backup & Snapshot Destruction (`T1490`)** — detects both CLI recovery
//!    wipes (`zfs destroy`, `lvremove`, `btrfs`, `restic`, `borg`) and direct
//!    deletion/truncation of backup archives/snapshots.
//! 6. **Optional Canary / Decoy File Detection** — matches operator-registered
//!    decoy files by `(dev, ino)` or path without ever reading file contents.

use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::fs::MetadataExt;

use serde::Serialize;

use crate::detect::{ProcessInfo, Severity};

const MAX_ACTORS: usize = 1024;
const MAX_FILES_PER_ACTOR: usize = 256;
const MAX_CANARIES: usize = 256;
const WINDOW_NS: u64 = 60_000_000_000;
const MAX_OPS_PER_ACTOR: usize = 256;

const KNOWN_RANSOM_EXTENSIONS: &[&str] = &[
    ".locked",
    ".enc",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".crypto",
    ".lockbit",
    ".akira",
    ".blackcat",
    ".alphv",
    ".rhysida",
    ".medusa",
    ".play",
    ".clop",
    ".conti",
    ".royal",
    ".bianlian",
];

const RANSOM_NOTE_TOKENS: &[&str] = &[
    "readme_for_decrypt",
    "how_to_decrypt",
    "how_to_restore",
    "recover_files",
    "restore_my_files",
    "decrypt_instructions",
    "ransom_note",
    "your_files_are_encrypted",
];

const BACKUP_PATH_MARKERS: &[&str] = &[
    "/var/backups/",
    "/backup/",
    "/backups/",
    "/.snapshots/",
    "/var/lib/snapshots/",
];

const BACKUP_FILE_SUFFIXES: &[&str] = &[
    ".bak", ".sql.gz", ".sql.zst", ".dump", ".tar.gz", ".tar.zst", ".qcow2", ".vmdk",
];

/// Kernel file identity `(dev, ino)` — metadata-only, zero content access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// Normalized file operation stage for lifecycle correlation.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOpStage {
    Create,
    Write,
    Truncate,
    Rename,
    Unlink,
    Setattr,
}

/// One optional operator-registered canary (decoy) file.
#[derive(Debug, Clone)]
struct CanaryEntry {
    label: String,
    path_lower: Option<String>,
    file_id: Option<FileId>,
}

/// Structured, metadata-only ransomware & destructive-impact assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RansomwareAssessment {
    pub indicator: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub confidence_score: u8,
    pub actor_pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_starttime: Option<u64>,
    pub ops_in_window: usize,
    pub distinct_files: usize,
    pub distinct_dirs: usize,
    pub lifecycle_chains: usize,
    pub truncate_ops: usize,
    pub ransom_ext_hits: usize,
    pub ransom_note_hit: bool,
    pub canary_hit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uniform_rename_suffix: Option<String>,
    pub summary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TrackedFileKey {
    Inode(FileId),
    Path(String),
}

#[derive(Debug, Clone)]
struct FileLifecycle {
    stages: Vec<FileOpStage>,
    last_ts_ns: u64,
}

impl FileLifecycle {
    fn record(&mut self, stage: FileOpStage, ts_ns: u64) {
        self.last_ts_ns = ts_ns;
        if self.stages.last().copied() != Some(stage) && self.stages.len() < 8 {
            self.stages.push(stage);
        }
    }

    /// True if this single file underwent a classic encryption/destruction
    /// lifecycle (e.g., `Write/Truncate -> Rename`, `Create -> Rename`,
    /// `Write/Truncate -> Unlink`, or `Setattr -> Truncate/Unlink`).
    fn is_encryption_or_wipe_chain(&self) -> bool {
        let has = |s: FileOpStage| self.stages.contains(&s);
        (has(FileOpStage::Write) && (has(FileOpStage::Rename) || has(FileOpStage::Unlink)))
            || (has(FileOpStage::Truncate)
                && (has(FileOpStage::Rename) || has(FileOpStage::Unlink)))
            || (has(FileOpStage::Create) && has(FileOpStage::Rename) && has(FileOpStage::Unlink))
            || (has(FileOpStage::Setattr)
                && (has(FileOpStage::Truncate) || has(FileOpStage::Unlink)))
    }
}

#[derive(Debug, Clone)]
struct FileOpEvent {
    ts_ns: u64,
    stage: FileOpStage,
    file_key: TrackedFileKey,
    dir: String,
    is_ransom_ext: bool,
    is_backup_target: bool,
    rename_suffix: Option<String>,
}

#[derive(Debug, Default)]
struct ActorFileState {
    ops: VecDeque<FileOpEvent>,
    files: HashMap<TrackedFileKey, FileLifecycle>,
    // R22-T2-02: O(1) incremental window counters eliminate O(N) per-event
    // HashSet/HashMap allocations and scans on the global (0, None) bucket.
    file_op_counts: HashMap<TrackedFileKey, usize>,
    dir_op_counts: HashMap<String, usize>,
    rename_suffix_counts: HashMap<String, usize>,
    truncate_ops: usize,
    ransom_ext_hits: usize,
    backup_wipe_hits: usize,
    lifecycle_chains: usize,
    last_seen_ns: u64,
    alert_cooldowns: HashMap<&'static str, u64>,
}

impl ActorFileState {
    fn push_op(&mut self, ev: FileOpEvent) {
        *self.file_op_counts.entry(ev.file_key.clone()).or_insert(0) += 1;
        *self.dir_op_counts.entry(ev.dir.clone()).or_insert(0) += 1;
        if let Some(ref suf) = ev.rename_suffix {
            *self.rename_suffix_counts.entry(suf.clone()).or_insert(0) += 1;
        }
        if matches!(ev.stage, FileOpStage::Truncate) {
            self.truncate_ops += 1;
        }
        if ev.is_ransom_ext {
            self.ransom_ext_hits += 1;
        }
        if ev.is_backup_target {
            self.backup_wipe_hits += 1;
        }
        self.ops.push_back(ev);
    }

    fn pop_front_op(&mut self) {
        if let Some(ev) = self.ops.pop_front() {
            if let Some(c) = self.file_op_counts.get_mut(&ev.file_key) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.file_op_counts.remove(&ev.file_key);
                }
            }
            if let Some(c) = self.dir_op_counts.get_mut(&ev.dir) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.dir_op_counts.remove(&ev.dir);
                }
            }
            if let Some(ref suf) = ev.rename_suffix {
                if let Some(c) = self.rename_suffix_counts.get_mut(suf) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.rename_suffix_counts.remove(suf);
                    }
                }
            }
            if matches!(ev.stage, FileOpStage::Truncate) {
                self.truncate_ops = self.truncate_ops.saturating_sub(1);
            }
            if ev.is_ransom_ext {
                self.ransom_ext_hits = self.ransom_ext_hits.saturating_sub(1);
            }
            if ev.is_backup_target {
                self.backup_wipe_hits = self.backup_wipe_hits.saturating_sub(1);
            }
        }
    }

    fn dominant_rename_suffix(&self, has_corroboration: bool) -> Option<String> {
        self.rename_suffix_counts
            .iter()
            .filter(|(s, c)| {
                if matches!(s.as_str(), ".tmp" | ".part") {
                    has_corroboration && **c >= 12
                } else {
                    **c >= 5
                }
            })
            .max_by_key(|(_, c)| **c)
            .map(|(s, _)| s.clone())
    }
}

const ALERT_COOLDOWN_NS: u64 = 30_000_000_000;

/// Bounded per-actor File Operation Lifecycle, Identity & Canary Defense Engine.
#[derive(Debug, Default)]
pub struct RansomwareGuard {
    actors: HashMap<(u32, Option<u64>), ActorFileState>,
    canaries: Vec<CanaryEntry>,
}

impl RansomwareGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reclaim per-PID file-activity state on process exit.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        // R22-T2-07: Do not unconditionally wipe unanchored (pid, None) on an anchored exit.
        match starttime {
            Some(st) => {
                self.actors.remove(&(pid, Some(st)));
            }
            None => {
                self.actors.retain(|(p, _), _| *p != pid);
            }
        }
    }

    /// Register an optional decoy/canary file by filesystem path.
    /// Uses `std::fs::symlink_metadata` ONLY to capture `(dev, ino)` — never
    /// opens or reads file contents.
    pub fn register_canary_path(&mut self, path: &str, label: impl Into<String>) {
        if self.canaries.len() >= MAX_CANARIES || path.is_empty() {
            return;
        }
        // W8-M60: Convert userspace glibc `st_dev` to kernel `kdev_t` so canary
        // matching aligns with BPF-stamped `dev` on real block devices (major != 0).
        let file_id = std::fs::symlink_metadata(path).ok().map(|m| FileId {
            dev: crate::guard::to_kernel_dev(m.dev()),
            ino: m.ino(),
        });
        let canon = crate::detect::canonicalize_lexical_path(path);
        self.canaries.push(CanaryEntry {
            label: label.into(),
            path_lower: Some(canon.to_ascii_lowercase()),
            file_id,
        });
    }

    /// Register an optional decoy/canary file directly by kernel `(dev, ino)`.
    #[allow(dead_code)]
    pub fn register_canary_inode(&mut self, dev: u64, ino: u64, label: impl Into<String>) {
        if self.canaries.len() >= MAX_CANARIES {
            return;
        }
        self.canaries.push(CanaryEntry {
            label: label.into(),
            path_lower: None,
            file_id: Some(FileId { dev, ino }),
        });
    }

    /// Check whether a kernel `(dev, ino)` or path matches any registered
    /// canary decoy file (metadata-only, zero content reads).
    pub fn match_canary(&self, file_id: Option<FileId>, path: Option<&str>) -> Option<&str> {
        if self.canaries.is_empty() {
            return None;
        }
        let path_l = path.map(|p| crate::detect::canonicalize_lexical_path(p).to_ascii_lowercase());
        for c in &self.canaries {
            if let (Some(fid), Some(cfid)) = (file_id, c.file_id) {
                if fid == cfid {
                    return Some(&c.label);
                }
            }
            if let (Some(ref pl), Some(ref cpl)) = (&path_l, &c.path_lower) {
                if pl == cpl {
                    return Some(&c.label);
                }
            }
        }
        None
    }

    /// Observe a file operation with full `(dev, ino)` identity and lifecycle
    /// stage, returning a [`RansomwareAssessment`] when any behavioral,
    /// lifecycle, canary, backup-wipe, or sweep indicator triggers.
    pub fn observe_file_lifecycle(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        stage: FileOpStage,
        path: &str,
        file_id: Option<FileId>,
        ts_ns: u64,
    ) -> Option<RansomwareAssessment> {
        // Resolve (dev, ino) via metadata-only stat if not supplied by kernel
        // (never opens or reads file contents).
        let resolved_id = file_id.or_else(|| {
            if path.starts_with('/') {
                std::fs::symlink_metadata(path).ok().map(|m| FileId {
                    dev: crate::guard::to_kernel_dev(m.dev()),
                    ino: m.ino(),
                })
            } else {
                None
            }
        });

        // 1. High-signal Canary Decoy check (instant Critical alert).
        if self
            .match_canary(resolved_id, if path.is_empty() { None } else { Some(path) })
            .is_some()
        {
            return Some(RansomwareAssessment {
                indicator: "canary_file_tampered",
                mitre_technique: "T1486",
                severity: Severity::Critical,
                confidence_score: 99,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window: 1,
                distinct_files: 1,
                distinct_dirs: 1,
                lifecycle_chains: 0,
                truncate_ops: usize::from(matches!(stage, FileOpStage::Truncate)),
                ransom_ext_hits: 0,
                ransom_note_hit: false,
                canary_hit: true,
                uniform_rename_suffix: None,
                summary:
                    "operator-configured canary decoy file was touched or modified by a process",
            });
        }

        if path.is_empty() && resolved_id.is_none() {
            return None;
        }

        let path_l = crate::detect::canonicalize_lexical_path(path).to_ascii_lowercase();
        let leaf = path_l.rsplit('/').next().unwrap_or(path_l.as_str());
        let dir = path_l
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_else(|| ".".to_string());

        let is_note = !leaf.is_empty() && RANSOM_NOTE_TOKENS.iter().any(|t| leaf.contains(t));
        let is_ext = !leaf.is_empty() && KNOWN_RANSOM_EXTENSIONS.iter().any(|e| leaf.ends_with(e));
        let is_backup_target = matches!(stage, FileOpStage::Unlink | FileOpStage::Truncate)
            && (BACKUP_PATH_MARKERS.iter().any(|m| path_l.contains(m))
                || BACKUP_FILE_SUFFIXES.iter().any(|s| leaf.ends_with(s)));

        let rename_suffix = if matches!(stage, FileOpStage::Rename) {
            extract_trailing_extension(leaf)
        } else {
            None
        };

        let file_key = match resolved_id {
            Some(fid) => TrackedFileKey::Inode(fid),
            None => TrackedFileKey::Path(path_l.clone()),
        };

        let actor_key = (pid, starttime);
        if !self.actors.contains_key(&actor_key) && self.actors.len() >= MAX_ACTORS {
            self.evict_stale(ts_ns);
        }

        let state = self.actors.entry(actor_key).or_default();
        state.last_seen_ns = state.last_seen_ns.max(ts_ns);

        if ts_ns > 0 {
            while let Some(front) = state.ops.front() {
                if front.ts_ns > 0 && ts_ns.saturating_sub(front.ts_ns) > WINDOW_NS {
                    state.pop_front_op();
                } else {
                    break;
                }
            }
            let mut expired_chains = 0usize;
            state.files.retain(|_, lc| {
                let keep = lc.last_ts_ns == 0 || ts_ns.saturating_sub(lc.last_ts_ns) <= WINDOW_NS;
                if !keep && lc.is_encryption_or_wipe_chain() {
                    expired_chains += 1;
                }
                keep
            });
            state.lifecycle_chains = state.lifecycle_chains.saturating_sub(expired_chains);
        }

        let ops_cap = if pid == 0 {
            MAX_OPS_PER_ACTOR * 16
        } else {
            MAX_OPS_PER_ACTOR
        };
        if state.ops.len() >= ops_cap {
            state.pop_front_op();
        }
        state.push_op(FileOpEvent {
            ts_ns,
            stage,
            file_key: file_key.clone(),
            dir,
            is_ransom_ext: is_ext,
            is_backup_target,
            rename_suffix,
        });

        // WARDEN-V6-20: Use a 4x larger cap for the host-wide `(0, None)` bucket
        // and LRU-evict the oldest file entry when full so churn cannot blind tracking.
        let files_cap = if pid == 0 {
            MAX_FILES_PER_ACTOR * 4
        } else {
            MAX_FILES_PER_ACTOR
        };
        // R20-T1-04: Protect high-signal encryption/wipe lifecycles from being
        // evicted by benign file churn in the same actor or `(0, None)` bucket.
        if state.files.len() >= files_cap && !state.files.contains_key(&file_key) {
            if let Some(oldest_k) = state
                .files
                .iter()
                .min_by_key(|(_, lc)| (lc.is_encryption_or_wipe_chain(), lc.last_ts_ns))
                .map(|(k, _)| k.clone())
            {
                if let Some(removed) = state.files.remove(&oldest_k) {
                    if removed.is_encryption_or_wipe_chain() {
                        state.lifecycle_chains = state.lifecycle_chains.saturating_sub(1);
                    }
                }
            }
        }
        let lc = state
            .files
            .entry(file_key)
            .or_insert_with(|| FileLifecycle {
                stages: Vec::new(),
                last_ts_ns: ts_ns,
            });
        let was_chain = lc.is_encryption_or_wipe_chain();
        lc.record(stage, ts_ns);
        if !was_chain && lc.is_encryption_or_wipe_chain() {
            state.lifecycle_chains += 1;
        }

        let ops_in_window = state.ops.len();
        let distinct_files = state.file_op_counts.len();
        let distinct_dirs = state.dir_op_counts.len();
        let lifecycle_chains = state.lifecycle_chains;
        let truncate_ops = state.truncate_ops;
        let ransom_ext_hits = state.ransom_ext_hits;
        let backup_wipe_hits = state.backup_wipe_hits;
        let has_corroboration = lifecycle_chains >= 1 || truncate_ops >= 3 || distinct_dirs >= 3;
        let uniform_suffix = state.dominant_rename_suffix(has_corroboration);

        // WARDEN-V6-20: Skip indicators currently in cooldown before selecting a
        // winner so an already-alerted upper indicator cannot shadow a distinct
        // un-cooled lower indicator during the 60s window.
        let ready = |ind: &'static str| -> bool {
            !state
                .alert_cooldowns
                .get(ind)
                .is_some_and(|&prev| ts_ns > 0 && ts_ns.saturating_sub(prev) < ALERT_COOLDOWN_NS)
        };

        let candidate = if is_note && ready("ransom_note_dropped") {
            Some(RansomwareAssessment {
                indicator: "ransom_note_dropped",
                mitre_technique: "T1486",
                severity: Severity::Critical,
                confidence_score: 96,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: true,
                canary_hit: false,
                uniform_rename_suffix: uniform_suffix,
                summary: "known ransomware decryption note filename created on disk",
            })
        } else if backup_wipe_hits >= 3 && ready("backup_artifact_destruction") {
            Some(RansomwareAssessment {
                indicator: "backup_artifact_destruction",
                mitre_technique: "T1490",
                severity: Severity::Critical,
                confidence_score: 94,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: uniform_suffix,
                summary:
                    "process deleted or truncated multiple backup archives or snapshot artifacts",
            })
        } else if lifecycle_chains >= 3 && ready("file_encryption_lifecycle_chain") {
            Some(RansomwareAssessment {
                indicator: "file_encryption_lifecycle_chain",
                mitre_technique: "T1486",
                severity: Severity::Critical,
                confidence_score: 93,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: uniform_suffix,
                summary: "process executed multi-stage write/truncate->rename/unlink encryption lifecycles across multiple files",
            })
        } else if ransom_ext_hits >= 5 && ready("mass_ransomware_extension_encryption") {
            Some(RansomwareAssessment {
                indicator: "mass_ransomware_extension_encryption",
                mitre_technique: "T1486",
                severity: Severity::Critical,
                confidence_score: 95,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: uniform_suffix,
                summary:
                    "rapid file modifications producing known ransomware ciphertext extensions",
            })
        } else if let Some(suf) = uniform_suffix
            .as_ref()
            .filter(|_| ready("abnormal_uniform_rename_burst"))
        {
            Some(RansomwareAssessment {
                indicator: "abnormal_uniform_rename_burst",
                mitre_technique: "T1486",
                severity: Severity::High,
                confidence_score: 88,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: Some(suf.clone()),
                summary:
                    "process rapidly renamed multiple distinct files to a single uniform suffix",
            })
        } else if truncate_ops >= 6 && distinct_files >= 5 && ready("abnormal_truncate_burst") {
            Some(RansomwareAssessment {
                indicator: "abnormal_truncate_burst",
                mitre_technique: "T1485",
                severity: Severity::High,
                confidence_score: 86,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: None,
                summary: "process rapidly truncated multiple distinct files within 60 seconds",
            })
        } else if ops_in_window >= 15
            && distinct_dirs >= 4
            && ready("cross_directory_destructive_sweep")
        {
            Some(RansomwareAssessment {
                indicator: "cross_directory_destructive_sweep",
                mitre_technique: "T1486",
                severity: Severity::High,
                confidence_score: 85,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: None,
                summary:
                    "high-velocity destructive file operations sweeping across multiple directories",
            })
        } else if distinct_files >= 25 && ready("mass_file_modification") {
            Some(RansomwareAssessment {
                indicator: "mass_file_modification",
                mitre_technique: "T1486",
                severity: Severity::High,
                confidence_score: 82,
                actor_pid: pid,
                actor_starttime: starttime,
                ops_in_window,
                distinct_files,
                distinct_dirs,
                lifecycle_chains,
                truncate_ops,
                ransom_ext_hits,
                ransom_note_hit: false,
                canary_hit: false,
                uniform_rename_suffix: None,
                summary:
                    "single writer process modified an anomalous number of distinct files in 60s",
            })
        } else {
            None
        };

        if let Some(a) = candidate {
            if let Some(&prev) = state.alert_cooldowns.get(a.indicator) {
                if ts_ns > 0 && ts_ns.saturating_sub(prev) < ALERT_COOLDOWN_NS {
                    return None;
                }
            }
            if state.alert_cooldowns.len() < 16 || state.alert_cooldowns.contains_key(a.indicator) {
                state.alert_cooldowns.insert(a.indicator, ts_ns);
            }
            return Some(a);
        }

        // WRD-28: Cross-PID fork-per-file aggregation — if an attacker spawns a fresh
        // PID per file to evade per-PID thresholds, mirror high-signal destructive or
        // encryption-like mutations into the host-wide aggregate bucket `(0, None)`.
        // W8-M59: Include FileOpStage::Write in host-wide cross-PID aggregation.
        if pid != 0
            && (is_ext
                || is_backup_target
                || matches!(
                    stage,
                    FileOpStage::Write
                        | FileOpStage::Rename
                        | FileOpStage::Truncate
                        | FileOpStage::Unlink
                ))
        {
            if let Some(mut agg) =
                self.observe_file_lifecycle(0, None, stage, path, resolved_id, ts_ns)
            {
                agg.actor_pid = pid;
                agg.actor_starttime = starttime;
                return Some(agg);
            }
        }

        None
    }

    /// Convenience wrapper for callers that only have a path (defaults to Rename).
    #[allow(dead_code)]
    pub fn observe_file_op(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        path: &str,
        ts_ns: u64,
    ) -> Option<RansomwareAssessment> {
        self.observe_file_lifecycle(pid, starttime, FileOpStage::Rename, path, None, ts_ns)
    }

    fn evict_stale(&mut self, now_ns: u64) {
        // W8-M59: Exempt the cross-PID aggregate bucket `(0, None)` from eviction.
        if now_ns > 0 {
            self.actors.retain(|k, s| {
                *k == (0, None)
                    || (s.last_seen_ns > 0
                        && now_ns.saturating_sub(s.last_seen_ns) <= WINDOW_NS * 2)
            });
        }
        if self.actors.len() >= MAX_ACTORS {
            // Prefer evicting benign actors without multi-stage lifecycle chains
            // or backup wipe hits before evicting active suspicious writers.
            if let Some(oldest) = self
                .actors
                .iter()
                .filter(|(k, _)| **k != (0, None))
                .min_by_key(|(_, s)| {
                    let suspicious = s.files.values().any(|lc| lc.is_encryption_or_wipe_chain())
                        || s.ops.iter().any(|o| o.is_backup_target);
                    (suspicious, s.last_seen_ns)
                })
                .map(|(k, _)| *k)
            {
                self.actors.remove(&oldest);
            }
        }
    }
}

fn extract_trailing_extension(leaf: &str) -> Option<String> {
    let (_, ext) = leaf.rsplit_once('.')?;
    // W8-M59: Allow longer ransomware suffixes (up to 32 chars) and only skip
    // genuine transient editor/compiler scratch suffixes.
    if ext.is_empty() || ext.len() > 32 {
        return None;
    }
    if matches!(ext, "swp" | "o" | "d") {
        return None;
    }
    Some(format!(".{ext}"))
}

/// Detect backup / snapshot / recovery inhibition commands (MITRE `T1490`)
/// frequently executed right before ransomware encryption starts.
pub fn analyze_recovery_inhibition(proc: &ProcessInfo) -> Option<RansomwareAssessment> {
    // R20-T1-07: Normalize whitespace (tabs/repeated spaces) and cover reordered
    // recursive-force `rm` flag variants (`rm -fr`, `rm -r -f`, `rm --recursive --force`).
    let cmd_l = proc
        .cmdline
        .as_deref()?
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // R33-T2-04: Parse rm short-flag clusters (e.g. `-rfv`, `-frv`) and cover
    // snapshot backup paths (`/.snapshots`, `/var/lib/snapshots`) in T1490 detection.
    let is_rm_wipe = {
        // R35-T2-02: Strip shell quotes/separators so `sh -c "rm -rf /var/backups"` is matched.
        let toks: Vec<&str> = cmd_l
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c: char| matches!(c, '\'' | '"' | ';' | '(' | ')' | '&' | '|'))
            })
            .filter(|t| !t.is_empty())
            .collect();
        let has_rm = toks.iter().any(|t| *t == "rm" || t.ends_with("/rm"));
        if has_rm {
            let mut has_r = false;
            let mut has_f = false;
            for t in &toks {
                if *t == "--recursive" {
                    has_r = true;
                } else if *t == "--force" {
                    has_f = true;
                } else if t.starts_with('-') && !t.starts_with("--") && t.len() > 1 {
                    let flags = &t[1..];
                    if flags.contains('r') {
                        has_r = true;
                    }
                    if flags.contains('f') {
                        has_f = true;
                    }
                }
            }
            has_r && has_f
        } else {
            false
        }
    };
    // R41-T2-06: Canonicalize path-like command-line tokens so non-canonical paths
    // like `/var//backups` or `/var/lib/../backups` cannot evade backup-wipe detection.
    let targets_backup = cmd_l.contains("/var/backups")
        || cmd_l.contains("/backup")
        || cmd_l.contains("/.snapshots")
        || cmd_l.contains("/var/lib/snapshots")
        || cmd_l.split_whitespace().any(|tok| {
            let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | ';' | ','));
            if !clean.contains('/') {
                return false;
            }
            let canon = crate::detect::canonicalize_lexical_path(clean);
            canon.contains("/var/backups")
                || canon.contains("/backup")
                || canon.contains("/.snapshots")
                || canon.contains("/var/lib/snapshots")
        });
    let hit = (cmd_l.contains("zfs ") && cmd_l.contains("destroy"))
        || (cmd_l.contains("btrfs ") && cmd_l.contains("subvolume") && cmd_l.contains("delete"))
        || cmd_l.contains("lvremove ")
        || (cmd_l.contains("restic ") && cmd_l.contains("forget") && cmd_l.contains("--prune"))
        || (cmd_l.contains("borg ") && cmd_l.contains("delete"))
        || ((is_rm_wipe || cmd_l.contains("shred ")) && targets_backup);

    if !hit {
        return None;
    }

    Some(RansomwareAssessment {
        indicator: "inhibit_system_recovery_backup_wipe",
        mitre_technique: "T1490",
        severity: Severity::Critical,
        confidence_score: 91,
        actor_pid: proc.pid,
        actor_starttime: proc.starttime,
        ops_in_window: 0,
        distinct_files: 0,
        distinct_dirs: 0,
        lifecycle_chains: 0,
        truncate_ops: 0,
        ransom_ext_hits: 0,
        ransom_note_hit: false,
        canary_hit: false,
        uniform_rename_suffix: None,
        summary: "backup, snapshot, or LVM/ZFS/Btrfs recovery volume destruction command detected",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_extension_agnostic_encryption_lifecycle_by_inode() {
        let mut guard = RansomwareGuard::new();
        let mut hit = None;
        // Zero-day ransomware: Write -> Rename to unknown suffix `.z9x` on 3 distinct inodes!
        for i in 1..=3u64 {
            let fid = FileId {
                dev: 8,
                ino: 1000 + i,
            };
            let _ = guard.observe_file_lifecycle(
                77,
                Some(500),
                FileOpStage::Write,
                &format!("/srv/docs/report{i}.pdf"),
                Some(fid),
                i * 1_000_000_000,
            );
            let res = guard.observe_file_lifecycle(
                77,
                Some(500),
                FileOpStage::Rename,
                &format!("/srv/docs/report{i}.pdf.z9x"),
                Some(fid),
                i * 1_000_000_000 + 500,
            );
            if res.is_some() {
                hit = res;
            }
        }
        let a = hit.expect("3 Write->Rename inode lifecycles must fire without known extension");
        assert_eq!(a.indicator, "file_encryption_lifecycle_chain");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.actor_starttime, Some(500));
        assert!(a.lifecycle_chains >= 3);
    }

    #[test]
    fn detects_canary_decoy_by_inode_without_reading_contents() {
        let mut guard = RansomwareGuard::new();
        guard.register_canary_inode(2049, 999_888, "finance-canary");

        let hit = guard
            .observe_file_lifecycle(
                88,
                Some(600),
                FileOpStage::Write,
                "/srv/finance/.warden_canary_decoy",
                Some(FileId {
                    dev: 2049,
                    ino: 999_888,
                }),
                2_000_000_000,
            )
            .expect("touching registered canary inode must immediately trigger Critical alert");
        assert_eq!(hit.indicator, "canary_file_tampered");
        assert!(hit.canary_hit);
        assert_eq!(hit.confidence_score, 99);
    }

    #[test]
    fn detects_uniform_unknown_rename_suffix_and_backup_deletion() {
        let mut guard = RansomwareGuard::new();
        let mut hit = None;
        for i in 1..=5u64 {
            let res = guard.observe_file_lifecycle(
                44,
                Some(123),
                FileOpStage::Rename,
                &format!("/data/d{i}/f{i}.0dayx"),
                Some(FileId {
                    dev: 8,
                    ino: 500 + i,
                }),
                i * 1_000_000_000,
            );
            if res.is_some() {
                hit = res;
            }
        }
        let a = hit.expect("5 renames to uniform unknown suffix must flag");
        assert_eq!(a.indicator, "abnormal_uniform_rename_burst");
        assert_eq!(a.uniform_rename_suffix.as_deref(), Some(".0dayx"));

        let mut b_hit = None;
        for i in 1..=3u64 {
            let res = guard.observe_file_lifecycle(
                45,
                Some(124),
                FileOpStage::Unlink,
                &format!("/var/backups/db_{i}.sql.gz"),
                Some(FileId {
                    dev: 8,
                    ino: 900 + i,
                }),
                i * 1_000_000_000,
            );
            if res.is_some() {
                b_hit = res;
            }
        }
        let b = b_hit.expect("deleting 3 backup archives must trigger T1490");
        assert_eq!(b.indicator, "backup_artifact_destruction");
        assert_eq!(b.mitre_technique, "T1490");
    }

    #[test]
    fn detects_inhibit_system_recovery_commands() {
        let p = ProcessInfo {
            pid: 55,
            ppid: 1,
            uid: 0,
            comm: "zfs".to_string(),
            exe: Some("/usr/sbin/zfs".to_string()),
            cmdline: Some("zfs destroy -r tank/backups@daily".to_string()),
            cgroup: None,
            starttime: Some(9),
        };
        let a = analyze_recovery_inhibition(&p).expect("zfs destroy must trigger T1490");
        assert_eq!(a.mitre_technique, "T1490");
        assert_eq!(a.severity, Severity::Critical);
    }
}

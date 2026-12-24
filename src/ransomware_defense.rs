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
    last_seen_ns: u64,
    alert_cooldowns: HashMap<&'static str, u64>,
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
        match starttime {
            Some(st) => {
                self.actors.remove(&(pid, Some(st)));
                self.actors.remove(&(pid, None));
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
        self.canaries.push(CanaryEntry {
            label: label.into(),
            path_lower: Some(path.to_ascii_lowercase()),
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
        let path_l = path.map(str::to_ascii_lowercase);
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

        let path_l = path.to_ascii_lowercase();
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
                    state.ops.pop_front();
                } else {
                    break;
                }
            }
            state.files.retain(|_, lc| {
                lc.last_ts_ns == 0 || ts_ns.saturating_sub(lc.last_ts_ns) <= WINDOW_NS
            });
        }

        let ops_cap = if pid == 0 {
            MAX_OPS_PER_ACTOR * 16
        } else {
            MAX_OPS_PER_ACTOR
        };
        if state.ops.len() >= ops_cap {
            state.ops.pop_front();
        }
        state.ops.push_back(FileOpEvent {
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
        if state.files.len() >= files_cap && !state.files.contains_key(&file_key) {
            if let Some(oldest_k) = state
                .files
                .iter()
                .min_by_key(|(_, lc)| lc.last_ts_ns)
                .map(|(k, _)| k.clone())
            {
                state.files.remove(&oldest_k);
            }
        }
        state
            .files
            .entry(file_key)
            .or_insert_with(|| FileLifecycle {
                stages: Vec::new(),
                last_ts_ns: ts_ns,
            })
            .record(stage, ts_ns);

        let ops_in_window = state.ops.len();
        let distinct_files = state
            .ops
            .iter()
            .map(|o| &o.file_key)
            .collect::<HashSet<&TrackedFileKey>>()
            .len();
        let distinct_dirs = state
            .ops
            .iter()
            .map(|o| o.dir.as_str())
            .collect::<HashSet<&str>>()
            .len();
        let lifecycle_chains = state
            .files
            .values()
            .filter(|lc| lc.is_encryption_or_wipe_chain())
            .count();
        let truncate_ops = state
            .ops
            .iter()
            .filter(|o| matches!(o.stage, FileOpStage::Truncate))
            .count();
        let ransom_ext_hits = state.ops.iter().filter(|o| o.is_ransom_ext).count();
        let backup_wipe_hits = state.ops.iter().filter(|o| o.is_backup_target).count();
        let uniform_suffix = dominant_rename_suffix(&state.ops);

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
    if matches!(ext, "tmp" | "swp" | "part" | "o" | "d") {
        return None;
    }
    Some(format!(".{ext}"))
}

fn dominant_rename_suffix(ops: &VecDeque<FileOpEvent>) -> Option<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for o in ops {
        if let Some(ref s) = o.rename_suffix {
            *counts.entry(s.as_str()).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter(|(_, c)| *c >= 5)
        .max_by_key(|(_, c)| *c)
        .map(|(s, _)| s.to_string())
}

/// Detect backup / snapshot / recovery inhibition commands (MITRE `T1490`)
/// frequently executed right before ransomware encryption starts.
pub fn analyze_recovery_inhibition(proc: &ProcessInfo) -> Option<RansomwareAssessment> {
    let cmd_l = proc.cmdline.as_deref()?.to_ascii_lowercase();
    let hit = (cmd_l.contains("zfs ") && cmd_l.contains("destroy"))
        || (cmd_l.contains("btrfs ") && cmd_l.contains("subvolume") && cmd_l.contains("delete"))
        || cmd_l.contains("lvremove ")
        || (cmd_l.contains("restic ") && cmd_l.contains("forget") && cmd_l.contains("--prune"))
        || (cmd_l.contains("borg ") && cmd_l.contains("delete"))
        || ((cmd_l.contains("rm -rf ") || cmd_l.contains("shred "))
            && (cmd_l.contains("/var/backups") || cmd_l.contains("/backup")));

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

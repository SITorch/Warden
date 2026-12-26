#![allow(dead_code)]
//! coverage_upgrade.rs — Deep coverage upgrades closing the "weak coverage"
//! items identified in Section 8 & Section 15 of the Warden production audit:
//!
//! 1. **Post-Create `io_uring` Behavioral Guard (`IoUringBehavioralGuard`)**:
//!    tracks active `io_uring` ring holders across `(pid, starttime)` and
//!    escalates on ring-spawning bursts, staging/fileless ring holders, or
//!    post-ring external network/RWX activity while keeping verified runtimes
//!    noise-free.
//! 2. **Adaptive Behavioral Ransomware Engine (`RansomwareBehaviorEngine`)**:
//!    detects extensionless in-place encryption (multi-directory fan-out +
//!    high-entropy writes + random unknown suffixes + canary file touch) with
//!    verified-exe baseline relaxation for legitimate backup/DB tools.
//! 3. **Deep QUIC Initial Packet Metadata Parser (`parse_quic_deep`)**:
//!    RFC 9000/9369 varint length decoding, Retry token detection, GREASE /
//!    unknown version detection, and explicit `QuicParseConfidence`.
//! 4. **Unified Credential & Permission Abuse Correlator (`CredentialAbuseTracker`)**:
//!    correlates SUID/SGID `chmod`, `setcap` / `security.capability`, `chown root`
//!    on staging paths, and `NoNewPrivs` confinement contradictions.
//! 5. **Host Firewall & XDP/Egress Coexistence + Scope Contract (`EnforcementScopeReport`)**:
//!    explicit per-host reporting of covered cgroups, XDP interfaces, active
//!    coexisting firewall stacks (`iptables`/`nftables`/`cilium`), and honest
//!    non-host-wide egress boundary.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::detect::Severity;

// ============================================================================
// 1. DEEP IO_URING POST-CREATE BEHAVIORAL GUARD
// ============================================================================

const MAX_IOURING_HOLDERS: usize = 2048;
const IOURING_BURST_WINDOW_NS: u64 = 10_000_000_000; // 10s
const IOURING_HOLDER_TTL_NS: u64 = 1_800_000_000_000; // 30m idle TTL
const IOURING_BURST_THRESHOLD: usize = 4;

/// W8-L11: Per-holder cap on `ring_timestamps_ns` to prevent unbounded growth.
pub const MAX_IOURING_RING_TIMESTAMPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IoUringHolderState {
    pub pid: u32,
    pub starttime: u64,
    pub exe: Option<String>,
    pub ring_timestamps_ns: VecDeque<u64>,
    pub total_rings: u64,
    pub post_ring_rwx: bool,
    pub post_ring_ext_connect: bool,
    pub last_activity_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IoUringEscalation {
    pub mitre: &'static str,
    pub severity: Severity,
    pub reason: &'static str,
    pub total_rings: u64,
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct IoUringBehavioralGuard {
    holders: HashMap<(u32, u64), IoUringHolderState>,
    order: VecDeque<(u32, u64)>,
    /// W8-M53: Telemetry counter of holders evicted at capacity.
    pub evicted_holders: u64,
}

impl IoUringBehavioralGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// W8-M53: Clean up exited processes on `Kind::ProcExit` so short-lived
    /// child ring creators cannot permanently occupy or evict live parent holders.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        if let Some(st) = starttime {
            self.holders.remove(&(pid, st));
            self.order.retain(|k| *k != (pid, st));
        } else {
            self.holders.retain(|&(p, _), _| p != pid);
            self.order.retain(|&(p, _)| p != pid);
        }
    }

    /// W8-M53: Prune idle/stale holders past `IOURING_HOLDER_TTL_NS`.
    pub fn prune_stale(&mut self, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
        self.holders.retain(|_, st| {
            st.last_activity_ns == 0
                || now_ns.saturating_sub(st.last_activity_ns) <= IOURING_HOLDER_TTL_NS
        });
        let holders = &self.holders;
        self.order.retain(|k| holders.contains_key(k));
    }

    /// Record an `io_uring_create` event for `(pid, starttime)`. Escalates on
    /// ring-spawning bursts or staging/deleted executables.
    pub fn record_ring_create(
        &mut self,
        pid: u32,
        starttime: u64,
        exe: Option<&str>,
        ts_ns: u64,
    ) -> Option<IoUringEscalation> {
        let key = (pid, starttime);
        if !self.holders.contains_key(&key) {
            if self.holders.len() >= MAX_IOURING_HOLDERS {
                self.prune_stale(ts_ns);
            }
            while self.holders.len() >= MAX_IOURING_HOLDERS {
                // Prefer evicting idle holders without post-ring RWX/C2 activity first.
                let idle_pos = self.order.iter().position(|k| {
                    self.holders
                        .get(k)
                        .is_none_or(|st| !st.post_ring_rwx && !st.post_ring_ext_connect)
                });
                let old = match idle_pos {
                    Some(pos) => self.order.remove(pos),
                    None => self.order.pop_front(),
                };
                if let Some(old_k) = old {
                    if self.holders.remove(&old_k).is_some() {
                        self.evicted_holders = self.evicted_holders.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
            self.order.push_back(key);
            self.holders.insert(
                key,
                IoUringHolderState {
                    pid,
                    starttime,
                    exe: exe.map(str::to_string),
                    ring_timestamps_ns: VecDeque::new(),
                    total_rings: 0,
                    post_ring_rwx: false,
                    post_ring_ext_connect: false,
                    last_activity_ns: ts_ns,
                },
            );
        }

        let st = self.holders.get_mut(&key)?;
        st.last_activity_ns = st.last_activity_ns.max(ts_ns);
        st.total_rings = st.total_rings.saturating_add(1);
        st.ring_timestamps_ns
            .retain(|&t| ts_ns.saturating_sub(t) <= IOURING_BURST_WINDOW_NS);
        while st.ring_timestamps_ns.len() >= MAX_IOURING_RING_TIMESTAMPS {
            st.ring_timestamps_ns.pop_front();
        }
        st.ring_timestamps_ns.push_back(ts_ns);

        let exe_s = st.exe.as_deref().unwrap_or("");
        let exe_canon = crate::detect::canonicalize_lexical_path(exe_s);
        let deleted_or_staging = exe_s.ends_with(" (deleted)")
            || exe_canon.starts_with("/tmp/")
            || exe_canon.starts_with("/dev/shm/")
            || exe_canon.starts_with("/var/tmp/");

        if deleted_or_staging {
            return Some(IoUringEscalation {
                mitre: "T1014,T1106",
                severity: Severity::Critical,
                reason: "io_uring_untrusted_or_deleted_exe",
                total_rings: st.total_rings,
                summary: format!(
                    "io_uring ring created by untrusted/deleted binary pid={pid} exe={exe_s}"
                ),
            });
        }
        if st.ring_timestamps_ns.len() >= IOURING_BURST_THRESHOLD {
            return Some(IoUringEscalation {
                mitre: "T1014,T1106",
                severity: Severity::High,
                reason: "io_uring_ring_spawn_burst",
                total_rings: st.total_rings,
                summary: format!(
                    "io_uring ring spawn burst: pid={pid} created {} rings within 10s",
                    st.ring_timestamps_ns.len()
                ),
            });
        }
        None
    }

    /// Correlate a post-ring RWX memory staging or external connect event from
    /// an active `io_uring` holder (evasion kill-chain: create ring -> stage/C2).
    pub fn record_post_ring_activity(
        &mut self,
        pid: u32,
        starttime: u64,
        is_rwx: bool,
        is_external_connect: bool,
    ) -> Option<IoUringEscalation> {
        let st = self.holders.get_mut(&(pid, starttime))?;
        if is_rwx {
            st.post_ring_rwx = true;
        }
        if is_external_connect {
            st.post_ring_ext_connect = true;
        }
        if st.post_ring_rwx && st.post_ring_ext_connect {
            return Some(IoUringEscalation {
                mitre: "T1014,T1055",
                severity: Severity::Critical,
                reason: "io_uring_rwx_and_external_c2_chain",
                total_rings: st.total_rings,
                summary: format!(
                    "io_uring holder pid={pid} combined anonymous RWX staging with external network egress"
                ),
            });
        }
        None
    }

    /// Kernel flag `IORING_SETUP_SQPOLL` (1 << 1): creates a kernel submission
    /// polling thread allowing syscalls via shared memory without calling `io_uring_enter(2)`.
    pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;

    /// Extended `io_uring_create` correlation checking kernel-stamped `flags`
    /// (specifically `IORING_SETUP_SQPOLL` syscall-bypass setup) alongside staging
    /// paths and ring-spawn bursts.
    pub fn record_ring_create_with_flags(
        &mut self,
        pid: u32,
        starttime: u64,
        exe: Option<&str>,
        sq_entries: u32,
        flags: u32,
        ts_ns: u64,
    ) -> Option<IoUringEscalation> {
        let base_esc = self.record_ring_create(pid, starttime, exe, ts_ns);
        // W8-L11: Evaluate `IORING_SETUP_SQPOLL` (`Critical`) ahead of lower-severity
        // escalations such as `io_uring_ring_spawn_burst` (`High`) so burst alerts
        // never shadow a Critical SQPOLL syscall-bypass event.
        if (flags & Self::IORING_SETUP_SQPOLL) != 0
            && base_esc
                .as_ref()
                .is_none_or(|esc| esc.severity < Severity::Critical)
        {
            let total_rings = self
                .holders
                .get(&(pid, starttime))
                .map(|s| s.total_rings)
                .unwrap_or(1);
            return Some(IoUringEscalation {
                mitre: "T1014,T1106",
                severity: Severity::Critical,
                reason: "io_uring_sqpoll_syscall_bypass",
                total_rings,
                summary: format!(
                    "io_uring IORING_SETUP_SQPOLL kernel-thread polling enabled by pid={pid} exe={:?} sq_entries={sq_entries} flags={flags:#x}",
                    exe.unwrap_or("unknown")
                ),
            });
        }
        base_esc
    }

    /// Correlate post-ring privileged or destructive activity (file tamper or
    /// credential escalation) from a process already holding an active `io_uring`.
    pub fn record_post_ring_sensitive_op(
        &mut self,
        pid: u32,
        starttime: u64,
        op_label: &str,
    ) -> Option<IoUringEscalation> {
        let st = self.holders.get(&(pid, starttime))?;
        Some(IoUringEscalation {
            mitre: "T1014,T1068",
            severity: Severity::High,
            reason: "io_uring_holder_post_ring_sensitive_op",
            total_rings: st.total_rings,
            summary: format!(
                "active io_uring holder pid={pid} performed post-ring sensitive operation: {op_label}"
            ),
        })
    }

    /// RC7-253: Propagate `io_uring` holder watch across `fork` / `clone` so
    /// child processes inheriting an open ring FD (`io_uring_fd` inherited across
    /// fork) keep post-ring RWX/C2 kill-chain correlation.
    pub fn on_fork(
        &mut self,
        parent_pid: u32,
        parent_starttime: u64,
        child_pid: u32,
        child_starttime: u64,
        child_exe: Option<&str>,
        ts_ns: u64,
    ) {
        if !self.is_ring_holder(parent_pid, parent_starttime) {
            return;
        }
        let _ = self.record_ring_create(child_pid, child_starttime, child_exe, ts_ns);
    }

    /// RC7-253: Record an `lsm/file_receive` FD transfer carrying an `io_uring`
    /// file descriptor into `(pid, starttime)` so SCM_RIGHTS smuggling of a ring
    /// FD across processes preserves holder tracking and escalates.
    pub fn record_fd_receive(
        &mut self,
        pid: u32,
        starttime: u64,
        exe: Option<&str>,
        ts_ns: u64,
    ) -> Option<IoUringEscalation> {
        let base_esc = self.record_ring_create(pid, starttime, exe, ts_ns);
        let total_rings = self
            .holders
            .get(&(pid, starttime))
            .map(|s| s.total_rings)
            .unwrap_or(1);
        if let Some(esc) = base_esc {
            if esc.severity >= Severity::High {
                return Some(esc);
            }
        }
        Some(IoUringEscalation {
            mitre: "T1014,T1106",
            severity: Severity::High,
            reason: "io_uring_fd_scm_rights_received",
            total_rings,
            summary: format!(
                "process pid={pid} exe={:?} received an io_uring file descriptor via SCM_RIGHTS",
                exe.unwrap_or("unknown")
            ),
        })
    }

    pub fn is_ring_holder(&self, pid: u32, starttime: u64) -> bool {
        self.holders.contains_key(&(pid, starttime))
    }
}

// ============================================================================
// 2. ADAPTIVE BEHAVIORAL RANSOMWARE ENGINE (EXTENSIONLESS + ENTROPY + CANARY)
// ============================================================================

const MAX_RANSOM_ACTORS: usize = 512;
const RANSOM_WINDOW_NS: u64 = 30_000_000_000; // 30s

/// Verified executable prefixes for legitimate high-IO backup/archiver/DB tools
/// that get a relaxed adaptive fan-out threshold (never silenced on canary touch!).
const BENIGN_HIGH_IO_EXES: &[&str] = &[
    "/usr/bin/tar",
    "/bin/tar",
    "/usr/bin/gzip",
    "/usr/bin/zstd",
    "/usr/bin/rsync",
    "/usr/bin/restic",
    "/usr/bin/borg",
    "/usr/lib/postgresql/",
];

/// Compute Shannon entropy (0.0 ..= 8.0 bits/byte) for a bounded byte slice.
/// Ciphertext / encrypted buffers typically score >= 7.5 bits/byte.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Detect unknown/random high-entropy ransomware suffix (e.g. `doc.pdf.k9x4m2q8`)
/// that evades static extension lists.
pub fn looks_like_random_ransom_suffix(filename: &str) -> bool {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let mut parts = base.rsplitn(3, '.');
    let Some(ext) = parts.next() else {
        return false;
    };
    let Some(_prev) = parts.next() else {
        return false;
    };
    // Must have at least 2 dots (e.g. report.docx.<random>) and 6..=16 alnum chars
    // mixing digits and letters (unlike `.tar.gz` or `.service`).
    if parts.next().is_none() || ext.len() < 6 || ext.len() > 16 {
        return false;
    }
    let has_alpha = ext.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = ext.bytes().any(|b| b.is_ascii_digit());
    let all_alnum = ext.bytes().all(|b| b.is_ascii_alphanumeric());
    all_alnum && has_alpha && has_digit
}

const MAX_RANSOM_OPS_PER_ACTOR: usize = 512;

#[derive(Debug, Clone)]
struct RansomOpRecord {
    ts_ns: u64,
    is_rename: bool,
    is_unlink: bool,
    high_entropy: bool,
    dir: Option<String>,
}

#[derive(Debug, Default)]
struct RansomActorWindow {
    /// W8-M54: Bounded sliding-window operation log so all behavioral counters
    /// (`rename_ops`, `unlink_ops`, `high_entropy_writes`, `distinct_dirs`) expire
    /// cleanly after `RANSOM_WINDOW_NS` and never grow unboundedly.
    ops: VecDeque<RansomOpRecord>,
    last_ts_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RansomwareBehaviorAlert {
    pub mitre: &'static str,
    pub severity: Severity,
    pub reason: &'static str,
    pub distinct_dirs: usize,
    pub ops_in_window: usize,
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct RansomwareBehaviorEngine {
    actors: HashMap<(u32, u64), RansomActorWindow>,
    canary_paths: HashSet<String>,
}

impl RansomwareBehaviorEngine {
    pub fn new(canaries: Vec<String>) -> Self {
        Self {
            actors: HashMap::new(),
            canary_paths: canaries
                .into_iter()
                .map(|p| crate::detect::canonicalize_lexical_path(&p))
                .collect(),
        }
    }

    /// Reclaim per-PID ransomware window state when a process exits so dead
    /// short-lived PIDs neither consume RAM nor evict live actors.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        // R22-T2-07: Do not unconditionally wipe unanchored (pid, 0) on an anchored
        // exit, as a rapidly recycled PID may already hold fresh unanchored state.
        match starttime {
            Some(st) => {
                self.actors.remove(&(pid, st));
            }
            None => {
                self.actors.retain(|(p, _), _| *p != pid);
            }
        }
    }

    pub fn is_benign_high_io_exe(exe: Option<&str>) -> bool {
        let Some(p) = exe else {
            return false;
        };
        if p.ends_with(" (deleted)") {
            return false;
        }
        let canon = crate::detect::canonicalize_lexical_path(p);
        BENIGN_HIGH_IO_EXES.iter().any(|&b| {
            if b.ends_with('/') {
                canon.starts_with(b)
            } else {
                canon == b
            }
        })
    }

    /// Observe a file mutation (`rename`, `unlink`, or `write`) with optional
    /// bounded sample entropy. Catches canary touch, extensionless multi-dir
    /// fan-out encryption, and random-suffix renaming.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_file_op(
        &mut self,
        pid: u32,
        starttime: u64,
        exe: Option<&str>,
        path: &str,
        is_rename: bool,
        is_unlink: bool,
        sample_entropy: Option<f64>,
        ts_ns: u64,
    ) -> Option<RansomwareBehaviorAlert> {
        // 1. Canary / decoy file touch is ALWAYS Critical (even for allowlisted tools).
        // R21-T3-05: Canonicalize lexical path before canary matching.
        let canon_path = crate::detect::canonicalize_lexical_path(path);
        if self.canary_paths.contains(&canon_path) {
            return Some(RansomwareBehaviorAlert {
                mitre: "T1486",
                severity: Severity::Critical,
                reason: "ransomware_canary_file_touched",
                distinct_dirs: 1,
                ops_in_window: 1,
                summary: format!("ransomware canary file touched by pid={pid}: {path}"),
            });
        }

        // 2. Unknown random appended suffix on rename (evades static extension lists).
        if is_rename && looks_like_random_ransom_suffix(path) && !Self::is_benign_high_io_exe(exe) {
            return Some(RansomwareBehaviorAlert {
                mitre: "T1486",
                severity: Severity::High,
                reason: "ransomware_random_suffix_rename",
                distinct_dirs: 1,
                ops_in_window: 1,
                summary: format!("suspicious random-suffix rename by pid={pid}: {path}"),
            });
        }

        // W8-M54: Replace whole-map `actors.clear()` with expired + oldest-actor LRU eviction
        // so unrelated process churn can never wipe active ransomware tracking state.
        if self.actors.len() >= MAX_RANSOM_ACTORS && !self.actors.contains_key(&(pid, starttime)) {
            if ts_ns > 0 {
                self.actors.retain(|_, w| {
                    w.last_ts_ns > 0 && ts_ns.saturating_sub(w.last_ts_ns) <= RANSOM_WINDOW_NS * 2
                });
            }
            if self.actors.len() >= MAX_RANSOM_ACTORS {
                if let Some(oldest_k) = self
                    .actors
                    .iter()
                    .min_by_key(|(_, w)| w.last_ts_ns)
                    .map(|(k, _)| *k)
                {
                    self.actors.remove(&oldest_k);
                }
            }
        }
        let w = self.actors.entry((pid, starttime)).or_default();
        w.last_ts_ns = w.last_ts_ns.max(ts_ns);
        while let Some(front) = w.ops.front() {
            if ts_ns.saturating_sub(front.ts_ns) > RANSOM_WINDOW_NS {
                w.ops.pop_front();
            } else {
                break;
            }
        }
        if w.ops.len() >= MAX_RANSOM_OPS_PER_ACTOR {
            w.ops.pop_front();
        }
        let dir = path
            .rsplit_once('/')
            .map(|(d, _)| d)
            .filter(|d| !d.is_empty())
            .map(str::to_string);
        w.ops.push_back(RansomOpRecord {
            ts_ns,
            is_rename,
            is_unlink,
            high_entropy: sample_entropy.is_some_and(|e| e >= 7.5),
            dir,
        });

        let mut rename_ops = 0u32;
        let mut unlink_ops = 0u32;
        let mut high_entropy_writes = 0u32;
        let mut distinct_dirs: HashSet<&str> = HashSet::new();
        for op in &w.ops {
            if op.is_rename {
                rename_ops = rename_ops.saturating_add(1);
            }
            if op.is_unlink {
                unlink_ops = unlink_ops.saturating_add(1);
            }
            if op.high_entropy {
                high_entropy_writes = high_entropy_writes.saturating_add(1);
            }
            if let Some(ref d) = op.dir {
                if distinct_dirs.len() < 32 {
                    distinct_dirs.insert(d.as_str());
                }
            }
        }

        let relaxed = Self::is_benign_high_io_exe(exe);
        let dir_thresh = if relaxed { 12 } else { 3 };
        let op_thresh = if relaxed { 60 } else { 15 };

        // 3. Extensionless in-place encryption: multi-directory fan-out + high-entropy writes OR rename+unlink storm.
        if distinct_dirs.len() >= dir_thresh
            && w.ops.len() >= op_thresh
            && (high_entropy_writes >= 3 || (rename_ops >= 5 && unlink_ops >= 5))
        {
            return Some(RansomwareBehaviorAlert {
                mitre: "T1486",
                severity: Severity::Critical,
                reason: "ransomware_extensionless_multidir_behavior",
                distinct_dirs: distinct_dirs.len(),
                ops_in_window: w.ops.len(),
                summary: format!(
                    "extensionless ransomware behavior: pid={pid} mutated {} files across {} dirs (high_entropy={}, rename={}, unlink={})",
                    w.ops.len(),
                    distinct_dirs.len(),
                    high_entropy_writes,
                    rename_ops,
                    unlink_ops
                ),
            });
        }
        None
    }
}

// ============================================================================
// 3. DEEP QUIC INITIAL PACKET PARSER (RFC 9000 / RFC 9369 VARINT & RETRY TOKEN)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicParseConfidence {
    CompleteInitialHeader,
    RetryTokenPresent,
    VersionNegotiation,
    TruncatedVarint,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuicDeepMeta {
    pub version: u32,
    pub version_label: &'static str,
    pub dcid_hex: String,
    pub scid_hex: String,
    pub token_len: u64,
    pub payload_len: u64,
    pub packet_number_len: u8,
    pub confidence: QuicParseConfidence,
    pub anomalous: bool,
}

/// Decode an RFC 9000 §16 QUIC variable-length integer (1, 2, 4, or 8 bytes).
pub fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn hex_slice(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Deep RFC 9000 / 9369 parser for QUIC Initial long-header packets.
pub fn parse_quic_deep(pkt: &[u8], dport: u16) -> Option<QuicDeepMeta> {
    if pkt.len() < 7 || (pkt[0] & 0x80) == 0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let dcid_len = usize::from(pkt[5]);
    if dcid_len > 20 || pkt.len() < 6 + dcid_len + 1 {
        return None;
    }
    let dcid_hex = hex_slice(&pkt[6..6 + dcid_len]);
    let scid_len_pos = 6 + dcid_len;
    let scid_len = usize::from(pkt[scid_len_pos]);
    if scid_len > 20 || pkt.len() < scid_len_pos + 1 + scid_len {
        return None;
    }
    let scid_start = scid_len_pos + 1;
    let scid_hex = hex_slice(&pkt[scid_start..scid_start + scid_len]);
    let pos = scid_start + scid_len;

    if version == 0 {
        return Some(QuicDeepMeta {
            version,
            version_label: "version_negotiation",
            dcid_hex,
            scid_hex,
            token_len: 0,
            payload_len: 0,
            packet_number_len: 0,
            confidence: QuicParseConfidence::VersionNegotiation,
            anomalous: false,
        });
    }

    let version_label = match version {
        0x0000_0001 => "quic_v1_rfc9000",
        0x6b33_43cf => "quic_v2_rfc9369",
        v if (v & 0x0f0f_0f0f) == 0x0a0a_0a0a => "quic_grease",
        v if (v & 0xffff_ff00) == 0xff00_0000 => "quic_ietf_draft",
        _ => "quic_unknown_version",
    };

    // R42-T1-03: Validate QUIC long-header packet type before decoding Initial-only
    // token_len/payload_len fields (Initial is type 0 in v1, type 1 in v2 0x6b3343cf).
    let pkt_type = (pkt[0] & 0x30) >> 4;
    let is_initial = (version == 0x6b33_43cf && pkt_type == 1)
        || (version != 0x6b33_43cf && pkt_type == 0);
    if !is_initial {
        return None;
    }

    let packet_number_len = (pkt[0] & 0x03) + 1;
    let Some((token_len, tok_used)) = decode_quic_varint(&pkt[pos..]) else {
        return Some(QuicDeepMeta {
            version,
            version_label,
            dcid_hex,
            scid_hex,
            token_len: 0,
            payload_len: 0,
            packet_number_len,
            confidence: QuicParseConfidence::TruncatedVarint,
            anomalous: false,
        });
    };
    let token_len_usize = usize::try_from(token_len).unwrap_or(usize::MAX);
    let after_tok = pos
        .saturating_add(tok_used)
        .saturating_add(token_len_usize);
    let payload_len = if after_tok < pkt.len() {
        decode_quic_varint(&pkt[after_tok..])
            .map(|(v, _)| v)
            .unwrap_or(0)
    } else {
        0
    };
    let confidence = if token_len > 0 {
        QuicParseConfidence::RetryTokenPresent
    } else if after_tok <= pkt.len() {
        QuicParseConfidence::CompleteInitialHeader
    } else {
        QuicParseConfidence::TruncatedVarint
    };
    let anomalous = (version_label == "quic_unknown_version" && dport != 443)
        || dcid_len == 0
        || token_len > 1024;

    Some(QuicDeepMeta {
        version,
        version_label,
        dcid_hex,
        scid_hex,
        token_len,
        payload_len,
        packet_number_len,
        confidence,
        anomalous,
    })
}

// ============================================================================
// 4. CREDENTIAL & PERMISSION ABUSE CORRELATOR
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialAbuseFinding {
    pub mitre: &'static str,
    pub severity: Severity,
    pub reason: &'static str,
    pub summary: String,
}

/// Detect privilege-escalation CLI/xattr/confinement abuse patterns that sit
/// outside `commit_creds` (e.g. `setcap cap_setuid+ep`, `chown root` on `/tmp`,
/// or a `NoNewPrivs=1` process attempting a privilege raise).
/// Comprehensive credential & capability abuse detector covering:
/// 1. `NoNewPrivs=1` confinement contradiction (`T1068`)
/// 2. `setcap` dangerous Linux file capabilities (`T1548.001`)
/// 3. `chmod` SUID/SGID bit assignment (`T1548.001`)
/// 4. `chown root` on staging paths (`/tmp/`, `/dev/shm/`, `/var/tmp/`) (`T1222.002`)
/// 5. `capsh` ambient/inheritable capability manipulation (`T1548`)
/// 6. Direct credential/secret harvesting (`/etc/shadow`, `/proc/*/mem`, `gcore`,
///    `SSH_AUTH_SOCK`, Kerberos `krb5cc_`, `.aws/credentials`, k8s SA token, IMDS) (`T1003`/`T1552`)
/// 7. Sudoers / privileged group / `chpasswd` / `pkexec` escalation (`T1098`/`T1548.003`)
pub fn analyze_credential_abuse(
    cmdline: Option<&str>,
    no_new_privs: Option<bool>,
    attempted_root_raise: bool,
) -> Option<CredentialAbuseFinding> {
    if attempted_root_raise && no_new_privs == Some(true) {
        return Some(CredentialAbuseFinding {
            mitre: "T1068",
            severity: Severity::Critical,
            reason: "no_new_privs_confinement_contradiction",
            summary: "process with NoNewPrivs=1 attempted root/capability raise (possible kernel exploit or confinement probe)".to_string(),
        });
    }
    // R22-T2-01: Normalize ASCII whitespace (`\t`, `\r`, `\n`, repeated spaces) and
    // lexically canonicalize path-like tokens so `/etc//shadow` or `chmod\t+s` cannot evade.
    let cmd = cmdline?
        .split_whitespace()
        .map(|tok| {
            if tok.starts_with('/') {
                crate::detect::canonicalize_lexical_path(tok).to_ascii_lowercase()
            } else {
                tok.to_ascii_lowercase()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if cmd.contains("setcap ")
        && (cmd.contains("cap_setuid")
            || cmd.contains("cap_setgid")
            || cmd.contains("cap_sys_admin")
            || cmd.contains("cap_bpf")
            || cmd.contains("cap_dac_override")
            || cmd.contains("cap_dac_read_search")
            || cmd.contains("cap_sys_ptrace")
            || cmd.contains("cap_net_raw")
            || cmd.contains("cap_sys_module"))
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1548.001",
            severity: Severity::Critical,
            reason: "dangerous_file_capability_setcap",
            summary: format!("dangerous Linux file capability granted via setcap: {cmd}"),
        });
    }
    if cmd.contains("chmod ")
        && (cmd.contains("+s")
            || cmd.contains("u+s")
            || cmd.contains("g+s")
            || cmd.contains(" 47")
            || cmd.contains(" 67")
            || cmd.contains(" 27"))
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1548.001",
            severity: Severity::High,
            reason: "suid_sgid_chmod_command",
            summary: format!("SUID/SGID bit assignment via chmod: {cmd}"),
        });
    }
    if cmd.contains("chown ")
        && (cmd.contains("root") || cmd.contains(" 0:") || cmd.contains(" 0 "))
        && (cmd.contains("/tmp/") || cmd.contains("/dev/shm/") || cmd.contains("/var/tmp/"))
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1222.002",
            severity: Severity::High,
            reason: "staging_binary_chown_root",
            summary: format!("root ownership assigned to staging path via chown: {cmd}"),
        });
    }
    if cmd.contains("capsh ")
        && (cmd.contains("--addamb=") || cmd.contains("--inh=") || cmd.contains("--keep=1"))
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1548",
            severity: Severity::High,
            reason: "ambient_capability_escalation_capsh",
            summary: format!("ambient/inheritable capability manipulation via capsh: {cmd}"),
        });
    }
    if cmd.contains("/etc/shadow")
        || cmd.contains("/etc/gshadow")
        || (cmd.contains("/proc/") && cmd.contains("/mem"))
        || cmd.starts_with("gcore ")
        || cmd.contains(" gcore ")
        || cmd.contains("ssh_auth_sock")
        || cmd.contains("/tmp/krb5cc_")
        || cmd.contains(".aws/credentials")
        || cmd.contains("/var/run/secrets/kubernetes.io/serviceaccount/token")
        || cmd.contains("169.254.169.254")
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1003,T1552",
            severity: Severity::Critical,
            reason: "credential_or_secret_store_harvesting",
            summary: format!("credential/secret harvesting command detected: {cmd}"),
        });
    }
    if cmd.contains("/etc/sudoers")
        || cmd.contains("visudo")
        || cmd.contains("chpasswd")
        || cmd.contains("pkexec ")
        || (cmd.contains("usermod ")
            && (cmd.contains(" sudo") || cmd.contains(" wheel") || cmd.contains(" docker")))
    {
        return Some(CredentialAbuseFinding {
            mitre: "T1098,T1548.003",
            severity: Severity::High,
            reason: "privileged_account_or_sudoers_abuse",
            summary: format!("privileged account/sudoers modification or polkit abuse: {cmd}"),
        });
    }
    None
}

// ============================================================================
// 5. HOST FIREWALL & XDP/EGRESS COEXISTENCE + SCOPE CONTRACT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnforcementScopeReport {
    pub build_profile: &'static str,
    pub host_wide_egress: bool,
    pub egress_cgroups: Vec<String>,
    pub xdp_interfaces: Vec<String>,
    pub coexisting_firewalls: Vec<&'static str>,
    pub coexistence_warnings: Vec<String>,
}

/// Inspect host firewall / network-plane coexistence (read-only) and return an
/// honest enforcement scope report without ever overclaiming host-wide coverage.
pub fn probe_enforcement_scope(
    build_profile: &'static str,
    egress_cgroups: Vec<String>,
    xdp_interfaces: Vec<String>,
) -> EnforcementScopeReport {
    let mut coexisting = Vec::new();
    let mut warnings = Vec::new();

    if std::path::Path::new("/proc/net/ip_tables_names").exists() {
        coexisting.push("iptables");
    }
    if std::path::Path::new("/sys/module/nf_tables").exists() {
        coexisting.push("nftables");
    }
    if std::path::Path::new("/run/firewalld").exists() {
        coexisting.push("firewalld");
    }
    if std::path::Path::new("/sys/fs/bpf/cilium").exists() {
        coexisting.push("cilium");
        if !xdp_interfaces.is_empty() {
            warnings.push(
                "Cilium BPF root detected alongside XDP interfaces; verify XDP driver-mode attachment does not conflict with Cilium".to_string(),
            );
        }
    }
    if !egress_cgroups.is_empty() {
        warnings.push(
            "cgroup egress enforcement covers ONLY explicitly attached cgroups, not host-wide traffic outside those cgroups".to_string(),
        );
    }

    EnforcementScopeReport {
        build_profile,
        host_wide_egress: false,
        egress_cgroups,
        xdp_interfaces,
        coexisting_firewalls: coexisting,
        coexistence_warnings: warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_uring_guard_catches_staging_burst_and_rwx_c2_chain() {
        let mut g = IoUringBehavioralGuard::new();
        let crit = g
            .record_ring_create(100, 1, Some("/tmp/implant"), 1000)
            .expect("staging exe must alert");
        assert_eq!(crit.severity, Severity::Critical);

        // Normal exe creating 4 rings within 10s -> burst alert
        for i in 0..3 {
            assert!(g
                .record_ring_create(200, 2, Some("/usr/bin/app"), 10_000 + i * 1000)
                .is_none());
        }
        let burst = g
            .record_ring_create(200, 2, Some("/usr/bin/app"), 14_000)
            .expect("4th ring in 10s must trigger burst");
        assert_eq!(burst.reason, "io_uring_ring_spawn_burst");

        // Post-ring RWX + external connect -> Critical kill-chain
        assert!(g.record_post_ring_activity(200, 2, true, false).is_none());
        let chain = g
            .record_post_ring_activity(200, 2, false, true)
            .expect("RWX + external connect after io_uring must alert");
        assert_eq!(chain.severity, Severity::Critical);
    }

    #[test]
    fn ransomware_engine_catches_canary_random_suffix_and_extensionless_multidir() {
        let mut eng = RansomwareBehaviorEngine::new(vec!["/data/.warden_canary.txt".to_string()]);
        let canary = eng
            .observe_file_op(
                10,
                1,
                Some("/usr/bin/tar"),
                "/data/.warden_canary.txt",
                false,
                true,
                None,
                100,
            )
            .expect("canary touch must always alert");
        assert_eq!(canary.severity, Severity::Critical);

        let rnd = eng
            .observe_file_op(
                20,
                2,
                Some("/tmp/enc"),
                "/home/u/doc.pdf.k9x4m2q8",
                true,
                false,
                None,
                200,
            )
            .expect("random suffix must alert");
        assert_eq!(rnd.reason, "ransomware_random_suffix_rename");

        // High entropy test
        let high_ent: Vec<u8> = (0u8..=255u8).collect();
        assert!(shannon_entropy(&high_ent) > 7.9);
        assert!(shannon_entropy(b"aaaaaaaaaaaaaaaaaaaa") < 0.1);

        // Extensionless multi-dir fan-out + high entropy
        let mut alert = None;
        for i in 0..16 {
            let dir = format!("/data/dir{}/file{i}.dat", i % 4);
            alert = eng.observe_file_op(
                30,
                3,
                Some("/tmp/crypt"),
                &dir,
                false,
                false,
                Some(7.9),
                1000 + i * 100,
            );
        }
        assert_eq!(
            alert.expect("extensionless ransomware must trigger").reason,
            "ransomware_extensionless_multidir_behavior"
        );
    }

    #[test]
    fn quic_deep_parser_decodes_v1_varint_and_retry_token() {
        // QUIC v1 Initial with 4B DCID, 2B SCID, 3B Retry Token, payload_len=64 (0x40 0x40)
        let pkt: Vec<u8> = vec![
            0xc3, // Long header, Initial, 4-byte PN
            0x00, 0x00, 0x00, 0x01, // QUIC v1
            0x04, 0xde, 0xad, 0xbe, 0xef, // DCID
            0x02, 0xca, 0xfe, // SCID
            0x03, 0xaa, 0xbb, 0xcc, // 3-byte retry token
            0x40, 0x40, // varint payload_len = 64
        ];
        let meta = parse_quic_deep(&pkt, 443).expect("parse QUIC v1");
        assert_eq!(meta.version_label, "quic_v1_rfc9000");
        assert_eq!(meta.dcid_hex, "deadbeef");
        assert_eq!(meta.scid_hex, "cafe");
        assert_eq!(meta.token_len, 3);
        assert_eq!(meta.payload_len, 64);
        assert_eq!(meta.confidence, QuicParseConfidence::RetryTokenPresent);
        assert!(!meta.anomalous);
    }

    #[test]
    fn credential_abuse_catches_setcap_chmod_and_no_new_privs_contradiction() {
        let nnp = analyze_credential_abuse(None, Some(true), true)
            .expect("NoNewPrivs=1 root raise must alert");
        assert_eq!(nnp.severity, Severity::Critical);

        let cap =
            analyze_credential_abuse(Some("setcap cap_setuid+ep /tmp/py"), Some(false), false)
                .expect("setcap cap_setuid must alert");
        assert_eq!(cap.reason, "dangerous_file_capability_setcap");

        let ch = analyze_credential_abuse(Some("chmod +s /tmp/sh"), None, false)
            .expect("chmod +s must alert");
        assert_eq!(ch.reason, "suid_sgid_chmod_command");
    }

    #[test]
    fn enforcement_scope_report_never_overclaims_host_wide_egress() {
        let rep = probe_enforcement_scope(
            "enterprise",
            vec!["/sys/fs/cgroup/app".into()],
            vec!["eth0".into()],
        );
        assert!(!rep.host_wide_egress);
        assert_eq!(rep.build_profile, "enterprise");
    }

    #[test]
    fn stage2_credential_abuse_covers_all_seven_escalation_and_harvesting_classes() {
        assert_eq!(
            analyze_credential_abuse(Some("chown root:root /tmp/suid_helper"), None, false)
                .unwrap()
                .reason,
            "staging_binary_chown_root"
        );
        assert_eq!(
            analyze_credential_abuse(
                Some("capsh --inh=cap_sys_admin --addamb=cap_sys_admin --"),
                None,
                false
            )
            .unwrap()
            .reason,
            "ambient_capability_escalation_capsh"
        );
        assert_eq!(
            analyze_credential_abuse(
                Some("cat /var/run/secrets/kubernetes.io/serviceaccount/token"),
                None,
                false
            )
            .unwrap()
            .reason,
            "credential_or_secret_store_harvesting"
        );
        assert_eq!(
            analyze_credential_abuse(
                Some("curl http://169.254.169.254/latest/meta-data/"),
                None,
                false
            )
            .unwrap()
            .reason,
            "credential_or_secret_store_harvesting"
        );
        assert_eq!(
            analyze_credential_abuse(Some("usermod -aG docker attacker"), None, false)
                .unwrap()
                .reason,
            "privileged_account_or_sudoers_abuse"
        );
    }
}

//! taint.rs — Zero-Content-Read Kernel-Anchored Taint-Tracking Exfiltration Guard.
//!
//! Tracks processes (and their forked descendants via `tp/sched/sched_process_fork`)
//! that have either:
//!   1. Touched a sensitive or guarded inode (`Kind::Access`, metadata-only — ZERO
//!      bytes of file content are ever read), or
//!   2. Staged executable memory via `mprotect(RWX)` or anonymous `mmap(RWX)`
//!      (`Kind::Mprotect`, T1055 / T1620).
//!
//! When a tainted process or any of its forked descendants initiates an external
//! (non-loopback) outbound connection (`Kind::Connect`), this module emits a
//! structured [`TaintExfilAlert`] carrying the original taint reason, origin PID,
//! lineage hop depth, and destination.
//!
//! Design invariants:
//! * Pure `std` — zero new Cargo dependencies, zero `unsafe`, zero `.unwrap()`.
//! * Strictly bounded to `MAX_TAINTED_PIDS` (2,048) entries with `TAINT_TTL_NS`
//!   (15 minutes) expiration and immediate cleanup on `Kind::ProcExit`.
//! * Privacy-preserving: relies exclusively on kernel metadata (`pid`, `dev/ino`,
//!   `memory_op`, destination IP/port) and never reads file or packet payloads.

use std::collections::HashMap;

/// Hard cap on simultaneously tracked tainted PIDs.
pub const MAX_TAINTED_PIDS: usize = 2048;

/// Time-to-live for a taint mark (15 minutes in nanoseconds).
pub const TAINT_TTL_NS: u64 = 15 * 60 * 1_000_000_000;

/// Maximum fork-chain propagation depth to prevent runaway lineage graphs.
pub const MAX_TAINT_HOPS: u8 = 16;

/// Why a process lineage was marked tainted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintSource {
    /// Process accessed a guarded or sensitive inode (metadata-only).
    SensitiveInodeAccess,
    /// Process staged RWX memory (`mprotect(RWX)` or anonymous `mmap(RWX)`).
    InMemoryRwxStaging,
}

impl TaintSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SensitiveInodeAccess => "sensitive_inode_access",
            Self::InMemoryRwxStaging => "in_memory_rwx_staging",
        }
    }
}

/// Minimum repeat interval before re-alerting the same tainted `(pid, dest)` pair (60s).
pub const TAINT_CONNECT_COOLDOWN_NS: u64 = 60_000_000_000;
const MAX_CONNECT_COOLDOWNS: usize = 4096;

/// Active taint state attached to a process PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintRecord {
    pub source: TaintSource,
    pub origin_pid: u32,
    pub origin_comm: String,
    pub origin_detail: String,
    pub hop_depth: u8,
    pub tainted_ts_ns: u64,
    pub starttime: Option<u64>,
}

/// High-confidence alert raised when a tainted process or descendant dials out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintExfilAlert {
    pub actor_pid: u32,
    pub actor_uid: u32,
    pub actor_comm: String,
    pub dest: String,
    pub source: TaintSource,
    pub origin_pid: u32,
    pub origin_comm: String,
    pub origin_detail: String,
    pub hop_depth: u8,
    pub ts_ns: u64,
}

/// Bounded in-memory taint-propagation tracker.
#[derive(Debug, Default)]
pub struct TaintTracker {
    entries: HashMap<u32, TaintRecord>,
    pending: Vec<TaintExfilAlert>,
    connect_cooldowns: HashMap<(u32, String), u64>,
}

impl TaintTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently tracked tainted PIDs.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if no tainted PIDs are currently tracked.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evict expired taint entries and enforce `MAX_TAINTED_PIDS`.
    fn gc(&mut self, now_ns: u64) {
        self.entries
            .retain(|_, rec| now_ns.saturating_sub(rec.tainted_ts_ns) <= TAINT_TTL_NS);
        self.connect_cooldowns
            .retain(|_, ts| now_ns.saturating_sub(*ts) < TAINT_CONNECT_COOLDOWN_NS);
        if self.entries.len() >= MAX_TAINTED_PIDS {
            // Evict the oldest 25% deterministically by timestamp.
            let mut by_age: Vec<(u64, u32)> = self
                .entries
                .iter()
                .map(|(&pid, rec)| (rec.tainted_ts_ns, pid))
                .collect();
            by_age.sort_unstable();
            let evict_count = (MAX_TAINTED_PIDS / 4).max(1);
            for (_, pid) in by_age.into_iter().take(evict_count) {
                self.entries.remove(&pid);
            }
        }
    }

    /// Mark `pid` as tainted due to `source` without process starttime anchoring.
    #[allow(dead_code)]
    pub fn mark_tainted(
        &mut self,
        pid: u32,
        comm: &str,
        source: TaintSource,
        detail: String,
        ts_ns: u64,
    ) {
        self.mark_tainted_anchored(pid, None, comm, source, detail, ts_ns);
    }

    /// Mark `pid` as tainted due to `source`, anchored to `starttime` when known.
    pub fn mark_tainted_anchored(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        comm: &str,
        source: TaintSource,
        detail: String,
        ts_ns: u64,
    ) {
        if pid <= 1 {
            return;
        }
        if self.entries.len() >= MAX_TAINTED_PIDS {
            self.gc(ts_ns);
        }
        self.entries.insert(
            pid,
            TaintRecord {
                source,
                origin_pid: pid,
                origin_comm: comm.to_string(),
                origin_detail: detail,
                hop_depth: 0,
                tainted_ts_ns: ts_ns,
                starttime,
            },
        );
    }

    /// Propagate taint from `parent_pid` to `child_pid` on `sched_process_fork`.
    #[allow(dead_code)]
    pub fn on_fork(&mut self, parent_pid: u32, child_pid: u32, ts_ns: u64) {
        self.on_fork_anchored(parent_pid, None, child_pid, None, ts_ns);
    }

    /// Propagate taint across fork while detecting PID reuse via `starttime`.
    pub fn on_fork_anchored(
        &mut self,
        parent_pid: u32,
        parent_starttime: Option<u64>,
        child_pid: u32,
        child_starttime: Option<u64>,
        ts_ns: u64,
    ) {
        if child_pid <= 1 || parent_pid == child_pid {
            return;
        }
        let Some(parent) = self.entries.get(&parent_pid).cloned() else {
            return;
        };
        if let (Some(expected), Some(actual)) = (parent.starttime, parent_starttime) {
            if expected != actual {
                self.entries.remove(&parent_pid);
                return;
            }
        }
        if ts_ns.saturating_sub(parent.tainted_ts_ns) > TAINT_TTL_NS {
            self.entries.remove(&parent_pid);
            return;
        }
        if parent.hop_depth >= MAX_TAINT_HOPS {
            return;
        }
        if self.entries.len() >= MAX_TAINTED_PIDS {
            self.gc(ts_ns);
        }
        self.entries.insert(
            child_pid,
            TaintRecord {
                source: parent.source,
                origin_pid: parent.origin_pid,
                origin_comm: parent.origin_comm,
                origin_detail: parent.origin_detail,
                hop_depth: parent.hop_depth.saturating_add(1),
                tainted_ts_ns: parent.tainted_ts_ns,
                starttime: child_starttime,
            },
        );
    }

    /// Remove exited process from the taint table and per-PID connect cooldowns.
    pub fn on_exit(&mut self, pid: u32) {
        self.entries.remove(&pid);
        self.connect_cooldowns.retain(|(p, _), _| *p != pid);
    }

    /// Evaluate an outbound connection by `pid`. If `pid` is tainted and `dest`
    /// is non-loopback, queue a [`TaintExfilAlert`].
    #[allow(dead_code)]
    pub fn on_connect(&mut self, pid: u32, uid: u32, comm: &str, dest: &str, ts_ns: u64) {
        self.on_connect_anchored(pid, None, uid, comm, dest, ts_ns);
    }

    /// Evaluate an outbound connection by `pid`, verifying `starttime` to prevent PID-reuse aliasing
    /// and enforcing per-`(pid, dest)` cooldowns.
    pub fn on_connect_anchored(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        uid: u32,
        comm: &str,
        dest: &str,
        ts_ns: u64,
    ) {
        if dest.is_empty() || is_loopback_dest(dest) {
            return;
        }
        let Some(rec) = self.entries.get(&pid).cloned() else {
            return;
        };
        if let (Some(expected), Some(actual)) = (rec.starttime, starttime) {
            if expected != actual {
                self.entries.remove(&pid);
                self.connect_cooldowns.retain(|(p, _), _| *p != pid);
                return;
            }
        }
        if ts_ns.saturating_sub(rec.tainted_ts_ns) > TAINT_TTL_NS {
            self.entries.remove(&pid);
            return;
        }
        let cd_key = (pid, dest.to_string());
        if let Some(&last_ns) = self.connect_cooldowns.get(&cd_key) {
            if ts_ns > 0 && ts_ns.saturating_sub(last_ns) < TAINT_CONNECT_COOLDOWN_NS {
                return;
            }
        }
        if self.connect_cooldowns.len() >= MAX_CONNECT_COOLDOWNS {
            self.connect_cooldowns
                .retain(|_, ts| ts_ns.saturating_sub(*ts) < TAINT_CONNECT_COOLDOWN_NS);
            if self.connect_cooldowns.len() >= MAX_CONNECT_COOLDOWNS {
                self.connect_cooldowns.clear();
            }
        }
        self.connect_cooldowns.insert(cd_key, ts_ns);

        // Bound pending alert queue defensively.
        if self.pending.len() >= 128 {
            return;
        }
        self.pending.push(TaintExfilAlert {
            actor_pid: pid,
            actor_uid: uid,
            actor_comm: comm.to_string(),
            dest: dest.to_string(),
            source: rec.source,
            origin_pid: rec.origin_pid,
            origin_comm: rec.origin_comm,
            origin_detail: rec.origin_detail,
            hop_depth: rec.hop_depth,
            ts_ns,
        });
    }

    /// Drain queued taint-exfiltration alerts.
    pub fn drain(&mut self) -> Vec<TaintExfilAlert> {
        std::mem::take(&mut self.pending)
    }
}

fn is_loopback_dest(dest: &str) -> bool {
    let trimmed = dest.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        trimmed
    } else if let Some((h, _)) = trimmed.rsplit_once(':') {
        // Only treat `rsplit_once(':')` as `host:port` when `h` contains no additional colon
        // (avoids chopping unbracketed IPv6 literals).
        if h.contains(':') {
            trimmed
        } else {
            h
        }
    } else {
        trimmed
    };
    let host = host.split('%').next().unwrap_or(host);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    v4.is_loopback() || v4.is_unspecified()
                } else {
                    v6.is_loopback() || v6.is_unspecified()
                }
            }
        };
    }
    host.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_taint_triggers_alert_on_external_connect() {
        let mut t = TaintTracker::new();
        t.mark_tainted(
            4200,
            "python3",
            TaintSource::SensitiveInodeAccess,
            "inode 8:1024".into(),
            1_000,
        );
        // Loopback must not trigger exfiltration alert.
        t.on_connect(4200, 1000, "python3", "127.0.0.1:5432", 2_000);
        assert!(t.drain().is_empty());

        // External IP must trigger.
        t.on_connect(4200, 1000, "python3", "198.51.100.22:443", 3_000);
        let alerts = t.drain();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].origin_pid, 4200);
        assert_eq!(alerts[0].hop_depth, 0);
        assert_eq!(alerts[0].source, TaintSource::SensitiveInodeAccess);
    }

    #[test]
    fn fork_propagates_taint_to_descendant_and_exit_cleans_up() {
        let mut t = TaintTracker::new();
        t.mark_tainted(
            5000,
            "sh",
            TaintSource::InMemoryRwxStaging,
            "mmap_anon_rwx".into(),
            10_000,
        );
        t.on_fork(5000, 5001, 11_000);
        t.on_fork(5001, 5002, 12_000);
        t.on_exit(5000);

        t.on_connect(5002, 1000, "curl", "203.0.113.9:8443", 13_000);
        let alerts = t.drain();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].actor_pid, 5002);
        assert_eq!(alerts[0].origin_pid, 5000);
        assert_eq!(alerts[0].hop_depth, 2);
        assert_eq!(alerts[0].source, TaintSource::InMemoryRwxStaging);

        t.on_exit(5002);
        t.on_connect(5002, 1000, "curl", "203.0.113.9:8443", 14_000);
        assert!(t.drain().is_empty());
    }

    #[test]
    fn expired_taint_does_not_alert() {
        let mut t = TaintTracker::new();
        t.mark_tainted(
            6000,
            "cat",
            TaintSource::SensitiveInodeAccess,
            "inode 1:2".into(),
            1_000,
        );
        t.on_connect(
            6000,
            1000,
            "cat",
            "198.51.100.77:80",
            1_000 + TAINT_TTL_NS + 1,
        );
        assert!(t.drain().is_empty());
    }
}

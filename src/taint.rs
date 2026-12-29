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
pub const MAX_TAINTED_PER_ORIGIN: usize = 512;

/// Baseline time-to-live for a taint mark (15 minutes in nanoseconds). Kept as
/// the documented baseline; the live expiry is per-source via
/// [`TaintSource::ttl_ns`], which extends high-confidence marks to 24 hours.
#[allow(dead_code)]
pub const TAINT_TTL_NS: u64 = 15 * 60 * 1_000_000_000;

/// Extended 24-hour TTL for high-confidence compromise signals (guarded key access,
/// RWX shellcode staging, ptrace injection) so low-and-slow APT/AI actors cannot
/// wash taint by sleeping 16 minutes. Exited PIDs are still freed immediately.
pub const HIGH_RISK_TAINT_TTL_NS: u64 = 24 * 3600 * 1_000_000_000;

/// Maximum fork-chain propagation depth to prevent runaway lineage graphs.
pub const MAX_TAINT_HOPS: u8 = 16;

/// Why a process lineage was marked tainted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintSource {
    /// Process accessed a guarded or sensitive inode (metadata-only).
    SensitiveInodeAccess,
    /// Process staged RWX memory (`mprotect(RWX)` or anonymous `mmap(RWX)`).
    InMemoryRwxStaging,
    /// Another process attached to this PID via `ptrace` (T1055.008 code injection risk).
    PtraceInjection,
}

impl TaintSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SensitiveInodeAccess => "sensitive_inode_access",
            Self::InMemoryRwxStaging => "in_memory_rwx_staging",
            Self::PtraceInjection => "ptrace_injection",
        }
    }

    /// Return the TTL for this taint source (24h for high-confidence compromise).
    pub fn ttl_ns(self) -> u64 {
        match self {
            Self::SensitiveInodeAccess | Self::InMemoryRwxStaging | Self::PtraceInjection => {
                HIGH_RISK_TAINT_TTL_NS
            }
        }
    }

    /// WARDEN-V6-19: Distinct eviction priority tiers (lower = evicted first) so
    /// a mass flood of RWX `mprotect` processes cannot wash out higher-severity
    /// `SensitiveInodeAccess` or `PtraceInjection` taints.
    pub fn eviction_priority(self) -> u8 {
        match self {
            Self::InMemoryRwxStaging => 1,
            Self::SensitiveInodeAccess => 2,
            Self::PtraceInjection => 3,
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
    evictions_total: u64,
    pending_dropped_total: u64,
    dropped_quota_total: u64,
    last_proc_gc_ns: u64,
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

    /// Total entries forcefully evicted due to reaching `MAX_TAINTED_PIDS`.
    pub fn evictions_total(&self) -> u64 {
        self.evictions_total
    }

    /// Total pending exfiltration alerts dropped when the bounded pending queue saturated.
    pub fn pending_dropped_total(&self) -> u64 {
        self.pending_dropped_total
    }

    /// R20-T1-05: Total taint insertions/forks dropped due to per-origin quota saturation.
    #[allow(dead_code)]
    pub fn dropped_quota_total(&self) -> u64 {
        self.dropped_quota_total
    }

    /// Evict expired taint entries and enforce `MAX_TAINTED_PIDS`.
    fn gc(&mut self, now_ns: u64) {
        self.entries
            .retain(|_, rec| now_ns.saturating_sub(rec.tainted_ts_ns) <= rec.source.ttl_ns());
        self.connect_cooldowns
            .retain(|_, ts| now_ns.saturating_sub(*ts) < TAINT_CONNECT_COOLDOWN_NS);
        if self.entries.len() >= MAX_TAINTED_PIDS {
            // RASA-083: Cap per-origin_pid taints so one fork-bomb origin cannot starve
            // unrelated compromised lineages before global priority eviction runs.
            const MAX_TAINTED_PER_ORIGIN: usize = 512;
            let mut by_origin: HashMap<u32, Vec<(u8, u64, u32)>> = HashMap::new();
            for (&pid, rec) in &self.entries {
                by_origin.entry(rec.origin_pid).or_default().push((
                    rec.hop_depth,
                    rec.tainted_ts_ns,
                    pid,
                ));
            }
            for (_orig, mut list) in by_origin {
                if list.len() > MAX_TAINTED_PER_ORIGIN {
                    list.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    let drop_n = list.len() - MAX_TAINTED_PER_ORIGIN;
                    for (_, _, pid) in list.into_iter().take(drop_n) {
                        if self.entries.remove(&pid).is_some() {
                            self.evictions_total = self.evictions_total.saturating_add(1);
                        }
                    }
                }
            }
        }
        // R20-T1-02: Rate-limit the `/proc/<pid>/stat` liveness sweep to at most once
        // per second so sustained table-full churn cannot stall the ring loop on /proc I/O.
        if self.entries.len() >= MAX_TAINTED_PIDS
            && (now_ns == 0
                || self.last_proc_gc_ns == 0
                || now_ns.saturating_sub(self.last_proc_gc_ns) >= 1_000_000_000)
        {
            self.last_proc_gc_ns = now_ns;
            // WARDEN-V6-19 + W8-L08: Reclaim only PIDs that are provably reused
            // (live `/proc/<pid>/stat` starttime != expected_st) so synthetic test
            // entries or transient `/proc` read glitches do not strip active taints.
            self.entries.retain(|&pid, rec| {
                let Some(expected_st) = rec.starttime else {
                    return true;
                };
                crate::events::starttime_of(pid).is_none_or(|live| live == expected_st)
            });
        }
        if self.entries.len() >= MAX_TAINTED_PIDS {
            // WARDEN-V6-19: Evict lowest-priority tier (`InMemoryRwxStaging` < `SensitiveInodeAccess`
            // < `PtraceInjection`), deepest fork hop, and oldest timestamp first.
            let mut by_priority: Vec<(u8, std::cmp::Reverse<u8>, u64, u32)> = self
                .entries
                .iter()
                .map(|(&pid, rec)| {
                    (
                        rec.source.eviction_priority(),
                        std::cmp::Reverse(rec.hop_depth),
                        rec.tainted_ts_ns,
                        pid,
                    )
                })
                .collect();
            by_priority.sort_unstable();
            let evict_count = (MAX_TAINTED_PIDS / 4).max(1);
            for (_, _, _, pid) in by_priority.into_iter().take(evict_count) {
                if self.entries.remove(&pid).is_some() {
                    self.evictions_total = self.evictions_total.saturating_add(1);
                }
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
        // W8-L08: Preserve existing origin/hop_depth when re-tainting a live process
        // with equal or lower priority taint source so attackers cannot launder hops.
        if let Some(existing) = self.entries.get_mut(&pid) {
            let pid_reused = match (existing.starttime, starttime) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if !pid_reused && existing.source.eviction_priority() >= source.eviction_priority() {
                existing.tainted_ts_ns = existing.tainted_ts_ns.max(ts_ns);
                if existing.starttime.is_none() {
                    existing.starttime = starttime;
                }
                return;
            }
        }
        self.mark_tainted_anchored_with_origin(pid, starttime, pid, comm, source, detail, ts_ns);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mark_tainted_anchored_with_origin(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        origin_pid: u32,
        comm: &str,
        source: TaintSource,
        detail: String,
        ts_ns: u64,
    ) {
        if pid <= 1 {
            return;
        }
        // R15-M-02 + R20-T1-05: Enforce per-origin taint cap, but allow high-priority
        // `PtraceInjection` to evict the oldest lower-priority entry from the same origin
        // so fork spam from a compromised process cannot blind ptrace injection tracking.
        if !self.entries.contains_key(&pid) {
            let origin_count = self
                .entries
                .values()
                .filter(|r| r.origin_pid == origin_pid)
                .count();
            if origin_count >= MAX_TAINTED_PER_ORIGIN {
                if source == TaintSource::PtraceInjection {
                    if let Some(evict_pid) = self
                        .entries
                        .iter()
                        .filter(|(_, r)| {
                            r.origin_pid == origin_pid && r.source != TaintSource::PtraceInjection
                        })
                        .min_by_key(|(_, r)| {
                            (
                                r.source.eviction_priority(),
                                std::cmp::Reverse(r.hop_depth),
                                r.tainted_ts_ns,
                            )
                        })
                        .map(|(&p, _)| p)
                    {
                        self.entries.remove(&evict_pid);
                        self.evictions_total = self.evictions_total.saturating_add(1);
                    } else {
                        self.dropped_quota_total = self.dropped_quota_total.saturating_add(1);
                        return;
                    }
                } else {
                    self.dropped_quota_total = self.dropped_quota_total.saturating_add(1);
                    return;
                }
            }
        }
        if self.entries.len() >= MAX_TAINTED_PIDS {
            self.gc(ts_ns);
        }
        if let Some(existing) = self.entries.get_mut(&pid) {
            let pid_reused = match (existing.starttime, starttime) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if !pid_reused && existing.source.eviction_priority() >= source.eviction_priority() {
                existing.tainted_ts_ns = existing.tainted_ts_ns.max(ts_ns);
                if existing.starttime.is_none() {
                    existing.starttime = starttime;
                }
                return;
            }
        }
        self.entries.insert(
            pid,
            TaintRecord {
                source,
                origin_pid,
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
        if ts_ns.saturating_sub(parent.tainted_ts_ns) > parent.source.ttl_ns() {
            self.entries.remove(&parent_pid);
            return;
        }
        // R8-M-05: Preserve higher-priority existing child taint (unless PID was reused).
        if let Some(existing) = self.entries.get(&child_pid) {
            let pid_reused = match (existing.starttime, child_starttime) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if !pid_reused
                && existing.source.eviction_priority() >= parent.source.eviction_priority()
            {
                return;
            }
        }
        // R20-T1-01: Enforce `MAX_TAINTED_PER_ORIGIN` on fork propagation too so
        // a single tainted fork-bomb origin cannot bypass the per-origin quota and
        // evict unrelated compromised lineages.
        if !self.entries.contains_key(&child_pid) {
            let origin_count = self
                .entries
                .values()
                .filter(|r| r.origin_pid == parent.origin_pid)
                .count();
            if origin_count >= MAX_TAINTED_PER_ORIGIN {
                // R30-T3-02: Never leave the newly forked child untainted when a
                // tainted origin saturates its 512-slot quota with idle children.
                // Evict the lowest-priority / deepest-hop / oldest non-origin
                // descendant of the SAME origin_pid so the active newest child
                // inherits taint while still enforcing the per-origin memory cap.
                let victim = self
                    .entries
                    .iter()
                    .filter(|(&k, r)| {
                        r.origin_pid == parent.origin_pid
                            && k != parent.origin_pid
                            && k != parent_pid
                    })
                    .min_by_key(|(&k, r)| {
                        (
                            r.source.eviction_priority(),
                            std::cmp::Reverse(r.hop_depth),
                            r.tainted_ts_ns,
                            k,
                        )
                    })
                    .map(|(&k, _)| k);
                if let Some(vk) = victim {
                    self.entries.remove(&vk);
                    self.dropped_quota_total = self.dropped_quota_total.saturating_add(1);
                } else {
                    self.dropped_quota_total = self.dropped_quota_total.saturating_add(1);
                    return;
                }
            }
        }
        // Clamp hop_depth at MAX_TAINT_HOPS instead of dropping taint so deep
        // container/CI fork chains cannot silently shed taint tracking.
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
                hop_depth: parent.hop_depth.saturating_add(1).min(MAX_TAINT_HOPS),
                tainted_ts_ns: parent.tainted_ts_ns,
                starttime: child_starttime,
            },
        );
    }

    /// Remove exited process from the taint table and per-PID connect cooldowns.
    /// When `starttime` is supplied, refuse to clear an entry that clearly belongs
    /// to a newer recycled process on the same PID.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        if let Some(rec) = self.entries.get(&pid) {
            // R30-T3-05 / R22-T2-06: Never let an unanchored `on_exit(pid, None)` or
            // mismatched starttime wipe a live starttime-anchored taint record.
            if let Some(stored_st) = rec.starttime {
                if starttime != Some(stored_st) {
                    return;
                }
            }
        }
        self.entries.remove(&pid);
        self.connect_cooldowns.retain(|(p, _), _| *p != pid);
    }

    /// Propagate cross-process taint into `target_pid` when `actor_pid` attaches
    /// via `ptrace` (defeats in-memory code injection into authorized binaries).
    pub fn on_ptrace_attach(
        &mut self,
        actor_pid: u32,
        target_pid: u32,
        target_starttime: Option<u64>,
        actor_comm: &str,
        ts_ns: u64,
    ) {
        if target_pid <= 1 || actor_pid == target_pid {
            return;
        }
        let detail = format!("ptrace_from_pid={}({})", actor_pid, actor_comm);
        self.mark_tainted_anchored_with_origin(
            target_pid,
            target_starttime,
            actor_pid,
            actor_comm,
            TaintSource::PtraceInjection,
            detail,
            ts_ns,
        );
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
        if ts_ns.saturating_sub(rec.tainted_ts_ns) > rec.source.ttl_ns() {
            self.entries.remove(&pid);
            return;
        }
        let cd_key = (pid, dest.to_string());
        if let Some(&last_ns) = self.connect_cooldowns.get(&cd_key) {
            if ts_ns > 0 && ts_ns.saturating_sub(last_ns) < TAINT_CONNECT_COOLDOWN_NS {
                return;
            }
        }

        // Bound pending alert queue defensively with priority-aware eviction.
        if self.pending.len() >= 128 {
            let incoming_prio = rec.source.eviction_priority();
            if let Some((drop_idx, min_prio)) = self
                .pending
                .iter()
                .enumerate()
                .min_by_key(|(_, a)| a.source.eviction_priority())
                .map(|(i, a)| (i, a.source.eviction_priority()))
            {
                if min_prio < incoming_prio {
                    self.pending.swap_remove(drop_idx);
                    self.pending_dropped_total = self.pending_dropped_total.saturating_add(1);
                } else {
                    self.pending_dropped_total = self.pending_dropped_total.saturating_add(1);
                    return;
                }
            } else {
                self.pending_dropped_total = self.pending_dropped_total.saturating_add(1);
                return;
            }
        }

        // R12-M-10: Record cooldown ONLY after pending-queue admission succeeds.
        if self.connect_cooldowns.len() >= MAX_CONNECT_COOLDOWNS {
            self.connect_cooldowns
                .retain(|_, ts| ts_ns.saturating_sub(*ts) < TAINT_CONNECT_COOLDOWN_NS);
            if self.connect_cooldowns.len() >= MAX_CONNECT_COOLDOWNS {
                let evict_n = (self.connect_cooldowns.len() / 4).max(1);
                let mut entries: Vec<(u64, (u32, String))> = self
                    .connect_cooldowns
                    .iter()
                    .map(|(k, &ts)| (ts, k.clone()))
                    .collect();
                entries.sort_unstable();
                for (_, k) in entries.into_iter().take(evict_n) {
                    self.connect_cooldowns.remove(&k);
                }
            }
        }
        self.connect_cooldowns.insert(cd_key, ts_ns);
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
        t.on_exit(5000, None);

        t.on_connect(5002, 1000, "curl", "203.0.113.9:8443", 13_000);
        let alerts = t.drain();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].actor_pid, 5002);
        assert_eq!(alerts[0].origin_pid, 5000);
        assert_eq!(alerts[0].hop_depth, 2);
        assert_eq!(alerts[0].source, TaintSource::InMemoryRwxStaging);

        t.on_exit(5002, None);
        t.on_connect(5002, 1000, "curl", "203.0.113.9:8443", 14_000);
        assert!(t.drain().is_empty());
    }

    #[test]
    fn deep_fork_chain_clamps_hop_depth_without_dropping_taint() {
        let mut tracker = TaintTracker::new();
        let base_ts = 1_000_000_000u64;
        tracker.mark_tainted(
            100,
            "bash",
            TaintSource::SensitiveInodeAccess,
            "tls.key".into(),
            base_ts,
        );
        let mut prev = 100u32;
        for step in 1..=22u32 {
            let child = 100 + step;
            tracker.on_fork(prev, child, base_ts + u64::from(step) * 1000);
            prev = child;
        }
        tracker.on_connect(prev, 0, "curl", "198.51.100.44:443", base_ts + 50_000);
        let alerts = tracker.drain();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].hop_depth, MAX_TAINT_HOPS);
    }

    #[test]
    fn high_risk_taint_survives_low_and_slow_16min_sleep() {
        let mut tracker = TaintTracker::new();
        let t0 = 1_000_000_000u64;
        tracker.mark_tainted(
            500,
            "vault-helper",
            TaintSource::SensitiveInodeAccess,
            "tls.key".into(),
            t0,
        );
        // Sleep 2 hours (> old 15-min TTL, < 24h HIGH_RISK_TAINT_TTL_NS)
        let two_hours = 2 * 3600 * 1_000_000_000u64;
        tracker.on_connect(
            500,
            1000,
            "vault-helper",
            "198.51.100.44:443",
            t0 + two_hours,
        );
        let alerts = tracker.drain();
        assert_eq!(alerts.len(), 1);
    }

    #[test]
    fn ptrace_injection_taints_target_process_for_exfil_detection() {
        let mut tracker = TaintTracker::new();
        let t0 = 1_000_000_000u64;
        // Attacker pid 777 injects into authorized daemon pid 888
        tracker.on_ptrace_attach(777, 888, Some(42), "injector", t0);
        // Authorized daemon pid 888 later dials an external C2 IP
        tracker.on_connect_anchored(
            888,
            Some(42),
            999,
            "vault",
            "203.0.113.55:443",
            t0 + 5_000_000,
        );
        let alerts = tracker.drain();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].source, TaintSource::PtraceInjection);
        assert_eq!(alerts[0].actor_pid, 888);
    }

    #[test]
    fn wave6_ptrace_origin_cap_and_fork_preserves_higher_priority() {
        let mut t = TaintTracker::new();
        let t0 = 1_000_000_000u64;
        // R15-M-02: Single ptrace injector actor cannot taint more than MAX_TAINTED_PER_ORIGIN targets.
        for i in 0..(MAX_TAINTED_PER_ORIGIN as u32 + 50) {
            t.on_ptrace_attach(
                777,
                10_000 + i,
                Some(i as u64 + 1),
                "injector",
                t0 + i as u64,
            );
        }
        let injected_count = t.entries.values().filter(|r| r.origin_pid == 777).count();
        assert_eq!(injected_count, MAX_TAINTED_PER_ORIGIN);

        // R8-M-05: Fork from lower-priority parent must not overwrite higher-priority child taint.
        let mut t2 = TaintTracker::new();
        t2.mark_tainted_anchored(
            200,
            Some(10),
            "sh",
            TaintSource::InMemoryRwxStaging,
            "low".into(),
            t0,
        );
        t2.mark_tainted_anchored(
            201,
            Some(20),
            "vault",
            TaintSource::PtraceInjection,
            "high".into(),
            t0,
        );
        t2.on_fork_anchored(200, Some(10), 201, Some(20), t0 + 100);
        assert_eq!(t2.entries[&201].source, TaintSource::PtraceInjection);
        assert_eq!(t2.entries[&201].origin_detail, "high");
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
            1_000 + HIGH_RISK_TAINT_TTL_NS + 1,
        );
        assert!(t.drain().is_empty());
    }
}

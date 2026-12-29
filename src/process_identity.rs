//! process_identity.rs — Unified Process Identity & Lifecycle Engine.
//!
//! Single source of truth for process identity across all Warden detection,
//! correlation, anomaly, ransomware, and incident engines.
//!
//! Canonical identity tracks:
//! * `ProcessKey` (`(pid, starttime)` anchored against PID reuse),
//! * `ParentIdentity` + bidirectional parent ↔ child graph (up to 64 children/node),
//! * `pid_ns` (Linux PID namespace inode),
//! * `ExeInode` (`(dev, ino)` of the executable),
//! * `cgroup` + parsed `ContainerContext` (`runtime`, `container_id`, `k8s_pod_uid`),
//! * Full lifecycle state (`Active` / `Exited` with 5-minute forensic retention),
//!   `exec_count`, and `fork_count`.
//!
//! Pre-detection contract: `ingest_kernel_event()` runs BEFORE any detection
//! judge in `Detector::judge()`, ensuring every downstream engine sees the
//! exact same canonical identity, anchored `starttime`, and multi-hop ancestry
//! without reconstructing process state independently.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;

use serde::Serialize;

use crate::detect::ProcessInfo;
use crate::events::{Event, ExeIdentity, Kind};
use crate::fleet_context::{
    enrich_k8s_workload_from_proc, parse_container_context, ContainerContext,
};
use crate::lineage::AncestorHop;

/// Hard bound on tracked process identities in memory.
const MAX_TRACKED_PROCESSES: usize = 8192;
/// H-17: Hard cap on tracked children per parent process to prevent unbounded
/// Vec growth under fork-storm or long-lived supervisor daemons.
const MAX_CHILDREN_PER_PARENT: usize = 256;
/// Maximum child links retained per parent process.
const MAX_CHILDREN_PER_PROCESS: usize = 64;
/// Maximum ancestor hops walked upward.
const MAX_ANCESTRY_HOPS: usize = 8;
/// Forensic retention window for exited processes (5 minutes) so short-lived
/// shells/wrappers (`nginx -> sh [exited] -> curl`) keep intact lineage.
const EXITED_RETENTION_NS: u64 = 300_000_000_000;

/// Stable, PID-reuse-safe process key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProcessKey {
    /// Measured `(pid, starttime)` identity — immune to kernel PID recycling.
    Anchored { pid: u32, starttime: u64 },
    /// Temporary unanchored key when `/proc/<pid>/stat` was unreadable.
    Unanchored { pid: u32 },
}

impl ProcessKey {
    pub fn from_parts(pid: u32, starttime: Option<u64>) -> Self {
        match starttime {
            Some(st) => Self::Anchored { pid, starttime: st },
            None => Self::Unanchored { pid },
        }
    }

    pub fn pid(self) -> u32 {
        match self {
            Self::Anchored { pid, .. } | Self::Unanchored { pid } => pid,
        }
    }

    pub fn starttime(self) -> Option<u64> {
        match self {
            Self::Anchored { starttime, .. } => Some(starttime),
            Self::Unanchored { .. } => None,
        }
    }
}

/// Executable backing-file device and inode identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ExeInode {
    pub dev: u64,
    pub ino: u64,
}

/// Resolved parent process identity snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParentIdentity {
    pub key: ProcessKey,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

/// Process lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Active,
    Exited { exit_ts_ns: u64 },
}

/// Lifecycle transition event kind.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleTransition {
    Fork,
    Exec,
    Exit,
    Observed,
}

/// Canonical, single-source-of-truth process identity record.
#[derive(Debug, Clone, Serialize)]
pub struct CanonicalProcessIdentity {
    pub key: ProcessKey,
    pub ppid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentIdentity>,
    pub uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid_ns: Option<u64>,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_inode: Option<ExeInode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerContext>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub exec_count: u32,
    pub fork_count: u32,
    pub children: Vec<ProcessKey>,
    pub lifecycle: LifecycleState,
    /// RASA-075: Sticky workload-origin tags (`web_server`, `db_server`,
    /// `ai_agent`, `pkg_manager`) propagated across fork/exec past the 8-hop cap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sticky_origins: Vec<&'static str>,
}

impl CanonicalProcessIdentity {
    /// Convert back to Warden's wire `ProcessInfo` without re-reading `/proc`.
    #[allow(dead_code)]
    pub fn to_process_info(&self) -> ProcessInfo {
        ProcessInfo {
            pid: self.key.pid(),
            ppid: self.ppid,
            uid: self.uid,
            comm: self.comm.clone(),
            exe: self.exe.clone(),
            cmdline: self.cmdline.clone(),
            cgroup: self.cgroup.clone(),
            starttime: self.key.starttime(),
        }
    }
}

/// Parse a Linux namespace symlink target like `"pid:[4026531836]"` into its inode number.
pub fn parse_ns_symlink(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("pid:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

fn classify_sticky_origins(exe: Option<&str>) -> Vec<&'static str> {
    let mut out = Vec::new();
    merge_sticky_origins(&mut out, exe);
    out
}

fn merge_sticky_origins(out: &mut Vec<&'static str>, exe: Option<&str>) {
    // Origin tags come only from the verified executable basename. `comm` is
    // settable via `prctl(PR_SET_NAME)` and must never mint sticky origins; a
    // process whose exe cannot be read simply gains no new tag (inherited tags
    // still propagate through the parent chain).
    let Some(raw) = exe else {
        return;
    };
    let path = raw.strip_suffix(" (deleted)").unwrap_or(raw);
    let base = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let check = |name: &str| -> Option<&'static str> {
        if matches!(
            name,
            "nginx"
                | "apache2"
                | "httpd"
                | "caddy"
                | "haproxy"
                | "envoy"
                | "lighttpd"
                | "gunicorn"
                | "uvicorn"
                | "puma"
        ) || name.starts_with("php-fpm")
        {
            Some("web_server")
        } else if matches!(
            name,
            "postgres" | "postmaster" | "mysqld" | "mariadbd" | "mongod" | "redis-server"
        ) {
            Some("db_server")
        } else if matches!(
            name,
            "ollama" | "vllm" | "langchain" | "crewai" | "claude" | "codex" | "mcp"
        ) {
            Some("ai_agent")
        } else if matches!(
            name,
            "dpkg"
                | "apt"
                | "apt-get"
                | "pip"
                | "pip3"
                | "npm"
                | "yarn"
                | "pnpm"
                | "cargo"
                | "gem"
                | "dnf"
                | "yum"
                | "rpm"
        ) {
            Some("pkg_manager")
        } else {
            None
        }
    };
    if let Some(tag) = check(base.as_str()) {
        if !out.contains(&tag) {
            out.push(tag);
        }
    }
}

/// Best-effort read of `/proc/<pid>/ns/pid` namespace inode (never panics).
fn read_pid_ns_inode(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let link = std::fs::read_link(format!("/proc/{pid}/ns/pid")).ok()?;
    parse_ns_symlink(link.to_str()?)
}

/// Unified Process Identity & Lifecycle Engine.
#[derive(Debug, Default)]
pub struct ProcessIdentityEngine {
    /// All active + recently exited process records keyed by `ProcessKey`.
    records: HashMap<ProcessKey, CanonicalProcessIdentity>,
    /// Fast lookup from currently active `pid -> ProcessKey`.
    active_by_pid: HashMap<u32, ProcessKey>,
    /// Removed `records` entries since the last hash-table compaction. Every
    /// removal leaves a hashbrown tombstone; tracking churn lets
    /// `compact_records_if_needed` rebuild the table before tombstones exhaust
    /// usable capacity and force an oversized resize.
    tombstone_debt: usize,
}

impl ProcessIdentityEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap canonical identities for all pre-existing processes running
    /// before Warden started by scanning `/proc/<pid>` once (bounded by
    /// `MAX_ACTIVE_PROCESSES`) and linking the full parent↔child graph.
    pub fn bootstrap_from_proc(&mut self, now_ns: u64) -> usize {
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return 0;
        };
        let mut loaded = 0usize;
        let mut pids = Vec::new();
        for entry in rd.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Ok(pid) = name.parse::<u32>() {
                if pid > 0 {
                    pids.push(pid);
                }
            }
            if pids.len() >= MAX_TRACKED_PROCESSES {
                break;
            }
        }

        for &pid in &pids {
            let Some((ppid, comm, starttime)) = read_proc_stat_identity(pid) else {
                continue;
            };
            // Verify TGID == pid so worker threads are never indexed as standalone processes,
            // and extract the real UID from `/proc/<pid>/status`.
            let Some((tgid, uid)) = read_proc_status_tgid_uid(pid) else {
                continue;
            };
            if tgid != pid {
                continue;
            }
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            let cgroup = crate::events::cgroup_of(pid);
            let mut container = cgroup.as_deref().and_then(parse_container_context);
            if let Some(ref mut cctx) = container {
                enrich_k8s_workload_from_proc(cctx, pid);
            }
            let pid_ns = read_pid_ns_inode(pid);
            let exe_inode = stat_proc_exe_inode(pid);
            // R22-T2-05 / R28-T3-06: Re-verify starttime after reading all /proc/<pid>
            // attributes so a recycled PID cannot splice attributes across processes.
            let st_after = crate::events::starttime_of(pid);
            if st_after != Some(starttime) {
                continue;
            }
            let key = ProcessKey::Anchored { pid, starttime };

            let sticky_origins = classify_sticky_origins(exe.as_deref());
            self.active_by_pid.insert(pid, key);
            self.records.insert(
                key,
                CanonicalProcessIdentity {
                    key,
                    ppid,
                    parent: None,
                    uid,
                    pid_ns,
                    comm,
                    exe,
                    exe_inode,
                    cmdline: None,
                    cgroup,
                    container,
                    first_seen_ns: now_ns,
                    last_seen_ns: now_ns,
                    exec_count: 1,
                    fork_count: 0,
                    children: Vec::new(),
                    lifecycle: LifecycleState::Active,
                    sticky_origins,
                },
            );
            loaded += 1;
        }

        // Second pass: resolve parent ParentIdentity and populate parent.children
        let keys: Vec<(ProcessKey, u32)> = self.records.values().map(|r| (r.key, r.ppid)).collect();
        for (child_key, ppid) in keys {
            if ppid > 0 {
                if let Some(&parent_key) = self.active_by_pid.get(&ppid) {
                    if parent_key != child_key {
                        let parent_id = self.records.get(&parent_key).map(|pr| ParentIdentity {
                            key: parent_key,
                            comm: pr.comm.clone(),
                            exe: pr.exe.clone(),
                        });
                        if let Some(rec) = self.records.get_mut(&child_key) {
                            rec.parent = parent_id;
                        }
                        if let Some(prec) = self.records.get_mut(&parent_key) {
                            if prec.children.len() < MAX_CHILDREN_PER_PARENT
                                && !prec.children.contains(&child_key)
                            {
                                prec.children.push(child_key);
                            }
                        }
                    }
                }
            }
        }
        loaded
    }

    /// Pre-detection lightweight ingestion from a raw decoded kernel `Event`.
    /// Updates `last_seen_ns`, `comm`, `exe_inode`, and `exec_count` in O(1)
    /// WITHOUT issuing extra `/proc` reads (preserving Warden's `/proc` budget).
    pub fn ingest_kernel_event(&mut self, e: &Event) {
        if matches!(e.kind, Kind::ProcFork) && e.target_pid > 0 {
            let child_pid = e.target_pid;
            // Never overwrite an already-anchored active process with an unanchored fork seed.
            if matches!(
                self.active_by_pid.get(&child_pid),
                Some(ProcessKey::Anchored { .. })
            ) {
                return;
            }
            let parent_key = self.active_by_pid.get(&e.actor_pid).copied();
            self.ensure_capacity(e.ts_ns);
            let child_key = ProcessKey::Unanchored { pid: child_pid };
            // W4-M07: Replace any stale Unanchored entry on PID reuse instead of
            // inheriting old parent/uid/comm/sticky_origins via `or_insert_with`.
            if self.records.remove(&child_key).is_some() {
                self.tombstone_debt = self.tombstone_debt.saturating_add(1);
            }
            self.active_by_pid.insert(child_pid, child_key);
            let mut inherited_uid = e.actor_uid;
            let mut inherited_origins: Vec<&'static str> = Vec::new();
            let parent_id = parent_key.and_then(|pk| {
                self.records.get_mut(&pk).map(|prec| {
                    if inherited_uid == 0 && prec.uid != 0 {
                        inherited_uid = prec.uid;
                    }
                    for &tag in &prec.sticky_origins {
                        if !inherited_origins.contains(&tag) {
                            inherited_origins.push(tag);
                        }
                    }
                    prec.fork_count = prec.fork_count.saturating_add(1);
                    prec.last_seen_ns = e.ts_ns.max(prec.last_seen_ns);
                    if prec.children.len() < MAX_CHILDREN_PER_PARENT
                        && !prec.children.contains(&child_key)
                    {
                        prec.children.push(child_key);
                    }
                    ParentIdentity {
                        key: pk,
                        comm: prec.comm.clone(),
                        exe: prec.exe.clone(),
                    }
                })
            });
            self.records
                .entry(child_key)
                .or_insert_with(|| CanonicalProcessIdentity {
                    key: child_key,
                    ppid: e.actor_pid,
                    parent: parent_id,
                    uid: inherited_uid,
                    pid_ns: None,
                    comm: e.comm.clone(),
                    exe: None,
                    exe_inode: None,
                    cmdline: None,
                    cgroup: None,
                    container: None,
                    first_seen_ns: e.ts_ns,
                    last_seen_ns: e.ts_ns,
                    exec_count: 0,
                    fork_count: 1,
                    children: Vec::new(),
                    lifecycle: LifecycleState::Active,
                    sticky_origins: inherited_origins,
                });
            return;
        }
        if matches!(e.kind, Kind::ProcExit) && e.actor_pid > 0 {
            self.record_exit(e.actor_pid, e.ts_ns);
            return;
        }
        let pid = e.actor_pid;
        if pid == 0 {
            return;
        }
        let kernel_inode = e.actor_exe_file.map(|id: ExeIdentity| ExeInode {
            dev: id.dev,
            ino: id.ino,
        });

        if let Some(&existing_key) = self.active_by_pid.get(&pid) {
            if let Some(rec) = self.records.get_mut(&existing_key) {
                rec.last_seen_ns = e.ts_ns.max(rec.last_seen_ns);
                // R28-T3-05: Preserve canonical thread-group leader comm (RC7-267)
                // across non-Exec events so worker prctl(PR_SET_NAME) cannot spoof lineage.
                if !e.comm.is_empty() && (rec.comm.is_empty() || matches!(e.kind, Kind::Exec)) {
                    rec.comm = e.comm.clone();
                }
                if let Some(ino) = kernel_inode {
                    rec.exe_inode = Some(ino);
                }
                if matches!(e.kind, Kind::Exec) {
                    rec.exec_count = rec.exec_count.saturating_add(1);
                    if !e.filename.is_empty() {
                        rec.exe = Some(e.filename.clone());
                    }
                }
                return;
            }
        }

        // First sighting of this PID before `/proc` enrichment: seed an
        // unanchored record that will upgrade cleanly once `upsert_process` runs.
        self.ensure_capacity(e.ts_ns);
        let key = ProcessKey::Unanchored { pid };
        let seed_exe = if matches!(e.kind, Kind::Exec) && !e.filename.is_empty() {
            Some(e.filename.clone())
        } else {
            None
        };
        let rec = CanonicalProcessIdentity {
            key,
            ppid: e.actor_ppid,
            parent: None,
            uid: e.actor_uid,
            pid_ns: None,
            comm: e.comm.clone(),
            exe: seed_exe.clone(),
            exe_inode: kernel_inode,
            cmdline: None,
            cgroup: None,
            container: None,
            first_seen_ns: e.ts_ns,
            last_seen_ns: e.ts_ns,
            exec_count: u32::from(matches!(e.kind, Kind::Exec)),
            fork_count: 0,
            children: Vec::new(),
            lifecycle: LifecycleState::Active,
            sticky_origins: classify_sticky_origins(seed_exe.as_deref()),
        };
        self.records.insert(key, rec);
        self.active_by_pid.insert(pid, key);
    }

    /// Upsert a full enriched [`ProcessInfo`] (from `exec`, `fork`, or `/proc`
    /// enrichment), handling PID-reuse transitions, parent ↔ child linking,
    /// `pid_ns` capture, `exe_inode` capture, and `ContainerContext` parsing.
    pub fn upsert_process(
        &mut self,
        proc: &ProcessInfo,
        transition: LifecycleTransition,
        kernel_inode: Option<ExeInode>,
        ts_ns: u64,
    ) -> CanonicalProcessIdentity {
        let pid = proc.pid;
        let new_key = ProcessKey::from_parts(pid, proc.starttime);

        // Detect PID reuse or unanchored -> anchored upgrade on the same PID.
        let mut inherited_exec_count = 0u32;
        let mut inherited_fork_count = 0u32;
        let mut inherited_children: Vec<ProcessKey> = Vec::new();
        let mut inherited_first_seen = ts_ns;
        let mut inherited_pid_ns: Option<u64> = None;
        let mut inherited_sticky_origins: Vec<&'static str> = Vec::new();

        if let Some(&prev_key) = self.active_by_pid.get(&pid) {
            // R28-T3-04: Never blindly conflate two `ProcessKey::Unanchored { pid }`
            // records under hidepid=2 or transient /proc/<pid>/stat failures. Only
            // treat `(Unanchored, Unanchored)` as the same occupant when it is NOT
            // an Exec transition and none of (uid, ppid, exe_inode) changed.
            let unanchored_recycled = matches!(
                (prev_key, new_key),
                (ProcessKey::Unanchored { .. }, ProcessKey::Unanchored { .. })
            ) && self.records.get(&prev_key).is_some_and(|rec| {
                let cur_ino = kernel_inode.or_else(|| stat_proc_exe_inode(pid));
                matches!(transition, LifecycleTransition::Exec)
                    || rec.uid != proc.uid
                    || (proc.ppid > 0 && rec.ppid > 0 && rec.ppid != proc.ppid)
                    || (cur_ino.is_some() && rec.exe_inode.is_some() && cur_ino != rec.exe_inode)
            });
            if unanchored_recycled {
                // Drop stale unanchored occupant so lineage and sticky_origins never leak.
                if self.records.remove(&prev_key).is_some() {
                    self.tombstone_debt = self.tombstone_debt.saturating_add(1);
                }
                self.active_by_pid.remove(&pid);
            } else if prev_key == new_key {
                // Same process — refresh in place.
                if let Some(rec) = self.records.get_mut(&prev_key) {
                    rec.last_seen_ns = ts_ns.max(rec.last_seen_ns);
                    rec.uid = proc.uid;
                    if proc.ppid > 0 {
                        rec.ppid = proc.ppid;
                    }
                    // RC7-267: Only overwrite `rec.comm` on `Exec` / `Bootstrap` or when
                    // previously empty, preventing worker threads calling `prctl(PR_SET_NAME)`
                    // from clobbering the thread-group leader's canonical `comm`.
                    if !proc.comm.is_empty()
                        && (rec.comm.is_empty() || matches!(transition, LifecycleTransition::Exec))
                    {
                        rec.comm = proc.comm.clone();
                    }
                    if proc.exe.is_some() {
                        rec.exe = proc.exe.clone();
                    }
                    if proc.cmdline.is_some() {
                        rec.cmdline = proc.cmdline.clone();
                    }
                    // W8-L20: Only re-parse and enrich `rec.container` when `cgroup`
                    // actually changes (or `rec.container` is absent) so startup-seeded
                    // or previously enriched K8s metadata is preserved across events.
                    if proc.cgroup.is_some()
                        && (rec.cgroup != proc.cgroup || rec.container.is_none())
                    {
                        rec.cgroup = proc.cgroup.clone();
                        let mut parsed = proc.cgroup.as_deref().and_then(parse_container_context);
                        if let Some(ref mut cctx) = parsed {
                            crate::fleet_context::enrich_k8s_workload_from_proc(cctx, pid);
                        }
                        rec.container = parsed;
                    }
                    if let Some(ino) = kernel_inode.or_else(|| stat_proc_exe_inode(pid)) {
                        rec.exe_inode = Some(ino);
                    }
                    if rec.pid_ns.is_none() {
                        rec.pid_ns = read_pid_ns_inode(pid);
                    }
                    if matches!(transition, LifecycleTransition::Exec) {
                        rec.exec_count = rec.exec_count.saturating_add(1);
                    }
                    merge_sticky_origins(&mut rec.sticky_origins, proc.exe.as_deref());
                    return rec.clone();
                }
            } else {
                match (prev_key, new_key) {
                    // Unanchored seed upgrading to its measured Anchored key.
                    (ProcessKey::Unanchored { .. }, ProcessKey::Anchored { .. }) => {
                        if let Some(old) = self.records.remove(&prev_key) {
                            self.tombstone_debt = self.tombstone_debt.saturating_add(1);
                            inherited_exec_count = old.exec_count;
                            inherited_fork_count = old.fork_count;
                            inherited_children = old.children;
                            inherited_first_seen = if old.first_seen_ns > 0 {
                                old.first_seen_ns
                            } else {
                                ts_ns
                            };
                            inherited_pid_ns = old.pid_ns;
                            inherited_sticky_origins = old.sticky_origins;
                            // DEFECT-04: Rewrite every child's `parent.key` from the removed
                            // `Unanchored` key to `new_key` so `ancestry()` never breaks.
                            for child_key in &inherited_children {
                                if let Some(child_rec) = self.records.get_mut(child_key) {
                                    if let Some(ref mut par) = child_rec.parent {
                                        if par.key == prev_key {
                                            par.key = new_key;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // R22-T2-04 / R32-T2-05: Retain an active Anchored record on transient
                    // /proc/<pid>/stat read failure only when kernel_inode and Exec comm
                    // do not contradict the anchored occupant (preventing aliasing after missed exit).
                    (ProcessKey::Anchored { .. }, ProcessKey::Unanchored { .. }) => {
                        let same_occupant = self.records.get(&prev_key).is_some_and(|rec| {
                            let inode_mismatch = matches!(
                                (rec.exe_inode, kernel_inode),
                                (Some(a), Some(b)) if a != b
                            );
                            let exec_comm_mismatch =
                                matches!(transition, LifecycleTransition::Exec)
                                    && !proc.comm.is_empty()
                                    && !rec.comm.is_empty()
                                    && rec.comm != proc.comm;
                            !inode_mismatch && !exec_comm_mismatch
                        });
                        if same_occupant {
                            if let Some(rec) = self.records.get_mut(&prev_key) {
                                rec.last_seen_ns = ts_ns.max(rec.last_seen_ns);
                                return rec.clone();
                            }
                        } else if let Some(old) = self.records.get_mut(&prev_key) {
                            old.lifecycle = LifecycleState::Exited { exit_ts_ns: ts_ns };
                        }
                    }
                    // True PID reuse: mark previous anchored occupant as Exited
                    // and retain it in forensic storage so its children's lineage stays intact!
                    (ProcessKey::Anchored { .. }, ProcessKey::Anchored { .. }) => {
                        if let Some(old) = self.records.get_mut(&prev_key) {
                            old.lifecycle = LifecycleState::Exited { exit_ts_ns: ts_ns };
                        }
                    }
                    _ => {}
                }
            }
        }

        self.ensure_capacity(ts_ns);

        // Resolve parent identity & link bidirectional parent -> child edge.
        let parent_ident = if proc.ppid > 1 && proc.ppid != pid {
            if let Some(&parent_key) = self.active_by_pid.get(&proc.ppid) {
                if let Some(parent_rec) = self.records.get_mut(&parent_key) {
                    // Guard against PID reuse: parent must not have started after child.
                    let valid_order = match (parent_key.starttime(), new_key.starttime()) {
                        (Some(pst), Some(cst)) => pst <= cst,
                        _ => true,
                    };
                    if valid_order {
                        if parent_rec.children.len() < MAX_CHILDREN_PER_PROCESS
                            && !parent_rec.children.contains(&new_key)
                        {
                            parent_rec.children.push(new_key);
                            parent_rec.fork_count = parent_rec.fork_count.saturating_add(1);
                        }
                        Some(ParentIdentity {
                            key: parent_key,
                            comm: parent_rec.comm.clone(),
                            exe: parent_rec.exe.clone(),
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let container = proc.cgroup.as_deref().and_then(parse_container_context);
        let exe_inode = kernel_inode.or_else(|| stat_proc_exe_inode(pid));
        let pid_ns = inherited_pid_ns.or_else(|| read_pid_ns_inode(pid));
        let exec_count = inherited_exec_count
            .saturating_add(u32::from(matches!(transition, LifecycleTransition::Exec)));

        let mut sticky_origins: Vec<&'static str> = inherited_sticky_origins;
        if let Some(ref p) = parent_ident {
            if let Some(prec) = self.records.get(&p.key) {
                for &tag in &prec.sticky_origins {
                    if !sticky_origins.contains(&tag) {
                        sticky_origins.push(tag);
                    }
                }
            }
        }
        merge_sticky_origins(&mut sticky_origins, proc.exe.as_deref());

        let rec = CanonicalProcessIdentity {
            key: new_key,
            ppid: proc.ppid,
            parent: parent_ident,
            uid: proc.uid,
            pid_ns,
            comm: proc.comm.clone(),
            exe: proc.exe.clone(),
            exe_inode,
            cmdline: proc.cmdline.clone(),
            cgroup: proc.cgroup.clone(),
            container,
            first_seen_ns: inherited_first_seen,
            last_seen_ns: ts_ns,
            exec_count,
            fork_count: inherited_fork_count,
            children: inherited_children,
            lifecycle: LifecycleState::Active,
            sticky_origins,
        };
        self.records.insert(new_key, rec.clone());
        self.active_by_pid.insert(pid, new_key);
        rec
    }

    /// Record an explicit process exit (`sched_process_exit` or reaped PID).
    /// Retains the process record in forensic storage for 5 minutes so its
    /// descendants keep full ancestry attribution.
    #[allow(dead_code)]
    pub fn record_exit(&mut self, pid: u32, exit_ts_ns: u64) {
        if let Some(key) = self.active_by_pid.remove(&pid) {
            if let Some(rec) = self.records.get_mut(&key) {
                rec.lifecycle = LifecycleState::Exited { exit_ts_ns };
                rec.last_seen_ns = exit_ts_ns.max(rec.last_seen_ns);
            }
        }
    }

    /// Look up the currently active canonical identity for `pid` in O(1).
    pub fn get_active(&self, pid: u32) -> Option<&CanonicalProcessIdentity> {
        let key = self.active_by_pid.get(&pid)?;
        self.records.get(key)
    }

    /// Return the anchored `starttime` for `pid` if known — eliminating
    /// unanchored `None` passes into `RansomwareGuard`, `NetworkDefenseEngine`, etc.
    pub fn starttime_of_pid(&self, pid: u32) -> Option<u64> {
        self.get_active(pid).and_then(|r| r.key.starttime())
    }

    /// Walk up to 8 ancestor hops (oldest → immediate parent) using both active
    /// and recently exited forensic records, with strict cycle & starttime guards.
    pub fn ancestry(&self, proc: &ProcessInfo) -> (Vec<AncestorHop>, Vec<u32>) {
        let mut hops_rev: Vec<AncestorHop> = Vec::new();
        let mut ancestor_pids: Vec<u32> = Vec::new();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(proc.pid);

        let mut cur_key: Option<ProcessKey> = self
            .records
            .get(&ProcessKey::from_parts(proc.pid, proc.starttime))
            .and_then(|r| r.parent.as_ref().map(|p| p.key));
        let mut cur_ppid = proc.ppid;
        let mut cur_child_starttime = proc.starttime;

        for _ in 0..MAX_ANCESTRY_HOPS {
            let parent_rec = if let Some(pk) = cur_key {
                // R9-M-10..13: When an anchored parent key has been evicted, stop
                // immediately instead of walking into an unrelated reused PID.
                self.records.get(&pk)
            } else if cur_ppid > 1 {
                self.get_active(cur_ppid)
            } else {
                None
            };

            let Some(p) = parent_rec else {
                if cur_key.is_none() && cur_ppid > 1 && visited.insert(cur_ppid) {
                    ancestor_pids.push(cur_ppid);
                }
                break;
            };

            let p_pid = p.key.pid();
            if p_pid <= 1 || !visited.insert(p_pid) {
                break;
            }
            if let (Some(cst), Some(pst)) = (cur_child_starttime, p.key.starttime()) {
                if pst > cst {
                    break;
                }
            }
            ancestor_pids.push(p_pid);
            hops_rev.push(AncestorHop {
                pid: p_pid,
                comm: p.comm.clone(),
                exe: p.exe.clone(),
                synthetic: false,
            });
            cur_child_starttime = p.key.starttime().or(cur_child_starttime);
            cur_key = p.parent.as_ref().map(|gp| gp.key);
            cur_ppid = p.ppid;
        }

        hops_rev.reverse();
        // RASA-075: If the 8-hop cap truncated the walk, inject sticky workload
        // origin tags so downstream lineage/cloud-AI/IMDS severity never drops.
        if hops_rev.len() >= MAX_ANCESTRY_HOPS {
            if let Some(rec) = self
                .records
                .get(&ProcessKey::from_parts(proc.pid, proc.starttime))
                .or_else(|| self.get_active(proc.pid))
            {
                for &tag in &rec.sticky_origins {
                    let representative = match tag {
                        "web_server" => "nginx",
                        "db_server" => "postgres",
                        "ai_agent" => "ollama",
                        "pkg_manager" => "npm",
                        _ => tag,
                    };
                    if !hops_rev
                        .iter()
                        .any(|h| h.verified_name() == Some(representative))
                    {
                        hops_rev.insert(
                            0,
                            AncestorHop {
                                pid: 0,
                                comm: representative.to_string(),
                                exe: None,
                                synthetic: true,
                            },
                        );
                    }
                }
            }
        }
        (hops_rev, ancestor_pids)
    }

    /// Return all known child process keys spawned by `key`.
    #[allow(dead_code)]
    pub fn children_of(&self, key: ProcessKey) -> Vec<ProcessKey> {
        self.records
            .get(&key)
            .map(|r| r.children.clone())
            .unwrap_or_default()
    }

    fn ensure_capacity(&mut self, now_ns: u64) {
        if self.records.len() >= MAX_TRACKED_PROCESSES {
            self.evict_records(now_ns);
        }
        self.compact_records_if_needed();
    }

    /// Rebuild the `records` hash table when tombstone churn has consumed too
    /// much of its usable capacity.
    ///
    /// `HashMap::retain` and targeted `remove` calls leave hashbrown tombstones.
    /// Under a steady insert/evict workload the live record count stays at or
    /// below `MAX_TRACKED_PROCESSES`, yet tombstones shrink `capacity()` until a
    /// later insert doubles the bucket array. For the 496-byte
    /// `(ProcessKey, CanonicalProcessIdentity)` entry that resize allocates
    /// 32,768 buckets (15,872 KiB) and shows up as an unbounded RSS step.
    /// Rebuilding the map from the live entries resets tombstones and keeps the
    /// table bounded at the capacity needed for the existing record count.
    fn compact_records_if_needed(&mut self) {
        let threshold = (self.records.capacity() / 2).clamp(64, MAX_TRACKED_PROCESSES);
        if self.tombstone_debt < threshold {
            return;
        }
        let target = self
            .records
            .len()
            .saturating_add(self.records.len() / 2)
            .clamp(16, MAX_TRACKED_PROCESSES);
        let mut compacted = HashMap::with_capacity(target);
        for (key, record) in self.records.drain() {
            compacted.insert(key, record);
        }
        self.records = compacted;
        self.tombstone_debt = 0;
    }

    fn evict_records(&mut self, now_ns: u64) {
        // First evict exited processes past the 5-minute forensic retention window.
        if now_ns > 0 {
            let before = self.records.len();
            self.records.retain(|_, r| match r.lifecycle {
                LifecycleState::Active => true,
                LifecycleState::Exited { exit_ts_ns } => {
                    now_ns.saturating_sub(exit_ts_ns) <= EXITED_RETENTION_NS
                }
            });
            self.tombstone_debt = self
                .tombstone_debt
                .saturating_add(before.saturating_sub(self.records.len()));
        }
        // M-10 + amortized batch eviction: if still at capacity, evict the oldest
        // ~12.5% (EXITED first, Active only if no exited records exist) in one pass
        // instead of scanning 8,192 entries on every single execve (O(N^2) -> O(1) amortized).
        if self.records.len() >= MAX_TRACKED_PROCESSES {
            let evict_target = (MAX_TRACKED_PROCESSES / 8).max(1);
            let mut exited: Vec<(u64, ProcessKey)> = self
                .records
                .iter()
                .filter(|(_, r)| matches!(r.lifecycle, LifecycleState::Exited { .. }))
                .map(|(k, r)| (r.last_seen_ns, *k))
                .collect();
            let victims: Vec<ProcessKey> = if !exited.is_empty() {
                if exited.len() > evict_target {
                    exited.select_nth_unstable_by_key(evict_target, |(ts, _)| *ts);
                    exited.truncate(evict_target);
                }
                exited.into_iter().map(|(_, k)| k).collect()
            } else {
                // RC7-075: When active processes must be evicted at capacity, prefer
                // evicting non-system/transient actors first so all anchored system/init
                // daemons (`ppid <= 2`) keep their canonical parent/ancestry identity
                // across PID storms regardless of UID or sticky-origin inheritance.
                let mut candidates: Vec<(bool, u64, ProcessKey)> = self
                    .records
                    .iter()
                    .map(|(k, r)| {
                        let is_anchored_daemon =
                            matches!(r.key, ProcessKey::Anchored { .. }) && r.ppid <= 2;
                        (is_anchored_daemon, r.last_seen_ns, *k)
                    })
                    .collect();
                if candidates.len() > evict_target {
                    candidates
                        .select_nth_unstable_by_key(evict_target, |(daemon, ts, _)| (*daemon, *ts));
                    candidates.truncate(evict_target);
                }
                candidates.into_iter().map(|(_, _, k)| k).collect()
            };
            for victim in victims {
                if self.records.remove(&victim).is_some() {
                    self.tombstone_debt = self.tombstone_debt.saturating_add(1);
                }
                if self.active_by_pid.get(&victim.pid()) == Some(&victim) {
                    self.active_by_pid.remove(&victim.pid());
                }
            }
        }
    }
}

fn stat_proc_exe_inode(pid: u32) -> Option<ExeInode> {
    if pid <= 1 {
        return None;
    }
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    Some(ExeInode {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn read_proc_stat_identity(pid: u32) -> Option<(u32, String, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let lparen = text.find('(')?;
    let rparen = text.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = text[lparen + 1..rparen].to_string();
    let rest = text.get(rparen + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = state, fields[1] = ppid, fields[19] = starttime
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let starttime = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, comm, starttime))
}

fn read_proc_status_tgid_uid(pid: u32) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut tgid = None;
    let mut uid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            tgid = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok());
        }
        if tgid.is_some() && uid.is_some() {
            break;
        }
    }
    Some((tgid?, uid?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(
        pid: u32,
        ppid: u32,
        comm: &str,
        starttime: u64,
        cgroup: Option<&str>,
    ) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            uid: 33,
            comm: comm.to_string(),
            exe: Some(format!("/usr/bin/{comm}")),
            cmdline: Some(comm.to_string()),
            cgroup: cgroup.map(str::to_string),
            starttime: Some(starttime),
        }
    }

    #[test]
    fn tracks_full_lifecycle_exited_parent_retention_and_bidirectional_graph() {
        let mut eng = ProcessIdentityEngine::new();
        let cg = "/kubepods.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";

        let nginx = mk_proc(1000, 1, "nginx", 100, Some(cg));
        let sh = mk_proc(2000, 1000, "sh", 200, Some(cg));
        let curl = mk_proc(2005, 2000, "curl", 250, Some(cg));

        let c_nginx = eng.upsert_process(
            &nginx,
            LifecycleTransition::Exec,
            Some(ExeInode { dev: 8, ino: 101 }),
            1_000,
        );
        assert_eq!(c_nginx.container.as_ref().unwrap().runtime, "containerd");
        assert_eq!(c_nginx.exe_inode, Some(ExeInode { dev: 8, ino: 101 }));

        let c_sh = eng.upsert_process(&sh, LifecycleTransition::Exec, None, 2_000);
        assert_eq!(c_sh.parent.as_ref().unwrap().comm, "nginx");

        let _ = eng.upsert_process(&curl, LifecycleTransition::Exec, None, 3_000);

        // Short-lived `sh` exits, but curl MUST still resolve full `nginx -> sh` ancestry!
        eng.record_exit(2000, 4_000);
        assert!(eng.get_active(2000).is_none());

        let (hops, pids) = eng.ancestry(&curl);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].comm, "nginx");
        assert_eq!(hops[1].comm, "sh");
        assert_eq!(pids, vec![2000, 1000]);
        assert_eq!(eng.children_of(c_nginx.key), vec![c_sh.key]);
        assert_eq!(eng.starttime_of_pid(2005), Some(250));
    }

    #[test]
    fn isolates_pid_reuse_and_parses_pid_namespace_symlink() {
        assert_eq!(parse_ns_symlink("pid:[4026531836]"), Some(4026531836));
        assert_eq!(parse_ns_symlink("mnt:[12345]"), None);

        let mut eng = ProcessIdentityEngine::new();
        let old_p = mk_proc(5000, 1, "bash", 100, None);
        let old_id = eng.upsert_process(&old_p, LifecycleTransition::Exec, None, 1_000);

        // Kernel recycles PID 5000 to a brand-new process with starttime 9999.
        let new_p = mk_proc(5000, 1, "nginx", 9999, None);
        let new_id = eng.upsert_process(&new_p, LifecycleTransition::Exec, None, 5_000);

        assert_ne!(old_id.key, new_id.key);
        assert_eq!(eng.starttime_of_pid(5000), Some(9999));
        assert_eq!(eng.get_active(5000).unwrap().comm, "nginx");
    }

    #[test]
    fn wave5_ancestry_stops_on_missing_anchored_parent() {
        let mut eng = ProcessIdentityEngine::new();
        let old_parent = mk_proc(3000, 1, "sshd", 100, None);
        let old_parent_rec =
            eng.upsert_process(&old_parent, LifecycleTransition::Exec, None, 1_000);
        let child = mk_proc(3001, 3000, "bash", 200, None);
        let _child_rec = eng.upsert_process(&child, LifecycleTransition::Fork, None, 2_000);

        // Evict the anchored parent record and reuse PID 3000 for an unrelated process.
        eng.records.remove(&old_parent_rec.key);
        eng.active_by_pid.remove(&3000);
        let impostor = mk_proc(3000, 1, "cron", 9999, None);
        eng.upsert_process(&impostor, LifecycleTransition::Exec, None, 5_000);

        let (hops, pids) = eng.ancestry(&child);
        assert!(
            hops.is_empty(),
            "ancestry must stop on evicted anchored parent instead of crossing into reused PID: {hops:?}"
        );
        assert!(
            pids.is_empty(),
            "must not emit unanchored reused PID: {pids:?}"
        );
    }

    fn mk_record(key: ProcessKey, now_ns: u64) -> CanonicalProcessIdentity {
        CanonicalProcessIdentity {
            key,
            ppid: 1,
            parent: None,
            uid: 0,
            pid_ns: None,
            comm: "worker".to_string(),
            exe: None,
            exe_inode: None,
            cmdline: None,
            cgroup: None,
            container: None,
            first_seen_ns: now_ns,
            last_seen_ns: now_ns,
            exec_count: 0,
            fork_count: 0,
            children: Vec::new(),
            lifecycle: LifecycleState::Exited { exit_ts_ns: now_ns },
            sticky_origins: Vec::new(),
        }
    }

    #[test]
    fn records_table_stays_bounded_under_eviction_churn() {
        let mut eng = ProcessIdentityEngine::new();
        let mut now_ns = 1_000_000_000u64;
        let mut next_pid = 1u32;
        for _ in 0..MAX_TRACKED_PROCESSES {
            let key = ProcessKey::Anchored {
                pid: next_pid,
                starttime: next_pid as u64,
            };
            next_pid += 1;
            eng.records.insert(key, mk_record(key, now_ns));
        }
        let steady_capacity = eng.records.capacity();
        assert!(
            steady_capacity >= MAX_TRACKED_PROCESSES,
            "table must hold the cap: {steady_capacity}"
        );
        // ~120 eviction sweeps: enough to trigger several tombstone compactions
        // and, without the fix, at least one 16,384 -> 32,768 bucket resize.
        for _ in 0..120 {
            for _ in 0..(MAX_TRACKED_PROCESSES / 8 + 32) {
                now_ns += 1_000_000;
                eng.ensure_capacity(now_ns);
                let key = ProcessKey::Anchored {
                    pid: next_pid,
                    starttime: next_pid as u64,
                };
                next_pid += 1;
                eng.records.insert(key, mk_record(key, now_ns));
                assert!(
                    eng.records.len() <= MAX_TRACKED_PROCESSES,
                    "live records exceeded cap: {}",
                    eng.records.len()
                );
                assert!(
                    eng.records.capacity() <= steady_capacity,
                    "records table grew past steady capacity: {} > {} (len={})",
                    eng.records.capacity(),
                    steady_capacity,
                    eng.records.len()
                );
            }
        }
    }
}

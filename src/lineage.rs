//! lineage.rs — Bounded multi-hop process ancestry tree (up to 8 hops) and
//! high-risk service-exploitation lineage detection.
//!
//! Design invariants:
//! * Pure `std` + `serde` — zero new Cargo dependencies.
//! * Strictly bounded (`MAX_LINEAGE_NODES = 4096`, 300-second retention).
//! * Cycle-guarded ancestor walks (max depth 8) so corrupted or reused PIDs
//!   can never cause an infinite loop.
//! * Feeds multi-hop ancestor PIDs into `KillChainCorrelator` so multi-stage
//!   attacks spanning `nginx -> php-fpm -> sh -> python -> C2` correlate into
//!   a single unified Kill-Chain.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::detect::ProcessInfo;

/// Maximum process nodes retained in the ancestry cache.
const MAX_LINEAGE_NODES: usize = 4096;
/// Maximum ancestor hops walked upward from a process.
const MAX_ANCESTRY_DEPTH: usize = 8;
/// Retention window for inactive lineage nodes (5 minutes).
const LINEAGE_TTL_NS: u64 = 300_000_000_000;

#[derive(Debug, Clone)]
struct LineageNode {
    pid: u32,
    ppid: u32,
    starttime: Option<u64>,
    comm: String,
    exe: Option<String>,
    last_seen_ns: u64,
}

/// One hop in a reconstructed process ancestry chain.
#[derive(Debug, Clone, Serialize)]
pub struct AncestorHop {
    pub pid: u32,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// True only for the explicit capped-walk placeholder injected by
    /// `ProcessIdentityEngine::ancestry()` from a verified sticky-origin tag.
    /// Natural hops must derive their security identity from the executable
    /// basename and never from the spoofable `comm`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub synthetic: bool,
}

impl AncestorHop {
    /// Identity name used for security classification.
    ///
    /// Natural hops are keyed on the executable basename only (with the kernel
    /// `" (deleted)"` suffix stripped); `comm` is user-controllable via
    /// `prctl(PR_SET_NAME)` and cannot grant origin tags. Synthetic hops are
    /// injected by the identity engine itself and carry their representative
    /// name in `comm`.
    pub fn verified_name(&self) -> Option<&str> {
        if self.synthetic {
            let name = self.comm.trim();
            return (!name.is_empty()).then_some(name);
        }
        let raw = self.exe.as_deref()?;
        let path = raw.strip_suffix(" (deleted)").unwrap_or(raw);
        path.rsplit('/').next().filter(|name| !name.is_empty())
    }
}

/// High-risk multi-hop exploitation lineage classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LineageAlert {
    pub pattern: &'static str,
    pub mitre_technique: &'static str,
    pub root_service: String,
    pub depth: usize,
    pub summary: &'static str,
}

/// Complete lineage snapshot returned for a process.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct LineageReport {
    /// Ordered from oldest known ancestor down to the immediate parent.
    pub ancestors: Vec<AncestorHop>,
    /// Ancestor PIDs (used by `KillChainCorrelator` for multi-hop chaining).
    #[serde(skip)]
    pub ancestor_pids: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert: Option<LineageAlert>,
}

/// Bounded in-memory process ancestry tree keyed by PID with starttime anchoring.
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct ProcessLineageTree {
    nodes: HashMap<u32, LineageNode>,
}

#[allow(dead_code)]
impl ProcessLineageTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record or refresh a process observation in the lineage tree.
    pub fn observe(&mut self, proc: &ProcessInfo, ts_ns: u64) {
        if proc.pid <= 1 {
            return;
        }
        if !self.nodes.contains_key(&proc.pid) && self.nodes.len() >= MAX_LINEAGE_NODES {
            self.evict_stale(ts_ns);
        }
        let node = LineageNode {
            pid: proc.pid,
            ppid: proc.ppid,
            starttime: proc.starttime,
            comm: proc.comm.clone(),
            exe: proc.exe.clone(),
            last_seen_ns: ts_ns,
        };
        self.nodes.insert(proc.pid, node);
    }

    /// Reconstruct up to 8 ancestor hops for `proc` and classify suspicious
    /// multi-hop service-to-shell/LOLBin exploitation chains.
    pub fn analyze(&self, proc: &ProcessInfo) -> LineageReport {
        let mut hops_rev: Vec<AncestorHop> = Vec::new();
        let mut ancestor_pids: Vec<u32> = Vec::new();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(proc.pid);

        let mut cur_ppid = proc.ppid;
        let mut cur_child_st = proc.starttime;
        for _ in 0..MAX_ANCESTRY_DEPTH {
            if cur_ppid <= 1 || !visited.insert(cur_ppid) {
                break;
            }
            let Some(parent) = self.nodes.get(&cur_ppid) else {
                ancestor_pids.push(cur_ppid);
                break;
            };
            // Guard against PID reuse: if both timestamps exist and the stored
            // parent started *after* its child, the PID was recycled — stop walk.
            if let (Some(child_st), Some(parent_st)) = (cur_child_st, parent.starttime) {
                if parent_st > child_st {
                    break;
                }
            }
            ancestor_pids.push(cur_ppid);
            hops_rev.push(AncestorHop {
                pid: parent.pid,
                comm: parent.comm.clone(),
                exe: parent.exe.clone(),
                synthetic: false,
            });
            cur_ppid = parent.ppid;
            cur_child_st = parent.starttime;
        }

        hops_rev.reverse();
        let alert = classify_lineage(&hops_rev, proc);

        LineageReport {
            ancestors: hops_rev,
            ancestor_pids,
            alert,
        }
    }

    fn evict_stale(&mut self, now_ns: u64) {
        if now_ns > 0 {
            self.nodes.retain(|_, n| {
                n.last_seen_ns > 0 && now_ns.saturating_sub(n.last_seen_ns) <= LINEAGE_TTL_NS
            });
        }
        if self.nodes.len() >= MAX_LINEAGE_NODES {
            if let Some(oldest) = self
                .nodes
                .iter()
                .min_by_key(|(_, n)| n.last_seen_ns)
                .map(|(k, _)| *k)
            {
                self.nodes.remove(&oldest);
            }
        }
    }
}

fn is_shell_or_offensive_lolbin(comm: &str) -> bool {
    let c = comm.to_ascii_lowercase();
    matches!(
        c.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ash"
            | "ksh"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "curl"
            | "wget"
            | "perl"
            | "ruby"
            | "php"
            | "awk"
            | "gawk"
            | "nsenter"
            | "busybox"
            | "toybox"
            | "lua"
            | "node"
            | "nodejs"
    ) || c.starts_with("python")
        || c.starts_with("perl")
        || c.starts_with("ruby")
        || c.starts_with("php")
        || c.starts_with("lua")
}

fn is_web_or_app_server(comm: &str) -> bool {
    let c = comm.to_ascii_lowercase();
    matches!(
        c.as_str(),
        "nginx"
            | "apache2"
            | "httpd"
            | "caddy"
            | "haproxy"
            | "envoy"
            | "php-fpm"
            | "node"
            | "java"
            | "gunicorn"
            | "uvicorn"
            | "puma"
            | "uwsgi"
            | "traefik"
    ) || c.starts_with("php-fpm")
}

fn is_database_server(comm: &str) -> bool {
    let c = comm.to_ascii_lowercase();
    matches!(
        c.as_str(),
        "postgres" | "mysqld" | "mariadbd" | "mongod" | "redis-server" | "clickhouse-serv"
    )
}

fn exe_basename(exe: Option<&str>) -> Option<&str> {
    let raw = exe?;
    let path = raw.strip_suffix(" (deleted)").unwrap_or(raw);
    path.rsplit('/').next().filter(|s| !s.is_empty())
}

fn classify_lineage(ancestors: &[AncestorHop], child: &ProcessInfo) -> Option<LineageAlert> {
    // WRD-28: Check both comm and exe basename so prctl(PR_SET_NAME) cannot bypass lineage detection.
    let child_exe_name = exe_basename(child.exe.as_deref());
    let child_is_lolbin = is_shell_or_offensive_lolbin(&child.comm)
        || child_exe_name.is_some_and(is_shell_or_offensive_lolbin);
    if ancestors.is_empty() || !child_is_lolbin {
        return None;
    }
    for (idx, hop) in ancestors.iter().enumerate() {
        let depth = ancestors.len() - idx;
        let Some(hop_name) = hop.verified_name() else {
            continue;
        };
        if is_web_or_app_server(hop_name) {
            return Some(LineageAlert {
                pattern: "web_server_to_shell_or_lolbin",
                mitre_technique: "T1190",
                root_service: hop_name.to_string(),
                depth,
                summary: "web/application server lineage spawned an interactive shell or network/scripting LOLBin",
            });
        }
        if is_database_server(hop_name) {
            return Some(LineageAlert {
                pattern: "database_to_shell_or_lolbin",
                mitre_technique: "T1059",
                root_service: hop_name.to_string(),
                depth,
                summary: "database server lineage spawned an interactive shell or network/scripting LOLBin",
            });
        }
    }
    None
}

/// Stateless multi-hop lineage classifier operating directly on canonical
/// `AncestorHop` slices produced by `ProcessIdentityEngine` (eliminates
/// maintaining a duplicate process table inside `Detector`).
pub fn classify_lineage_hops(
    proc: &ProcessInfo,
    ancestors: &[AncestorHop],
) -> Option<LineageAlert> {
    classify_lineage(ancestors, proc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(pid: u32, ppid: u32, comm: &str, starttime: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            uid: 33,
            comm: comm.to_string(),
            exe: Some(format!("/usr/bin/{comm}")),
            cmdline: None,
            cgroup: None,
            starttime: Some(starttime),
        }
    }

    #[test]
    fn reconstructs_multi_hop_web_exploitation_lineage() {
        let mut tree = ProcessLineageTree::new();
        let nginx = mk_proc(1000, 1, "nginx", 100);
        let phpfpm = mk_proc(1200, 1000, "php-fpm8.2", 110);
        let sh = mk_proc(2000, 1200, "sh", 500);
        let curl = mk_proc(2005, 2000, "curl", 505);

        tree.observe(&nginx, 1_000);
        tree.observe(&phpfpm, 2_000);
        tree.observe(&sh, 3_000);
        tree.observe(&curl, 4_000);

        let report = tree.analyze(&curl);
        assert_eq!(report.ancestors.len(), 3);
        assert_eq!(report.ancestors[0].comm, "nginx");
        assert_eq!(report.ancestors[2].comm, "sh");
        assert_eq!(report.ancestor_pids, vec![2000, 1200, 1000]);

        let alert = report
            .alert
            .expect("nginx -> php-fpm -> sh -> curl must trigger alert");
        assert_eq!(alert.pattern, "web_server_to_shell_or_lolbin");
        assert_eq!(alert.mitre_technique, "T1190");
        assert_eq!(alert.depth, 3);
    }

    #[test]
    fn detects_database_rce_lineage_and_guards_cycles_and_pid_reuse() {
        let mut tree = ProcessLineageTree::new();
        let pg = mk_proc(3000, 1, "postgres", 200);
        let py = mk_proc(3100, 3000, "python3", 900);
        tree.observe(&pg, 1_000);
        tree.observe(&py, 2_000);

        let report = tree.analyze(&py);
        let alert = report
            .alert
            .expect("postgres -> python3 must trigger alert");
        assert_eq!(alert.pattern, "database_to_shell_or_lolbin");

        // PID reuse guard: if parent starttime > child starttime, walk stops safely.
        let recycled_parent = mk_proc(3000, 1, "nginx", 9_999);
        tree.observe(&recycled_parent, 3_000);
        let r2 = tree.analyze(&py);
        assert!(r2.ancestors.is_empty());
        assert!(r2.alert.is_none());
    }
}

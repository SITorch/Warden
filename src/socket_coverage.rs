//! Full Linux Socket Coverage & Cross-Namespace / FD-Sharing Attribution Engine.
//!
//! Closes two structural blind spots beyond eBPF `AF_INET`/`AF_INET6` TCP/UDP hooks:
//!
//! 1. **Full Linux Socket Family Coverage (Multi-NetNS)**:
//!    Parses `/proc/<pid>/net/{raw,raw6,packet,unix,netlink}` across every distinct
//!    network namespace (`netns_ino`) visible in `/proc`, baselining startup sockets
//!    and alerting on newly created `AF_PACKET` sniffers, `SOCK_RAW` covert channels,
//!    abstract `@...` `AF_UNIX` backdoors, sensitive runtime socket bindings, and
//!    `AF_NETLINK` audit/netfilter taps.
//!
//! 2. **Multi-Actor FD-Sharing & Cross-Namespace Socket Attribution**:
//!    Builds a bounded live graph mapping every `socket:[<inode>]` to ALL processes
//!    holding an open file descriptor to that socket, anchored by `(pid, starttime)`
//!    and full [`NamespaceTuple`] (`netns`, `pidns`, `mntns`, `userns`). Distinguishes
//!    routine `fork`/`CLONE_FILES` inheritance from cross-lineage, cross-UID, or
//!    cross-namespace FD passing (`SCM_RIGHTS` / `pidfd_getfd`).
//!
//! Honest boundary: procfs sweeps are asynchronous (periodic), so sub-millisecond
//! ephemeral non-INET sockets that open and close between ticks can still be missed;
//! long-lived sniffers, raw-socket C2s, abstract UNIX listeners, and shared socket
//! FDs are captured with complete multi-holder attribution.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Serialize;

use crate::detect::{Finding, FindingType, ProcessInfo, Severity};
use crate::events::parse_starttime;

const MAX_NETNS_SCANNED: usize = 128;
const MAX_PROCS_SCANNED: usize = 8192;
const MAX_FDS_PER_PROC: usize = 4096;
const MAX_TABLE_LINES: usize = 16384;
const MAX_NETNS_REP_CANDIDATES: usize = 4;
const MAX_REPORTED_KEYS: usize = 4096;
const MAX_TRACKED_SOCKET_INODES: usize = 32768;
const MAX_SOCKET_HOLDERS_TOTAL: usize = 65536;
const MAX_PROC_NET_BYTES: usize = 8 * 1024 * 1024;

/// W8-M25: Rotating PID cursor so hosts with >MAX_PROCS_SCANNED processes sweep
/// all PIDs across consecutive ticks rather than starving low-PID daemons.
static PID_SCAN_CURSOR: AtomicUsize = AtomicUsize::new(0);

// ============================================================================
// 1. NAMESPACE & PROCESS IDENTITY TUPLE
// ============================================================================

/// Full Linux namespace identity tuple for a process, parsed from `/proc/<pid>/ns/*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
pub struct NamespaceTuple {
    pub netns_ino: Option<u64>,
    pub pidns_ino: Option<u64>,
    pub mntns_ino: Option<u64>,
    pub userns_ino: Option<u64>,
}

/// Parse a `/proc/<pid>/ns/*` symlink target such as `"net:[4026531992]"`.
pub fn parse_ns_symlink(target: &str) -> Option<u64> {
    let start = target.find(":[")? + 2;
    let end = target[start..].find(']')? + start;
    target[start..end].parse::<u64>().ok()
}

/// Parse a `/proc/<pid>/fd/<n>` symlink target such as `"socket:[981234]"`.
pub fn parse_socket_fd_link(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

/// Anchored process holding one or more file descriptors to a kernel socket inode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketHolder {
    pub pid: u32,
    /// W8-M25: `Option<u32>` so missing/unreadable `/proc/<pid>/status` never fabricates `ppid=0`.
    pub ppid: Option<u32>,
    pub starttime: Option<u64>,
    /// W8-M25: `Option<u32>` so missing/unreadable `/proc/<pid>/status` never fabricates `uid=0` (root).
    pub uid: Option<u32>,
    pub comm: String,
    pub exe: Option<String>,
    pub cgroup: Option<String>,
    pub namespaces: NamespaceTuple,
    pub fd_count: u32,
}

/// Classification of how a kernel socket inode is shared across multiple processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketSharingClass {
    /// Single process holds all FDs for this socket inode.
    Exclusive,
    /// Multiple processes share the socket within the same parent/child lineage,
    /// same UID, and same PID/Net namespaces (`fork` / `clone` / `CLONE_FILES`).
    InheritedLineage,
    /// Unrelated processes (or processes across UID / PID-ns / Net-ns boundaries)
    /// hold the exact same kernel socket inode (`SCM_RIGHTS` / `pidfd_getfd`).
    CrossLineageOrNamespaceTransfer,
}

/// Complete multi-actor attribution record for one kernel socket inode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketFdAttribution {
    pub socket_inode: u64,
    pub sharing_class: SocketSharingClass,
    pub cross_uid: bool,
    pub cross_pidns: bool,
    pub cross_netns: bool,
    pub holders: Vec<SocketHolder>,
}

// ============================================================================
// 2. FULL LINUX SOCKET FAMILY RECORDS & PARSERS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketFamily {
    Raw4,
    Raw6,
    Packet,
    Unix,
    Netlink,
}

impl SocketFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            SocketFamily::Raw4 => "raw4",
            SocketFamily::Raw6 => "raw6",
            SocketFamily::Packet => "af_packet",
            SocketFamily::Unix => "af_unix",
            SocketFamily::Netlink => "af_netlink",
        }
    }
}

/// Normalized record for one non-TCP/UDP Linux socket observed in procfs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxSocketRecord {
    pub family: SocketFamily,
    pub netns_ino: u64,
    pub inode: u64,
    pub uid: u32,
    pub proto_or_type: u32,
    /// Human-readable endpoint/path/protocol label (e.g. `"@abstract_c2"`,
    /// `"/run/docker.sock"`, `"proto=1(ICMP)"`, `"netlink_audit"`).
    pub descriptor: String,
    pub is_abstract_unix: bool,
    pub is_listening: bool,
}

/// Parse `/proc/<pid>/net/raw` or `/proc/<pid>/net/raw6`.
pub fn parse_proc_net_raw(
    content: &str,
    family: SocketFamily,
    netns_ino: u64,
) -> Vec<LinuxSocketRecord> {
    let mut out = Vec::new();
    for line in content.lines().skip(1).take(MAX_TABLE_LINES) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        // local_address is hex_ip:hex_proto (in raw sockets the port field holds IP protocol)
        let proto = cols[1]
            .split(':')
            .nth(1)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        let uid = cols[7].parse::<u32>().unwrap_or(0);
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        let proto_name = match proto {
            1 => "ICMP",
            4 => "IPIP",
            6 => "TCP_RAW",
            17 => "UDP_RAW",
            47 => "GRE",
            58 => "ICMPv6",
            255 => "RAW_ALL",
            _ => "RAW",
        };
        out.push(LinuxSocketRecord {
            family,
            netns_ino,
            inode,
            uid,
            proto_or_type: proto,
            descriptor: format!("proto={proto}({proto_name}) local={}", cols[1]),
            is_abstract_unix: false,
            is_listening: false,
        });
    }
    out
}

/// Parse `/proc/<pid>/net/packet` (`AF_PACKET` raw L2 sockets).
/// Header: `sk RefCnt Type Proto Iface R Rmem User Inode`
pub fn parse_proc_net_packet(content: &str, netns_ino: u64) -> Vec<LinuxSocketRecord> {
    let mut out = Vec::new();
    for line in content.lines().skip(1).take(MAX_TABLE_LINES) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let sock_type = cols[2].parse::<u32>().unwrap_or(0);
        let proto = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let iface = cols[4];
        let uid = cols[7].parse::<u32>().unwrap_or(0);
        let inode = cols[8].parse::<u64>().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        out.push(LinuxSocketRecord {
            family: SocketFamily::Packet,
            netns_ino,
            inode,
            uid,
            proto_or_type: proto,
            descriptor: format!("type={sock_type} proto=0x{proto:04x} iface={iface}"),
            is_abstract_unix: false,
            is_listening: true,
        });
    }
    out
}

/// Parse `/proc/<pid>/net/unix` (`AF_UNIX` named & abstract `@...` sockets).
/// Header: `Num RefCount Protocol Flags Type St Inode Path`
pub fn parse_proc_net_unix(content: &str, netns_ino: u64) -> Vec<LinuxSocketRecord> {
    let mut out = Vec::new();
    for line in content.lines().skip(1).take(MAX_TABLE_LINES) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let sock_type = u32::from_str_radix(cols[4], 16).unwrap_or(0);
        let state = u32::from_str_radix(cols[5], 16).unwrap_or(0);
        let inode = cols[6].parse::<u64>().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        // R24-T2-04 / R32-T2-07: Slice the original line after the 7th whitespace-delimited
        // column so consecutive spaces/tabs inside AF_UNIX socket paths are preserved verbatim.
        let path: &str = {
            let bytes = line.as_bytes();
            let mut idx = 0usize;
            let mut col = 0usize;
            while idx < bytes.len() && col < 7 {
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                col += 1;
            }
            if col == 7 {
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                line[idx..].trim_end_matches(['\r', '\n'])
            } else {
                ""
            }
        };
        let is_abstract = path.starts_with('@');
        // Flags 0x10000 = __SO_ACCEPTCON (listening) or state 01 (SS_UNCONNECTED) with path
        let is_listening = (flags & 0x0001_0000) != 0 || (state == 1 && !path.is_empty());
        out.push(LinuxSocketRecord {
            family: SocketFamily::Unix,
            netns_ino,
            inode,
            uid: 0,
            proto_or_type: sock_type,
            descriptor: path.to_string(),
            is_abstract_unix: is_abstract,
            is_listening,
        });
    }
    out
}

/// Parse `/proc/<pid>/net/netlink` (`AF_NETLINK` sockets).
/// Header: `sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode`
pub fn parse_proc_net_netlink(content: &str, netns_ino: u64) -> Vec<LinuxSocketRecord> {
    let mut out = Vec::new();
    for line in content.lines().skip(1).take(MAX_TABLE_LINES) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let proto = cols[1].parse::<u32>().unwrap_or(0);
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        let proto_name = match proto {
            0 => "NETLINK_ROUTE",
            4 => "NETLINK_SOCK_DIAG",
            6 => "NETLINK_XFRM",
            9 => "NETLINK_AUDIT",
            12 => "NETLINK_NETFILTER",
            15 => "NETLINK_KOBJECT_UEVENT",
            16 => "NETLINK_GENERIC",
            _ => "NETLINK_OTHER",
        };
        out.push(LinuxSocketRecord {
            family: SocketFamily::Netlink,
            netns_ino,
            inode,
            uid: 0,
            proto_or_type: proto,
            descriptor: format!("{proto_name}(proto={proto})"),
            is_abstract_unix: false,
            is_listening: true,
        });
    }
    out
}

// ============================================================================
// 3. CROSS-LINEAGE / CROSS-NAMESPACE FD-SHARING CLASSIFIER
// ============================================================================

/// Classify all socket inodes in `inode_to_holders` into Exclusive,
/// InheritedLineage (`fork`/`CLONE_FILES`), or CrossLineageOrNamespaceTransfer
/// (`SCM_RIGHTS` / `pidfd_getfd` / cross-UID / cross-namespace).
pub fn classify_socket_fd_sharing(
    inode_to_holders: &BTreeMap<u64, Vec<SocketHolder>>,
) -> Vec<SocketFdAttribution> {
    let mut out = Vec::new();
    for (&inode, holders) in inode_to_holders {
        if holders.is_empty() {
            continue;
        }
        if holders.len() == 1 {
            out.push(SocketFdAttribution {
                socket_inode: inode,
                sharing_class: SocketSharingClass::Exclusive,
                cross_uid: false,
                cross_pidns: false,
                cross_netns: false,
                holders: holders.clone(),
            });
            continue;
        }

        let first = &holders[0];
        let known_uids: BTreeSet<u32> = holders.iter().filter_map(|h| h.uid).collect();
        let cross_uid = known_uids.len() > 1;
        // R38-T2-06: Order-independent cross-namespace detection via BTreeSet of known inodes.
        let known_pidns: BTreeSet<u64> = holders
            .iter()
            .filter_map(|h| h.namespaces.pidns_ino)
            .collect();
        let known_netns: BTreeSet<u64> = holders
            .iter()
            .filter_map(|h| h.namespaces.netns_ino)
            .collect();
        let cross_pidns = known_pidns.len() > 1;
        let cross_netns = known_netns.len() > 1;

        // Check if every holder belongs to one connected parent/child lineage (or shares same ppid).
        // WRD-29 & W8-M25: Require ALL holders to have known ppid and belong to a single
        // connected lineage tree (at most one root whose ppid is outside `pids`) or share
        // the exact same non-init parent, so missing status never fabricates ppid=0.
        let pids: BTreeSet<u32> = holders.iter().map(|h| h.pid).collect();
        let all_ppids_known = holders.iter().all(|h| h.ppid.is_some());
        let ppids: BTreeSet<u32> = holders.iter().filter_map(|h| h.ppid).collect();
        let all_same_parent =
            all_ppids_known && ppids.len() == 1 && first.ppid.is_some_and(|p| p > 1);
        let root_count = holders
            .iter()
            .filter(|h| h.ppid.is_none_or(|pp| !pids.contains(&pp)))
            .count();
        let all_connected_tree = all_ppids_known && holders.len() >= 2 && root_count <= 1;
        let same_lineage = all_same_parent || all_connected_tree;

        let sharing_class = if cross_uid || cross_pidns || cross_netns || !same_lineage {
            SocketSharingClass::CrossLineageOrNamespaceTransfer
        } else {
            SocketSharingClass::InheritedLineage
        };

        out.push(SocketFdAttribution {
            socket_inode: inode,
            sharing_class,
            cross_uid,
            cross_pidns,
            cross_netns,
            holders: holders.clone(),
        });
    }
    out
}

// ============================================================================
// 4. LIVE MULTI-NETNS & FD-SHARING SNAPSHOT ENGINE
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct SocketCoverageSnapshot {
    pub netns_scanned: usize,
    pub sockets: Vec<LinuxSocketRecord>,
    pub attributions: BTreeMap<u64, SocketFdAttribution>,
    /// W8-M25: Explicit coverage-truncation telemetry when any proc/FD/netns/table cap is hit.
    pub coverage_truncated: bool,
    pub truncated_reasons: Vec<String>,
}

/// Stateful monitor comparing live multi-namespace socket tables & FD-sharing
/// graphs against startup baseline to surface real-time security findings.
#[derive(Debug, Default)]
pub struct SocketCoverageMonitor {
    baseline_inodes: BTreeSet<(SocketFamily, u64, u64)>,
    reported_keys: std::collections::HashSet<String>,
    reported_order: std::collections::VecDeque<String>,
    initialized: bool,
}

impl SocketCoverageMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Capture startup baseline so pre-existing OS sockets do not generate noise.
    pub fn capture_live_baseline(&mut self) {
        let snap = collect_live_socket_coverage();
        self.set_baseline(&snap);
    }

    pub fn set_baseline(&mut self, snap: &SocketCoverageSnapshot) {
        self.baseline_inodes.clear();
        for s in &snap.sockets {
            self.baseline_inodes
                .insert((s.family, s.netns_ino, s.inode));
        }
        self.reported_keys.clear();
        self.reported_order.clear();
        self.initialized = true;
    }

    /// Compare `current` against baseline and emit Warden [`Finding`]s for:
    /// - New `AF_PACKET` raw L2 sniffers (`T1040`)
    /// - New `SOCK_RAW` IPv4/IPv6 covert channels (`T1095`)
    /// - New abstract `@...` `AF_UNIX` listeners outside standard systemd/dbus prefixes (`T1071`)
    /// - New `AF_NETLINK` `NETLINK_AUDIT` / `NETLINK_NETFILTER` / `NETLINK_XFRM` taps (`T1562.001`)
    /// - Cross-lineage, cross-UID, or cross-namespace socket FD sharing (`SCM_RIGHTS` / `pidfd_getfd`)
    pub fn compare(&mut self, current: &SocketCoverageSnapshot, ts_ns: u64) -> Vec<Finding> {
        if !self.initialized {
            self.set_baseline(current);
            return Vec::new();
        }
        let mut findings = Vec::new();

        for sock in &current.sockets {
            let key = (sock.family, sock.netns_ino, sock.inode);
            if self.baseline_inodes.contains(&key) {
                continue;
            }
            let dedup_key = format!(
                "sock:{}:{}:{}",
                sock.family.as_str(),
                sock.netns_ino,
                sock.inode
            );
            let attr = current.attributions.get(&sock.inode);
            let primary_holder = attr.and_then(|a| a.holders.first());

            let maybe_alert: Option<(Severity, &'static str, &'static str, String)> =
                match sock.family {
                    SocketFamily::Packet => Some((
                        Severity::High,
                        "T1040",
                        "af_packet_raw_sniffer_opened",
                        format!(
                            "new AF_PACKET raw L2 socket opened in netns={} ({}) inode={}",
                            sock.netns_ino, sock.descriptor, sock.inode
                        ),
                    )),
                    SocketFamily::Raw4 | SocketFamily::Raw6 => Some((
                        Severity::High,
                        "T1095",
                        "raw_ip_socket_opened",
                        format!(
                            "new {} raw socket opened in netns={} ({}) inode={}",
                            sock.family.as_str(),
                            sock.netns_ino,
                            sock.descriptor,
                            sock.inode
                        ),
                    )),
                    SocketFamily::Unix if sock.is_abstract_unix && sock.is_listening => {
                        // W8-M25 + R24-T2-04: Require ALL discovered holders (non-empty) to be
                        // verified privileged/system UIDs rather than checking only holders.first()
                        // (which could let a higher-PID root co-holder mask an unprivileged holder).
                        let sock_holders = attr.map(|a| a.holders.as_slice()).unwrap_or(&[]);
                        let all_holders_system = !sock_holders.is_empty()
                            && sock_holders.iter().all(|h| match h.uid {
                                Some(0) => true,
                                Some(u)
                                    if u < 1000
                                        && (sock.descriptor.starts_with("@/org/freedesktop/")
                                            || sock.descriptor.starts_with("@/tmp/.X11-unix/")) =>
                                {
                                    true
                                }
                                _ => false,
                            });
                        let is_system_owner = all_holders_system;
                        let benign_prefix = sock.descriptor.starts_with("@/tmp/.X11-unix/")
                            || sock.descriptor.starts_with("@/org/freedesktop/")
                            || sock.descriptor.starts_with("@/run/systemd/");
                        let benign_abstract = benign_prefix && is_system_owner;
                        if !benign_abstract {
                            Some((
                                Severity::Medium,
                                "T1071",
                                "abstract_unix_socket_listener",
                                format!(
                                    "new abstract AF_UNIX listener `{}` in netns={} inode={}",
                                    sock.descriptor, sock.netns_ino, sock.inode
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    SocketFamily::Netlink if matches!(sock.proto_or_type, 6 | 9 | 12) => Some((
                        Severity::Medium,
                        "T1562.001",
                        "sensitive_netlink_socket_opened",
                        format!(
                            "new sensitive AF_NETLINK socket {} in netns={} inode={}",
                            sock.descriptor, sock.netns_ino, sock.inode
                        ),
                    )),
                    _ => None,
                };

            if let Some((severity, mitre, reason, summary)) = maybe_alert {
                if !self.admit_dedup(&dedup_key) {
                    continue;
                }
                let proc_info = holder_to_process_info(primary_holder, sock.uid);
                let holder_pids: Vec<u32> = attr
                    .map(|a| a.holders.iter().map(|h| h.pid).collect())
                    .unwrap_or_default();
                findings.push(Finding {
                    source_ts_ns: ts_ns,
                    event_type: FindingType::NetworkIntel,
                    severity,
                    summary,
                    detail: serde_json::json!({
                        "reason": reason,
                        "mitre": mitre,
                        "socket_family": sock.family.as_str(),
                        "netns_ino": sock.netns_ino,
                        "socket_inode": sock.inode,
                        "descriptor": sock.descriptor,
                        "holder_pids": holder_pids,
                        "sharing_class": attr.map(|a| a.sharing_class),
                        "engine": "socket_coverage_monitor",
                    }),
                    process: proc_info,
                    target_pid: None,
                    wants_kill: false,
                });
            }
        }

        // Cross-lineage / cross-UID / cross-namespace FD-sharing alerts (SCM_RIGHTS / pidfd_getfd)
        for attr in current.attributions.values() {
            if attr.sharing_class != SocketSharingClass::CrossLineageOrNamespaceTransfer {
                continue;
            }
            // Only escalate when crossing a security boundary (UID, PID-ns, or Net-ns)
            // to keep routine daemon socket activation quiet while catching container/priv escapes.
            if !(attr.cross_uid || attr.cross_pidns || attr.cross_netns) {
                continue;
            }
            let dedup_key = format!("fdshare:{}", attr.socket_inode);
            if !self.admit_dedup(&dedup_key) {
                continue;
            }
            let severity = if attr.cross_pidns || attr.cross_netns {
                Severity::Critical
            } else {
                Severity::High
            };
            let primary = attr.holders.first();
            let holder_summary: Vec<String> = attr
                .holders
                .iter()
                .map(|h| {
                    format!(
                        "{}(pid={},uid={:?},netns={:?})",
                        h.comm, h.pid, h.uid, h.namespaces.netns_ino
                    )
                })
                .collect();
            findings.push(Finding {
                source_ts_ns: ts_ns,
                event_type: FindingType::NetworkIntel,
                severity,
                summary: format!(
                    "cross-boundary socket FD sharing (inode={}, cross_uid={}, cross_pidns={}, cross_netns={}): [{}]",
                    attr.socket_inode,
                    attr.cross_uid,
                    attr.cross_pidns,
                    attr.cross_netns,
                    holder_summary.join(", ")
                ),
                detail: serde_json::json!({
                    "reason": "cross_boundary_socket_fd_sharing",
                    "mitre": "T1055,T1090",
                    "socket_inode": attr.socket_inode,
                    "sharing_class": attr.sharing_class,
                    "cross_uid": attr.cross_uid,
                    "cross_pidns": attr.cross_pidns,
                    "cross_netns": attr.cross_netns,
                    "holders": attr.holders,
                    "engine": "socket_fd_attribution_graph",
                }),
                process: holder_to_process_info(primary, 0),
                target_pid: attr.holders.get(1).map(|h| h.pid),
                wants_kill: false,
            });
        }

        // W8-M25: Surface explicit telemetry when socket coverage caps were hit.
        if current.coverage_truncated && self.admit_dedup("socket_coverage:truncated") {
            findings.push(Finding {
                source_ts_ns: ts_ns,
                event_type: FindingType::NetworkIntel,
                severity: Severity::Low,
                summary: format!(
                    "socket coverage scan truncated ({})",
                    current.truncated_reasons.join("; ")
                ),
                detail: serde_json::json!({
                    "reason": "socket_coverage_truncated",
                    "coverage_truncated": true,
                    "truncated_reasons": current.truncated_reasons,
                    "netns_scanned": current.netns_scanned,
                    "engine": "socket_coverage_monitor",
                }),
                process: holder_to_process_info(None, 0),
                target_pid: None,
                wants_kill: false,
            });
        }

        findings
    }

    pub fn poll_live(&mut self, ts_ns: u64) -> Vec<Finding> {
        let snap = collect_live_socket_coverage();
        self.compare(&snap, ts_ns)
    }

    fn admit_dedup(&mut self, key: &str) -> bool {
        if self.reported_keys.contains(key) {
            return false;
        }
        while self.reported_keys.len() >= MAX_REPORTED_KEYS {
            if let Some(oldest) = self.reported_order.pop_front() {
                self.reported_keys.remove(&oldest);
            } else {
                break;
            }
        }
        let owned = key.to_string();
        if self.reported_keys.insert(owned.clone()) {
            self.reported_order.push_back(owned);
            true
        } else {
            false
        }
    }
}

fn holder_to_process_info(holder: Option<&SocketHolder>, fallback_uid: u32) -> ProcessInfo {
    match holder {
        Some(h) => ProcessInfo {
            pid: h.pid,
            ppid: h.ppid.unwrap_or(0),
            uid: h.uid.unwrap_or(fallback_uid),
            comm: h.comm.clone(),
            exe: h.exe.clone(),
            cmdline: None,
            cgroup: h.cgroup.clone(),
            starttime: h.starttime,
        },
        None => ProcessInfo {
            pid: 0,
            ppid: 0,
            uid: fallback_uid,
            comm: "unknown".to_string(),
            exe: None,
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
    }
}

fn read_ns_tuple(pid: u32) -> NamespaceTuple {
    let read_one = |name: &str| -> Option<u64> {
        let link = std::fs::read_link(format!("/proc/{pid}/ns/{name}")).ok()?;
        parse_ns_symlink(link.to_str()?)
    };
    NamespaceTuple {
        netns_ino: read_one("net"),
        pidns_ino: read_one("pid"),
        mntns_ino: read_one("mnt"),
        userns_ino: read_one("user"),
    }
}

pub fn parse_status_uid_ppid(status: &str) -> (Option<u32>, Option<u32>) {
    let mut uid = None;
    let mut ppid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                uid = Some(v);
            }
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                ppid = Some(v);
            }
        }
    }
    (uid, ppid)
}

/// Collect a bounded live multi-namespace socket table & FD-sharing attribution
/// snapshot from `/proc`. Never fails hard on missing/unreadable entries.
pub fn collect_live_socket_coverage() -> SocketCoverageSnapshot {
    let mut snap = SocketCoverageSnapshot::default();
    // W8-M25: Keep up to MAX_NETNS_REP_CANDIDATES live PIDs per netns so if the
    // newest ephemeral PID exits (ENOENT), we transparently retry another PID in that netns.
    let mut netns_rep_pids: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    let mut inode_holders: BTreeMap<u64, Vec<SocketHolder>> = BTreeMap::new();

    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        // R41-T2-08: Fail visibly on /proc enumeration error instead of returning a clean empty snapshot.
        snap.coverage_truncated = true;
        snap.truncated_reasons
            .push("proc_read_dir_failed".to_string());
        return snap;
    };

    // WRD-29 & W8-M25: Sort numeric PIDs deterministically (newest first), and when
    // total processes exceed MAX_PROCS_SCANNED, advance a rotating cursor across ticks
    // and mark `coverage_truncated = true`.
    let mut pids_to_scan: Vec<u32> = proc_dir
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .collect();
    pids_to_scan.sort_unstable_by(|a, b| b.cmp(a));
    if pids_to_scan.len() > MAX_PROCS_SCANNED {
        snap.coverage_truncated = true;
        snap.truncated_reasons.push(format!(
            "procs_capped:{}/{}",
            MAX_PROCS_SCANNED,
            pids_to_scan.len()
        ));
        let start =
            PID_SCAN_CURSOR.fetch_add(MAX_PROCS_SCANNED, Ordering::Relaxed) % pids_to_scan.len();
        pids_to_scan.rotate_left(start);
        pids_to_scan.truncate(MAX_PROCS_SCANNED);
    }
    // R24-T2-02: Enforce strict wall-clock (250ms) and read_link syscall (32,768)
    // budgets plus bounded /proc file reads so socket coverage scans can never
    // starve the main ringbuf event loop.
    const MAX_SCAN_WALL: std::time::Duration = std::time::Duration::from_millis(250);
    const MAX_TOTAL_READLINKS: usize = 32_768;
    const MAX_PROC_FILE_BYTES: u64 = 65_536;
    let read_proc_bounded = |path: &str| -> Option<String> {
        use std::io::Read;
        let f = std::fs::File::open(path).ok()?;
        let mut buf = Vec::with_capacity(1024);
        f.take(MAX_PROC_FILE_BYTES).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    };
    let scan_started = std::time::Instant::now();
    let mut total_readlinks = 0usize;
    let mut budget_hit_reason: Option<&'static str> = None;
    let mut fd_cap_hits = 0usize;
    let mut netns_capped = false;
    let mut inodes_capped = false;
    let mut holders_capped = false;
    let mut total_holders = 0usize;
    for pid in pids_to_scan {
        if scan_started.elapsed() >= MAX_SCAN_WALL {
            budget_hit_reason = Some("wall_budget_exceeded:250ms");
            break;
        }
        if total_readlinks >= MAX_TOTAL_READLINKS {
            budget_hit_reason = Some("readlink_budget_exceeded:32768");
            break;
        }
        let ns = read_ns_tuple(pid);
        if let Some(netns) = ns.netns_ino {
            if let Some(cands) = netns_rep_pids.get_mut(&netns) {
                if cands.len() < MAX_NETNS_REP_CANDIDATES {
                    cands.push(pid);
                }
            } else if netns_rep_pids.len() < MAX_NETNS_SCANNED {
                netns_rep_pids.insert(netns, vec![pid]);
            } else {
                netns_capped = true;
            }
        }
        // RC7-REG-08: Always continue discovering `netns_rep_pids` across all PIDs
        // even after per-socket holder tracking reaches `MAX_SOCKET_HOLDERS_TOTAL`.
        if holders_capped {
            continue;
        }

        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut sock_counts: HashMap<u64, u32> = HashMap::new();
        for (fds_seen, fd_ent) in fds.enumerate() {
            if fds_seen >= MAX_FDS_PER_PROC {
                fd_cap_hits += 1;
                break;
            }
            let Ok(fe) = fd_ent else {
                continue;
            };
            if total_readlinks >= MAX_TOTAL_READLINKS {
                budget_hit_reason = Some("readlink_budget_exceeded:32768");
                break;
            }
            total_readlinks += 1;
            if let Ok(target) = std::fs::read_link(fe.path()) {
                if let Some(ino) = target.to_str().and_then(parse_socket_fd_link) {
                    *sock_counts.entry(ino).or_insert(0) += 1;
                }
            }
        }
        if sock_counts.is_empty() {
            continue;
        }

        let bound_str = |s: String, max_len: usize| -> String {
            if s.len() <= max_len {
                s
            } else {
                let mut end = max_len;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                s[..end].to_string()
            }
        };
        let comm = read_proc_bounded(&format!("/proc/{pid}/comm"))
            .map(|s| bound_str(s.trim().to_string(), 64))
            .unwrap_or_else(|| "unknown".to_string());
        let status = read_proc_bounded(&format!("/proc/{pid}/status")).unwrap_or_default();
        let (uid, ppid) = parse_status_uid_ppid(&status);
        let starttime =
            read_proc_bounded(&format!("/proc/{pid}/stat")).and_then(|s| parse_starttime(&s));
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| p.to_str().map(|s| bound_str(s.to_string(), 512)));
        let cgroup = read_proc_bounded(&format!("/proc/{pid}/cgroup")).and_then(|s| {
            s.lines()
                .next()
                .map(|l| bound_str(l.trim().to_string(), 512))
        });

        for (ino, fd_count) in sock_counts {
            if !inode_holders.contains_key(&ino) && inode_holders.len() >= MAX_TRACKED_SOCKET_INODES
            {
                inodes_capped = true;
                continue;
            }
            if total_holders >= MAX_SOCKET_HOLDERS_TOTAL {
                holders_capped = true;
                break;
            }
            total_holders += 1;
            inode_holders.entry(ino).or_default().push(SocketHolder {
                pid,
                ppid,
                starttime,
                uid,
                comm: comm.clone(),
                exe: exe.clone(),
                cgroup: cgroup.clone(),
                namespaces: ns.clone(),
                fd_count,
            });
        }
    }

    if let Some(reason) = budget_hit_reason {
        snap.coverage_truncated = true;
        snap.truncated_reasons.push(reason.to_string());
    }
    if fd_cap_hits > 0 {
        snap.coverage_truncated = true;
        snap.truncated_reasons.push(format!(
            "fds_capped:{fd_cap_hits}_procs_at_{MAX_FDS_PER_PROC}"
        ));
    }
    if netns_capped {
        snap.coverage_truncated = true;
        snap.truncated_reasons
            .push(format!("netns_capped_at_{MAX_NETNS_SCANNED}"));
    }
    if inodes_capped {
        snap.coverage_truncated = true;
        snap.truncated_reasons.push(format!(
            "socket_inodes_capped_at_{MAX_TRACKED_SOCKET_INODES}"
        ));
    }
    if holders_capped {
        snap.coverage_truncated = true;
        snap.truncated_reasons.push(format!(
            "socket_holders_capped_at_{MAX_SOCKET_HOLDERS_TOTAL}"
        ));
    }

    // W8-M25: Scan each distinct network namespace via candidate PIDs with ENOENT fallback.
    snap.netns_scanned = netns_rep_pids.len();
    let mut table_truncated = false;
    for (netns_ino, cand_pids) in netns_rep_pids {
        let read_net = |file: &str| -> Option<(String, bool)> {
            use std::io::Read as _;
            for &rep_pid in &cand_pids {
                let p = Path::new(&format!("/proc/{rep_pid}/net")).join(file);
                if let Ok(f) = std::fs::File::open(p) {
                    let mut buf = Vec::new();
                    if f.take((MAX_PROC_NET_BYTES + 1) as u64)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        let capped = buf.len() > MAX_PROC_NET_BYTES;
                        if capped {
                            buf.truncate(MAX_PROC_NET_BYTES);
                        }
                        return Some((String::from_utf8_lossy(&buf).into_owned(), capped));
                    }
                }
            }
            None
        };
        let tables = [
            ("raw", 0u8),
            ("raw6", 1u8),
            ("packet", 2u8),
            ("unix", 3u8),
            ("netlink", 4u8),
        ];
        for (fname, kind) in tables {
            if let Some((txt, capped)) = read_net(fname) {
                if capped || txt.lines().skip(1).nth(MAX_TABLE_LINES).is_some() {
                    table_truncated = true;
                }
                match kind {
                    0 => {
                        snap.sockets
                            .extend(parse_proc_net_raw(&txt, SocketFamily::Raw4, netns_ino))
                    }
                    1 => {
                        snap.sockets
                            .extend(parse_proc_net_raw(&txt, SocketFamily::Raw6, netns_ino))
                    }
                    2 => snap.sockets.extend(parse_proc_net_packet(&txt, netns_ino)),
                    3 => snap.sockets.extend(parse_proc_net_unix(&txt, netns_ino)),
                    _ => snap.sockets.extend(parse_proc_net_netlink(&txt, netns_ino)),
                }
            }
        }
    }
    if table_truncated {
        snap.coverage_truncated = true;
        snap.truncated_reasons
            .push(format!("table_lines_capped_at_{MAX_TABLE_LINES}"));
    }

    for attr in classify_socket_fd_sharing(&inode_holders) {
        snap.attributions.insert(attr.socket_inode, attr);
    }

    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_holder(
        pid: u32,
        ppid: u32,
        uid: u32,
        comm: &str,
        netns: u64,
        pidns: u64,
    ) -> SocketHolder {
        SocketHolder {
            pid,
            ppid: Some(ppid),
            starttime: Some(1000 + pid as u64),
            uid: Some(uid),
            comm: comm.to_string(),
            exe: Some(format!("/usr/bin/{comm}")),
            cgroup: Some("0::/system.slice/app.service".to_string()),
            namespaces: NamespaceTuple {
                netns_ino: Some(netns),
                pidns_ino: Some(pidns),
                mntns_ino: Some(4026531840),
                userns_ino: Some(4026531837),
            },
            fd_count: 1,
        }
    }

    #[test]
    fn parses_raw_packet_unix_and_netlink_tables_accurately() {
        let raw_txt = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n   0: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 55101 2 00000000 0\n";
        let raws = parse_proc_net_raw(raw_txt, SocketFamily::Raw4, 4026531992);
        assert_eq!(raws.len(), 1);
        assert_eq!(raws[0].inode, 55101);
        assert!(raws[0].descriptor.contains("ICMP"));

        let pkt_txt = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n00000000 3      3    0003   2     1 0      0      55202\n";
        let pkts = parse_proc_net_packet(pkt_txt, 4026531992);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].inode, 55202);
        assert_eq!(pkts[0].family, SocketFamily::Packet);

        let unix_txt = "Num       RefCount Protocol Flags    Type St Inode Path\n00000000: 00000002 00000000 00010000 0001 01 55303 @stealth_c2_sock\n";
        let unixs = parse_proc_net_unix(unix_txt, 4026531992);
        assert_eq!(unixs.len(), 1);
        assert!(unixs[0].is_abstract_unix);
        assert!(unixs[0].is_listening);
        assert_eq!(unixs[0].descriptor, "@stealth_c2_sock");

        let nl_txt = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n00000000 9   1234       00000000 0        0        0     2        0        55404\n";
        let nls = parse_proc_net_netlink(nl_txt, 4026531992);
        assert_eq!(nls.len(), 1);
        assert_eq!(nls[0].proto_or_type, 9);
        assert!(nls[0].descriptor.contains("NETLINK_AUDIT"));
    }

    #[test]
    fn distinguishes_inherited_fork_sharing_from_cross_namespace_scm_rights_transfer() {
        let mut map = BTreeMap::new();
        // Inherited parent->child in same uid/netns/pidns
        map.insert(
            9001,
            vec![
                mk_holder(100, 1, 1000, "nginx", 4026531992, 4026531836),
                mk_holder(101, 100, 1000, "nginx", 4026531992, 4026531836),
            ],
        );
        // Cross-namespace + cross-UID FD transfer (SCM_RIGHTS / pidfd_getfd)
        map.insert(
            9002,
            vec![
                mk_holder(200, 1, 0, "containerd-shim", 4026531992, 4026531836),
                mk_holder(888, 777, 1000, "implant", 4026532999, 4026532888),
            ],
        );

        let attrs = classify_socket_fd_sharing(&map);
        let a1 = attrs.iter().find(|a| a.socket_inode == 9001).unwrap();
        assert_eq!(a1.sharing_class, SocketSharingClass::InheritedLineage);
        assert!(!a1.cross_uid && !a1.cross_pidns && !a1.cross_netns);

        let a2 = attrs.iter().find(|a| a.socket_inode == 9002).unwrap();
        assert_eq!(
            a2.sharing_class,
            SocketSharingClass::CrossLineageOrNamespaceTransfer
        );
        assert!(a2.cross_uid && a2.cross_pidns && a2.cross_netns);
    }

    #[test]
    fn monitor_baselines_existing_sockets_and_alerts_on_new_raw_packet_abstract_and_cross_ns_fd() {
        let mut mon = SocketCoverageMonitor::new();
        let base = SocketCoverageSnapshot::default();
        mon.set_baseline(&base);

        let mut cur = SocketCoverageSnapshot::default();
        cur.sockets.push(LinuxSocketRecord {
            family: SocketFamily::Packet,
            netns_ino: 4026531992,
            inode: 77001,
            uid: 0,
            proto_or_type: 3,
            descriptor: "type=3 proto=0x0003 iface=2".to_string(),
            is_abstract_unix: false,
            is_listening: true,
        });
        cur.sockets.push(LinuxSocketRecord {
            family: SocketFamily::Unix,
            netns_ino: 4026532999,
            inode: 77002,
            uid: 1000,
            proto_or_type: 1,
            descriptor: "@hidden_agent_ipc".to_string(),
            is_abstract_unix: true,
            is_listening: true,
        });
        cur.attributions.insert(
            77003,
            SocketFdAttribution {
                socket_inode: 77003,
                sharing_class: SocketSharingClass::CrossLineageOrNamespaceTransfer,
                cross_uid: true,
                cross_pidns: true,
                cross_netns: true,
                holders: vec![
                    mk_holder(200, 1, 0, "hostd", 4026531992, 4026531836),
                    mk_holder(888, 777, 1000, "ctr_proc", 4026532999, 4026532888),
                ],
            },
        );

        let findings = mon.compare(&cur, 123_456);
        assert!(findings
            .iter()
            .any(|f| f.detail["reason"] == "af_packet_raw_sniffer_opened"));
        assert!(findings
            .iter()
            .any(|f| f.detail["reason"] == "abstract_unix_socket_listener"));
        assert!(findings
            .iter()
            .any(|f| f.detail["reason"] == "cross_boundary_socket_fd_sharing"
                && f.severity == Severity::Critical));
        // Second identical tick deduplicates cleanly
        assert!(mon.compare(&cur, 200_000).is_empty());
    }

    #[test]
    fn wave6_socket_coverage_evicts_oldest_not_lex_smallest() {
        let mut mon = SocketCoverageMonitor::new();
        assert!(mon.admit_dedup("zzz_first_inserted"));
        assert!(mon.admit_dedup("aaa_second_inserted"));
        for i in 0..MAX_REPORTED_KEYS {
            mon.admit_dedup(&format!("mid_{i:05}"));
        }
        assert!(
            !mon.reported_keys.contains("zzz_first_inserted"),
            "oldest inserted key must be evicted first"
        );
        assert!(
            !mon.reported_keys.contains("aaa_second_inserted"),
            "second oldest inserted key must be evicted second"
        );
    }
}

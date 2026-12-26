//! detect.rs — behavioural detection: raw kernel events → severity-tagged
//! Findings. This is where "an execve happened" becomes "the web worker just
//! spawned an interactive shell — that's a reverse shell."
//!
//! No signatures. Every rule is a statement about *behaviour in context*: who
//! the actor is (app cgroup? app exe?), what they did, against whom.

use crate::anomaly::BehavioralAnomalyEngine;
use crate::audit_chain::AuditChain;
use crate::binary_provenance::{BinaryProvenanceEngine, FsVerityStatus};
use crate::c2::{C2Tracker, ConnectSample};
use crate::cloud_ai_defense::{
    analyze_cloud_ai_file_access, analyze_cloud_ai_threat, analyze_cloud_imds_connect,
    ReconBurstTracker,
};
use crate::config::{Config, ConfigIntegrityObservation};
use crate::dpi_meta::{
    analyze_certificate_metadata, extract_domains_from_cmdline, parse_dns_message,
    parse_tls_client_hello, BoundedWirePacket, CertMetadata, DpiIntelligenceEngine,
    MAX_PAYLOAD_BYTES,
};
use crate::enterprise_guard::{
    analyze_web_enterprise_threat, is_budget_eligible, AlertBudgetController, BudgetDecision,
    ExceptionEngine, ExceptionRule,
};
use crate::events::{
    cap_bit, cap_names, current_user_ns_inum, pidfd_liveness, signal_name, CredAttempt,
    CredSnapshot, Event, ExeIdentity, FileOp, Kind, Liveness, Protocol, ServiceOp, SignalDelivery,
    CAP_SET_AMBIENT, CAP_SET_BOUNDING, CAP_SET_EFFECTIVE, CAP_SET_INHERITABLE, CAP_SET_PERMITTED,
    TASK_COMM_LEN, WARDEN_CRED_ATTEMPT_ENTRY, WARDEN_CRED_ATTEMPT_RESULT, WARDEN_CRED_CHANGE_CAPS,
    WARDEN_CRED_CHANGE_EGID, WARDEN_CRED_CHANGE_EUID, WARDEN_CRED_CHANGE_FSGID,
    WARDEN_CRED_CHANGE_FSUID, WARDEN_CRED_CHANGE_GID, WARDEN_CRED_CHANGE_NS,
    WARDEN_CRED_CHANGE_NSUPP, WARDEN_CRED_CHANGE_SECUREBITS, WARDEN_CRED_CHANGE_SGID,
    WARDEN_CRED_CHANGE_SUID, WARDEN_CRED_CHANGE_UID, WARDEN_INTENT_WRITE,
};
#[cfg(test)]
use crate::events::{cgroup_of, exe_of, starttime_of};
use crate::fleet_context::parse_container_context;
use crate::incident::IncidentCorrelator;
use crate::ioc_engine::IocEngine;
use crate::lineage::classify_lineage_hops;
use crate::net_defense::{
    analyze_volume_exfil, classify_high_risk_endpoint, propose_egress_containment,
    NetworkDefenseEngine,
};
use crate::network_intel::{
    NetworkIntelEvent, NetworkIntelTracker, Observation as NetworkObservation, PrepKind,
};
use crate::persistence::{
    package_write_is_low_risk, Observation, PersistenceEvent, PersistenceTracker,
};
use crate::proc_reader::ProcReader;
use crate::process_identity::{ExeInode, LifecycleTransition, ProcessIdentityEngine};
use crate::procscan::{ProcIdentity, Protected};
use crate::quarantine::{QuarantineController, QuarantineMode};
use crate::ransomware_defense::{
    analyze_recovery_inhibition, FileId, FileOpStage, RansomwareGuard,
};
use crate::rootkit_defense::analyze_kernel_threat;
use crate::rule_engine::CustomRuleEngine;
use crate::threat_intel::{analyze_exec_behavior, KillChainCorrelator};
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
mod access;
mod bpf;
mod connect;
mod coverage;
mod creds;
mod exec;
mod file;
mod mount;
mod services;

/// Severity ladder — mirrors the strings WardenCloud's ingest expects.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// The Warden `endpoint:*` event taxonomy (the reserved kill-chain slots).
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingType {
    #[serde(rename = "endpoint:process_creation")]
    ProcessCreation,
    #[serde(rename = "endpoint:self_tamper")]
    SelfTamper,
    #[serde(rename = "endpoint:privilege_change")]
    PrivilegeChange,
    #[serde(rename = "endpoint:network_connect")]
    NetworkConnect,
    /// Phase 4: a bounded, confidence-bearing local beaconing signal. A
    /// behavioural observation, not a verdict and never a kill request.
    #[serde(rename = "endpoint:c2_beaconing")]
    C2Beaconing,
    #[serde(rename = "endpoint:module_load")]
    ModuleLoad,
    #[serde(rename = "endpoint:file_tamper")]
    FileTamper,
    #[serde(rename = "endpoint:new_service")]
    NewService,
    #[serde(rename = "endpoint:listen")]
    ListenBackdoor,
    #[serde(rename = "endpoint:bpf_load")]
    BpfLoad,
    #[serde(rename = "endpoint:mount")]
    MountEscape,
    #[serde(rename = "endpoint:access_denied")]
    AccessDenied,
    /// The sensor reporting a degradation of its OWN delivery path (findings
    /// lost, dead-lettered, or isolated). Not an attacker action — this slot is
    /// for the platform's own operational picture, and carries no kill intent.
    #[serde(rename = "endpoint:self_degraded")]
    SelfDegraded,
    /// Bounded persistence lifecycle correlation: an artifact advanced from
    /// creation to enablement, activation, or execution. Not a kill request.
    #[serde(rename = "endpoint:persistence_chain")]
    PersistenceChain,
    /// Metadata-only observation of a configured sensitive file. This is NOT
    /// an access-denied event: nothing was blocked, and no file content, key
    /// material or environment was read to produce it.
    #[serde(rename = "endpoint:sensitive_file_observed")]
    SensitiveFileObserved,
    /// Bounded network lifecycle/discovery/exposure/relay correlation. A focused
    /// metadata-only observation, never a verdict and never a kill request.
    #[serde(rename = "endpoint:network_intel")]
    NetworkIntel,
    /// Wave-5 report-only OS hardening posture finding (Secure Boot, kernel
    /// lockdown, IMA, dm-verity). Never a kill request.
    #[serde(rename = "endpoint:os_posture")]
    OsPosture,
}

impl FindingType {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingType::ProcessCreation => "endpoint:process_creation",
            FindingType::SelfTamper => "endpoint:self_tamper",
            FindingType::PrivilegeChange => "endpoint:privilege_change",
            FindingType::NetworkConnect => "endpoint:network_connect",
            FindingType::C2Beaconing => "endpoint:c2_beaconing",
            FindingType::ModuleLoad => "endpoint:module_load",
            FindingType::FileTamper => "endpoint:file_tamper",
            FindingType::NewService => "endpoint:new_service",
            FindingType::ListenBackdoor => "endpoint:listen",
            FindingType::BpfLoad => "endpoint:bpf_load",
            FindingType::MountEscape => "endpoint:mount",
            FindingType::AccessDenied => "endpoint:access_denied",
            FindingType::SelfDegraded => "endpoint:self_degraded",
            FindingType::PersistenceChain => "endpoint:persistence_chain",
            FindingType::SensitiveFileObserved => "endpoint:sensitive_file_observed",
            FindingType::NetworkIntel => "endpoint:network_intel",
            FindingType::OsPosture => "endpoint:os_posture",
        }
    }
}

/// Process evidence block — the attribution the network layer can't see.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// Clock ticks since boot at which this process started (W-R3). Captured
    /// alongside the pid so the responder can prove, immediately before
    /// signalling, that the pid still names *this* process and not a later one
    /// that inherited the number. `None` means /proc could not be read (it may
    /// be mounted with `hidepid=`) — the responder treats that as unverified
    /// identity rather than as a match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starttime: Option<u64>,
}

/// A judged finding, ready to log, act on, and ship to WardenCloud.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub event_type: FindingType,
    pub severity: Severity,
    pub summary: String,
    /// The kernel's monotonic event timestamp (`bpf_ktime_get_ns`, in
    /// nanoseconds) from the raw ring-buffer record that produced this
    /// finding. `0` means the finding has no kernel event to anchor to — a
    /// locally synthesised degradation finding, a test, or a record built
    /// before this field existed. It is deliberately NOT a Unix time: the
    /// bridge converts it using a same-instant clock sample and labels both
    /// values on the wire. Never substitute the agent's processing time for
    /// this when judging event chronology.
    #[serde(skip)]
    pub source_ts_ns: u64,
    pub process: ProcessInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_pid: Option<u32>,
    /// Whether a local responder should consider acting (kill). The policy
    /// engine in main decides if it actually does, per config + mode.
    ///
    /// `#[serde(skip)]` here is about this struct's own JSON, not about the wire:
    /// the envelope ships the same bool under the name `enforcement_requested`
    /// (`bridge::envelope`), because the far side needs it to read `action`
    /// correctly. One spelling on the wire, deliberately.
    #[serde(skip)]
    pub wants_kill: bool,
    pub detail: serde_json::Value,
}

/// Prune the per-actor burst map once it holds more than this many pids. The
/// walk is amortised and only runs when the map is this large; below it, the
/// per-event cost is one hash lookup, as before.
const BURST_MAP_PRUNE_AT: usize = 4096;

/// How many process identities the `/proc` evidence cache may hold. Same shape as
/// the burst-map bound: the map is sized for a busy host, and the eviction walk
/// only runs once it is actually full.
const ENRICH_CACHE_MAX: usize = 4096;

/// `/proc` evidence for one *process image*, reused across events until the cache
/// window in `[runtime] enrich_cache_ms` expires (W2K-13).
///
/// Deliberately not a whole `ProcessInfo`: `pid`, `ppid`, `uid` and `comm` ride
/// on the event itself, measured by the kernel when the event happened, so
/// caching them would only make a finding report the kernel's own numbers from
/// an earlier moment. What costs four syscalls to get — and is what this caches
/// — is the readlink and the three file reads.
#[derive(Clone)]
struct CachedProc {
    exe: Option<String>,
    cmdline: Option<String>,
    cgroup: Option<String>,
    fetched_at: Instant,
}

impl CachedProc {
    /// A cache hit plus the numbers the event itself carries — which is all of
    /// them, except the three that cost reads.
    fn into_process(self, e: &Event, starttime: u64) -> ProcessInfo {
        ProcessInfo {
            pid: e.actor_pid,
            ppid: e.actor_ppid,
            uid: e.actor_uid,
            comm: e.comm.clone(),
            exe: self.exe,
            cmdline: self.cmdline,
            cgroup: self.cgroup,
            starttime: Some(starttime),
        }
    }
}

impl From<&ProcessInfo> for CachedProc {
    fn from(p: &ProcessInfo) -> Self {
        Self {
            exe: p.exe.clone(),
            cmdline: p.cmdline.clone(),
            cgroup: p.cgroup.clone(),
            fetched_at: Instant::now(),
        }
    }
}

/// RAII marker for the single event being judged. Dropping it closes the scope;
/// the memo it protected is reset (not read) when the next scope opens, so a
/// value can never leak across events.
struct EventScope<'a> {
    depth: &'a Cell<u32>,
}

impl Drop for EventScope<'_> {
    fn drop(&mut self) {
        self.depth.set(self.depth.get().saturating_sub(1));
    }
}

/// Short-lived provenance trust-tier memo for a single `(pid, starttime)` identity.
/// Bounded by `PROVENANCE_TIER_TTL` so in-place binary replacements on long-lived
/// processes are re-verified promptly, and never caches failed inspections.
const PROVENANCE_TIER_TTL: Duration = Duration::from_secs(5);

struct ProvenanceTierEntry {
    exe: String,
    is_unpackaged: bool,
    is_packaged_trusted: bool,
    cached_at: Instant,
}

type ProvenanceTierCache = crate::bounded_lru::BoundedLruMap<(u32, u64), ProvenanceTierEntry>;

/// Returns true when an executable path points to an ephemeral/world-writable
/// staging location or an unlinked binary — paths where legitimate setuid/system
/// binaries never live.
/// Lexically canonicalize a POSIX path by collapsing `//`, `/./`, and `/a/../`
/// segments without touching the filesystem and without crossing root `/`.
/// Non-absolute relative paths keep their relative form with `..` segments
/// collapsed where possible.
pub(crate) fn canonicalize_lexical_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("memfd:") {
        return trimmed.to_string();
    }
    let abs = trimmed.starts_with('/');
    let trailing_slash = trimmed.len() > 1 && trimmed.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if abs {
                parts.pop();
            } else if parts.last().is_some_and(|p| *p != "..") {
                parts.pop();
            } else {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    let mut out = if abs {
        let mut s = String::from("/");
        s.push_str(&parts.join("/"));
        s
    } else {
        parts.join("/")
    };
    if trailing_slash && !out.is_empty() && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Returns true when an executable path points to an ephemeral/world-writable
/// staging location or an unlinked binary — paths where legitimate setuid/system
/// binaries never live.
fn is_staging_or_ephemeral_exe(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty() {
        return false;
    }
    if p.starts_with("memfd:") || p.starts_with("/memfd:") || p.ends_with("(deleted)") {
        return true;
    }
    let canon = canonicalize_lexical_path(p);
    canon.starts_with("/tmp/")
        || canon.starts_with("/var/tmp/")
        || canon.starts_with("/dev/shm/")
        || canon.starts_with("/run/shm/")
        || canon.starts_with("/memfd:")
}

/// Returns true ONLY when `ip` is a globally routable public IP address
/// (excludes loopback, RFC1918 private, link-local, CGNAT 100.64.0.0/10, ULA,
/// unspecified, broadcast, and multicast).
fn is_public_external_ip(ip_str: &str) -> bool {
    // R36-T2-07: Canonicalize IPv4-mapped IPv6 before public/private classification.
    let Some(ip) = crate::net_canon::parse_canonical_ip(ip_str) else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_cgnat
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

/// Matches a numeric `/proc/<pid>` mount path (classic non-bind `mount -t tmpfs`
/// PID-hiding rootkit technique). Never matches `/proc`, `/proc/self/fd/*`, or
/// `/proc/sys/*`.
fn is_proc_pid_mount_target(path: &str) -> bool {
    let collapsed = normalize_proc_slashes(path.trim());
    let Some(rest) = collapsed.strip_prefix("/proc/") else {
        return false;
    };
    let rest = rest.trim_end_matches('/');
    let first = rest.split('/').next().unwrap_or("");
    !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit())
}

/// One set*id LSM attempt retained for bounded correlation with a later
/// `commit_creds` state. Keyed by `(process id, kernel thread id)`; the kernel
/// stamped both independently, so nothing here infers a thread from a pid.
#[derive(Debug, Clone)]
struct AttemptEvidence {
    attempt: CredAttempt,
    ts_ns: u64,
}

/// Metadata about the executable that backed a credential transition. Only
/// booleans/availability travel into a finding: no file bytes, extended
/// attribute values, hashes or key material are read.
#[derive(Debug, Clone, Default, Serialize)]
struct ExecContext {
    /// The executable could be stat()ed. `false` for a deleted binary or a
    /// `/proc` entry that disappeared before the judge ran.
    stat_available: bool,
    /// Mode bit S_ISUID was set on the executable.
    setuid_bit: bool,
    /// Mode bit S_ISGID was set on the executable.
    setgid_bit: bool,
    /// `security.capability` xattr exists. `None` means the kernel would not
    /// say (not that the capability set is empty) — never reported as "no".
    file_capability_xattr: Option<bool>,
}

/// Stat an executable for the SUID/SGID/file-capability context of a
/// credential transition. Opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// and queries both `fstat` and `fgetxattr(..., NULL, 0)` on the single opened fd so
/// symlinks are never followed and stat/xattr cannot diverge by TOCTOU (M-3).
fn executable_context(path: Option<&str>, enabled: bool) -> ExecContext {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut out = ExecContext::default();
    let (Some(path), true) = (path, enabled) else {
        return out;
    };
    let (Ok(name), Ok(c_path)) = (CString::new("security.capability"), CString::new(path)) else {
        return out;
    };
    // SAFETY: `c_path` is a live NUL-terminated string; O_NOFOLLOW refuses trailing symlinks
    // and O_NONBLOCK prevents FIFO/device blocking before `fstat`.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return out;
    }
    // SAFETY: `raw_fd` is newly opened and owned uniquely by this scope.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open and `st` points to stack storage of `libc::stat`.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return out;
    }
    // SAFETY: `fstat` succeeded so `st` is fully initialized.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return out;
    }
    out.stat_available = true;
    out.setuid_bit = st.st_mode & libc::S_ISUID != 0;
    out.setgid_bit = st.st_mode & libc::S_ISGID != 0;
    // SAFETY: `fd` is valid and `name` is NUL-terminated; NULL/0 asks only for size.
    let size = unsafe { libc::fgetxattr(fd.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
    out.file_capability_xattr = match size {
        n if n >= 0 => Some(true),
        _ => match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENODATA) => Some(false),
            _ => None,
        },
    };
    out
}

/// Which capability names the operator marked as high-risk, as a bitmask.
fn sensitive_cap_mask(names: &[String]) -> u64 {
    names
        .iter()
        .filter_map(|name| cap_bit(name).map(|bit| 1u64 << bit))
        .fold(0u64, |a, b| a | b)
}

/// Named fields of a packed credential change mask. Unknown bits are rendered
/// numerically, so a newer kernel's field cannot masquerade as "no change".
fn change_mask_names(mask: u32) -> Vec<String> {
    const FIELDS: [(u32, &str); 10] = [
        (WARDEN_CRED_CHANGE_UID, "uid"),
        (WARDEN_CRED_CHANGE_GID, "gid"),
        (WARDEN_CRED_CHANGE_EUID, "euid"),
        (WARDEN_CRED_CHANGE_SUID, "suid"),
        (WARDEN_CRED_CHANGE_FSUID, "fsuid"),
        (WARDEN_CRED_CHANGE_EGID, "egid"),
        (WARDEN_CRED_CHANGE_SGID, "sgid"),
        (WARDEN_CRED_CHANGE_FSGID, "fsgid"),
        (WARDEN_CRED_CHANGE_CAPS, "capabilities"),
        (WARDEN_CRED_CHANGE_SECUREBITS, "securebits"),
    ];
    let mut out: Vec<String> = FIELDS
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect();
    if mask & WARDEN_CRED_CHANGE_NS != 0 {
        out.push("user_namespace".into());
    }
    if mask & WARDEN_CRED_CHANGE_NSUPP != 0 {
        out.push("supplementary_groups".into());
    }
    let known = FIELDS.iter().fold(0u32, |m, (bit, _)| m | bit)
        | WARDEN_CRED_CHANGE_NS
        | WARDEN_CRED_CHANGE_NSUPP;
    let unknown = mask & !known;
    if unknown != 0 {
        out.push(format!("unknown_bits:{unknown:#x}"));
    }
    out
}

/// How the snapshot's user namespace relates to the agent's own. UID 0 in a
/// different user namespace is NOT host root, so the judge uses this to cap
/// both severity and the words it is willing to put in a finding.
fn namespace_scope(snapshot: &CredSnapshot, agent_ns: Option<u64>) -> (String, bool) {
    let initial = snapshot.user_ns_inum != 0
        && (snapshot.parent_user_ns_inum == 0
            || snapshot.parent_user_ns_inum == snapshot.user_ns_inum);
    let scope = match (agent_ns, snapshot.user_ns_inum) {
        (None, 0) => "unknown",
        (None, _) => "numerically_reported_scope_unknown",
        (Some(_agent), 0) => "unknown",
        (Some(agent), ns) if ns == agent => "same_namespace_as_agent",
        _ => "different_user_namespace",
    };
    (scope.to_string(), initial)
}

/// What `--explain` hands in place of the three `/proc` reads.
///
/// The shape is deliberately identical to the three fields of `CachedProc` and
/// `ProcessInfo` that cost syscalls, and deliberately does not include `pid`,
/// `ppid`, `uid` or `comm`: those ride on the event and are the kernel's own
/// numbers, so an explaining run keeps taking them from the record it is
/// judging. A hypothetical event has no `/proc` entry to read, and inventing one
/// would let the CLI answer "what would Warden have said" with evidence Warden
/// never had. Nothing here is ever set by the daemon path —
/// [`Detector::new`] leaves it `None` and only [`Detector::for_explain`] fills
/// it, which is what keeps this a question-answering seam rather than a policy
/// one.
#[derive(Debug, Clone)]
pub(crate) struct FabricatedEvidence {
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub cgroup: Option<String>,
}

/// A pid that cannot exist on any Linux host (`PID_MAX_LIMIT` is far below it),
/// used by `--explain` so a hypothetical actor can never collide with
/// [`Detector::self_pid`] — the ptrace READ self-exemption is real in the daemon,
/// and an explaining run must not trip it by accident.
pub(crate) const IMPOSSIBLE_PID: u32 = u32::MAX;

/// Phase 4 self-visibility. A kernel tripwire can observe a tamper-shaped
/// event and userspace can still decide it was benign (a supervisor reaping a
/// child, a verified reader, an inert signal). Before this ledger, "no finding"
/// was indistinguishable from "no event": the platform saw a quiet host either
/// way. These are counters, not a second detector or a second rule set — every
/// number is taken at the single `Detector::judge` dispatch point, so no judge
/// can be counted twice and no exemption can erase the observation.
#[derive(Debug, Default)]
pub(crate) struct VisibilityLedger {
    observed_tamper_shaped: Cell<u64>,
    findings_from_tamper_shaped: Cell<u64>,
}

pub struct Detector {
    cfg: Config,
    /// Where process identity metadata comes from: direct `/proc` by default,
    /// or the optional authenticated `warden-priv` broker once the core has
    /// dropped `CAP_SYS_PTRACE`. Never falls back from broker to `/proc`.
    proc_reader: ProcReader,
    /// See [`VisibilityLedger`]. Bounded by the counter width and never used as
    /// evidence of a specific attack — only of what the sensor actually saw.
    visibility: VisibilityLedger,
    /// Per-actor sliding window of recent destructive-file-op timestamps (ns),
    /// for the behavioural ransomware (mass-modification) rule. Keyed by actor
    /// pid. Interior-mutable because `judge` takes `&self` — the event loop is
    /// single-threaded, so a plain RefCell is sufficient and lock-free.
    file_bursts: RefCell<HashMap<u32, VecDeque<u64>>>,
    /// Start-time anchors for `file_bursts` so PID reuse resets stale windows.
    file_burst_anchors: RefCell<HashMap<u32, u64>>,
    /// W2K-13: fetched `/proc` evidence, keyed by `(pid, start time)`. The start
    /// time is what makes the key an identity rather than a number: the kernel
    /// recycles pids, and a recycled pid necessarily starts later, so a new
    /// occupant misses here instead of inheriting someone else's exe and cgroup.
    proc_evidence: RefCell<crate::bounded_lru::BoundedLruMap<(u32, u64), CachedProc>>,
    /// Complete `/proc` fetches served by this detector. The counter is what turns
    /// "the cache saves reads" from a claim into something a test can assert.
    enrich_fetches: Cell<u64>,
    /// Events whose evidence came from `proc_evidence` rather than from `/proc`.
    enrich_hits: Cell<u64>,
    /// Enrichment already performed for the event currently being judged. One
    /// event is handed to several judges (`judge`, `observe_network_intel`,
    /// `evaluate_coverage_upgrade`), and each used to re-read `/proc/<pid>/stat`
    /// for the same actor. This memo is only visible while an event scope is
    /// open, so nothing can carry over to the next event — the `(pid, starttime)`
    /// cache remains the only cross-event memory.
    event_proc: RefCell<Option<(u32, ProcessInfo)>>,
    /// The identity anchor resolved during this event, including the honest
    /// "unreadable" answer (`Some(None)`), so a second judge does not repeat a
    /// read that already failed.
    event_start: Cell<Option<(u32, Option<u64>)>>,
    /// Non-zero while an event scope is open. A plain counter (not a boolean)
    /// lets `judge_and_drain` wrap `judge` and still share the memo with
    /// `evaluate_coverage_upgrade`.
    event_scope_depth: Cell<u32>,
    /// `/proc/<pid>/stat` reads performed to resolve identity anchors. The
    /// per-event memo is only real if this stays at one per event; the test
    /// below asserts exactly that.
    anchor_reads: Cell<u64>,
    /// Bounded `(pid, starttime) -> (exe, is_unpackaged, is_packaged_trusted)` cache
    /// for `evaluate_coverage_upgrade`, invalidated on `Kind::Exec` and `Kind::ProcExit`.
    provenance_tier_cache: RefCell<ProvenanceTierCache>,
    /// Fetches that returned an incomplete attribution: no kernel start-time
    /// anchor, or no executable path. This is a MEASURED failure count, not an
    /// inference from silence — an unreadable `/proc` is reported here instead
    /// of quietly producing a finding with no identity.
    enrich_failed: Cell<u64>,
    /// This process's own pid. The proc scanner reads /proc/<pid> of every
    /// protected process to keep its identity table fresh, and each read raises
    /// `security_ptrace_access_check`; without this the guardian reports *itself*
    /// A pid cannot be spoofed the way a comm can, and RASA-006 further anchors
    /// this identity to `self_starttime` and `self_exe_inode` so PID reuse
    /// or process impersonation can never claim Warden's self-exemptions.
    self_pid: u32,
    self_starttime: Option<u64>,
    self_exe_inode: Option<ExeIdentity>,
    /// D4: the control-plane addresses this daemon itself dials. A connect by
    /// `self_pid` to one of these is Warden's own uplink, not host egress, and
    /// must not be reported as C2. IP literals are collected from the config in
    /// [`Detector::new`]; resolved uplink names are added by
    /// [`Detector::seed_own_uplink_ips`] at daemon startup.
    own_uplink_ips: RefCell<Vec<IpAddr>>,
    /// D4: directories this daemon writes itself (bridge spool, replay ledger,
    /// heartbeat sequence, quarantine and audit-head state). Only writes made
    /// by `self_pid` under these are treated as bookkeeping; the guard is
    /// deliberately not a blanket "ignore everything Warden's pid does".
    own_state_dirs: Vec<PathBuf>,
    /// W2K-10: the protected set exactly as it was when the kernel's pid-keyed
    /// map was last written, each pid bound to the start time it had then.
    ///
    /// `protected_pids` in the kernel is keyed by tgid alone — a map cannot carry
    /// an identity — so the kernel's "this target is protected" is only ever as
    /// fresh as the last `PROTECT_REFRESH`. When a protected process dies and its
    /// number is handed to something else, the kernel keeps emitting for the
    /// stale number and the judges below would report a takedown of a process
    /// that is not protected. `src/main.rs` refreshes this alongside the map, so
    /// the two are never more than one tick out of step.
    ///
    /// Empty by default, which is a *deliberate* fail-open: with no recorded
    /// identities there is nothing to compare a live start time against, and no
    /// takedown is ever silenced for lack of evidence.
    protected: RefCell<Protected>,
    /// W2K-20b: `Some` only for an `--explain` run, where the actor is
    /// hypothetical and its `/proc` entry does not exist. `None` is the daemon's
    /// normal state and the only state the production path ever reaches.
    fabricated: Option<FabricatedEvidence>,
    /// Phase 4: bounded per-process beaconing state over CONNECT telemetry.
    /// Interior-mutable like `file_bursts`; the event loop is single-threaded.
    c2: RefCell<C2Tracker>,
    /// Phase 1 → Phase 4 quality link. `None` means the live ring-loss ratio
    /// could not be read, which caps C2 confidence rather than inflating it.
    c2_ring_loss: Cell<Option<f64>>,
    /// Phase 7: positive proof that an egress denial primitive is loaded,
    /// attached and backed by a known-good policy map. `None` (the default)
    /// means no proof was ever supplied, so every policy-DENY finding stays an
    /// observe-only finding. The daemon sets this from the *kernel-verified*
    /// runtime state after startup and every SIGHUP; config alone never does.
    egress_preflight: Cell<Option<crate::policy::Preflight>>,
    /// Bounded persistence-lifecycle state. Interior-mutable like the other
    /// trackers: `judge` takes `&self`, and the event loop is single-threaded.
    /// Findings produced here are drained separately by `main.rs`, because one
    /// kernel event can advance the chain even when the normal judge stays silent.
    persistence: RefCell<PersistenceTracker>,
    /// Bounded network intelligence: lifecycle, discovery shape, exposure,
    /// relay ambiguity and cross-domain correlation over the same events.
    network_intel: RefCell<NetworkIntelTracker>,
    /// Bounded set*id RESULT evidence retained for correlation with a later
    /// verified `commit_creds` state. Keyed by BOTH the process-level actor pid
    /// and the kernel thread id carried in the packed records; no key is ever
    /// derived by guessing a thread from a pid.
    cred_attempts: RefCell<HashMap<(u32, u32), AttemptEvidence>>,
    cred_attempts_order: RefCell<VecDeque<(u64, (u32, u32))>>,
    kill_chain: RefCell<KillChainCorrelator>,
    net_defense: RefCell<NetworkDefenseEngine>,
    quarantine: RefCell<QuarantineController>,
    anomaly: RefCell<BehavioralAnomalyEngine>,
    ransomware: RefCell<RansomwareGuard>,
    audit_chain: RefCell<AuditChain>,
    /// D3: warn once, not per finding, when the durable chain head cannot be
    /// written. The chain still advances in memory; the next successful write
    /// repairs the on-disk position.
    audit_persist_warned: std::cell::Cell<bool>,
    taint: RefCell<crate::taint::TaintTracker>,
    last_taint_evictions: std::cell::Cell<u64>,
    last_taint_pending_dropped: std::cell::Cell<u64>,
    recon_burst: RefCell<ReconBurstTracker>,
    alert_budget: RefCell<AlertBudgetController>,
    #[allow(dead_code)]
    exceptions: RefCell<ExceptionEngine>,
    ioc_engine: RefCell<IocEngine>,
    rule_engine: RefCell<CustomRuleEngine>,
    incidents: RefCell<IncidentCorrelator>,
    /// Unified pre-detection Process Identity & Lifecycle Engine.
    process_engine: RefCell<ProcessIdentityEngine>,
    /// Bounded stateful DNS/TLS/JA4/Certificate DPI Intelligence Engine.
    dpi_engine: RefCell<DpiIntelligenceEngine>,
    /// Binary Provenance, Execution Trust & Process Lineage Correlator.
    provenance: RefCell<BinaryProvenanceEngine>,
    /// WZ-11: Post-create `io_uring` behavioral correlation guard (ring bursts + post-ring RWX/C2).
    io_uring_guard: RefCell<crate::coverage_upgrade::IoUringBehavioralGuard>,
    /// WZ-11: Adaptive behavioral ransomware engine (canary touch, random suffix, multi-dir fan-out).
    ransomware_behavior: RefCell<crate::coverage_upgrade::RansomwareBehaviorEngine>,
    /// Stage 3: Tiered exfiltration evidence correlator (temporal vs volume vs staging vs canary).
    exfil_correlator: RefCell<crate::stage3_hardening::ExfiltrationEvidenceCorrelator>,
    /// Stage 3: Calibrated unknown malware/ransomware multi-signal behavioral scorer.
    unknown_malware: RefCell<crate::stage3_hardening::UnknownMalwareTracker>,
}

impl Finding {
    pub fn severity_str(&self) -> &'static str {
        self.severity.as_str()
    }
    pub fn event_type_str(&self) -> &'static str {
        self.event_type.as_str()
    }
}

/// Last component of a path. Used to compare an executed binary against
/// `shell_comms`, whose entries are names (`bash`), not paths.
pub(crate) fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

/// `/proc/<pid>/exe` for a binary removed from disk reads `<path> (deleted)` —
/// the kernel appends that to the link target. The part in front of it is still
/// the identity worth matching, so name and location rules strip it; only the
/// fileless rule keys on the suffix itself.
pub(crate) fn exe_identity(exe: &str) -> &str {
    exe.strip_suffix(" (deleted)").unwrap_or(exe)
}

/// Exact executable paths of trusted system/runtime processes that legitimately
/// issue kernel BPF lifecycle commands (attach/detach/link update). This is an
/// identity allowlist read from `/proc/<pid>/exe`; the spoofable `comm` is never
/// consulted. A deleted executable, unreadable exe, `/usr/local/*`, or `bpftool`
/// is deliberately excluded (`RC7-REG-02`).
const TRUSTED_BPF_LIFECYCLE_EXES: &[&str] = &[
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/bin/systemd",
    "/usr/sbin/systemd",
    "/usr/lib/systemd/systemd-executor",
    "/lib/systemd/systemd-executor",
    "/usr/bin/systemd-executor",
    "/usr/sbin/systemd-executor",
    "/usr/bin/runc",
    "/usr/sbin/runc",
    "/usr/bin/crun",
    "/usr/sbin/crun",
    "/usr/bin/containerd",
    "/usr/sbin/containerd",
    "/usr/bin/dockerd",
    "/usr/sbin/dockerd",
    "/usr/bin/podman",
    "/usr/sbin/podman",
];

/// Exact executable paths of host init/mount helpers whose kernel-filesystem
/// mounts (cgroup2 at boot, tracefs option remounts) are routine host management.
/// Only honoured outside the monitored app cgroup; in-cgroup cgroup/debugfs
/// mounts always fire (`RC7-REG-03`).
const TRUSTED_KERNELFS_MOUNT_EXES: &[&str] = &[
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/bin/systemd",
    "/usr/sbin/systemd",
    "/usr/lib/systemd/systemd-executor",
    "/lib/systemd/systemd-executor",
    "/usr/bin/systemd-executor",
    "/usr/sbin/systemd-executor",
    "/usr/lib/systemd/systemd-remount-fs",
    "/lib/systemd/systemd-remount-fs",
    "/usr/bin/mount",
    "/bin/mount",
    "/usr/sbin/mount",
    "/sbin/mount",
    "/usr/bin/umount",
    "/bin/umount",
    "/usr/sbin/umount",
    "/sbin/umount",
    "/usr/bin/runc",
    "/usr/sbin/runc",
    "/usr/bin/crun",
    "/usr/sbin/crun",
    "/usr/bin/containerd",
    "/usr/sbin/containerd",
    "/usr/bin/dockerd",
    "/usr/sbin/dockerd",
    "/usr/bin/podman",
    "/usr/sbin/podman",
];

/// Is the file the kernel named one of the files these paths name?
///
/// The kernel's half of the comparison is `(s_dev, i_ino)` stamped inside the hook;
/// the configured half is produced here by `stat()`ing each path, in the kernel's own
/// `kdev_t` encoding. Two paths that are hardlinks of one file collapse to one inode,
/// so a match means "this exact file", not "this exact name" — which is the claim an
/// authorization has to rest on, and it is the same identity the guarded-inode map
/// keys use (`crate::guard`).
///
/// Three answers, because the third is not a verdict:
/// * `Some(true)` — the kernel-named file is an authorized one.
/// * `Some(false)` — an authorized path resolved, and none of them is that file.
/// * `None` — nothing was comparable: the list is empty (the shipped default) or no
///   entry resolves from this mount namespace. Returning `Some(false)` here would
///   turn an unconfigured host's silence into a conviction, which is a different
///   posture than the one the operator chose.
fn inode_matches_any_path(id: ExeIdentity, paths: &[String]) -> Option<bool> {
    let mut any_resolved = false;
    for path in paths {
        let Some(candidate) = ExeIdentity::of_path(path) else {
            continue;
        };
        any_resolved = true;
        if candidate == id {
            return Some(true);
        }
    }
    any_resolved.then_some(false)
}

/// Verify that `raw_path` claimed for `actor_pid` binds to the real file on
/// the host (not a container/mount-namespace decoy of `/usr/bin/runc`, `/usr/bin/sudo`,
/// etc.). Rejects deleted paths, mismatched kernel `(dev, ino)`, foreign mount
/// namespaces, mismatched live `/proc/<pid>/exe`, and unverified container cgroups.
fn actor_exe_matches_host_binding(
    raw_path: &str,
    actor_pid: u32,
    actor_cgroup: Option<&str>,
    kernel_inode: Option<ExeIdentity>,
    allow_synthetic: bool,
) -> bool {
    if raw_path.ends_with(" (deleted)") {
        return false;
    }
    let path = exe_identity(raw_path);
    if path.is_empty() || !path.starts_with('/') {
        return false;
    }
    if allow_synthetic {
        return true;
    }
    let host_id = ExeIdentity::of_path(path);
    // Live process verification in the daemon's own mount namespace takes precedence
    // over spare kernel inode slots when `/proc/<pid>/exe` is readable and matches
    // the claimed host file inode (same rootfs view, cannot spoof a host path).
    if actor_pid > 1 {
        if let (Ok(self_mnt), Ok(proc_mnt)) = (
            std::fs::read_link("/proc/self/ns/mnt"),
            std::fs::read_link(format!("/proc/{actor_pid}/ns/mnt")),
        ) {
            if self_mnt != proc_mnt {
                return false;
            }
            if let Ok(proc_meta) = std::fs::metadata(format!("/proc/{actor_pid}/exe")) {
                use std::os::unix::fs::MetadataExt as _;
                let live_id = ExeIdentity {
                    dev: crate::guard::to_kernel_dev(proc_meta.dev()),
                    ino: proc_meta.ino(),
                };
                return host_id.is_some() && host_id == Some(live_id);
            }
        }
    }
    if crate::binary_provenance::is_container_cgroup(actor_cgroup) {
        return false;
    }
    if let Some(kid) = kernel_inode {
        return host_id.is_some() && host_id == Some(kid);
    }
    // W8-HI-18: Fail closed when neither live `/proc/<pid>/ns/mnt` + `/proc/<pid>/exe`
    // nor kernel-captured `(exe_dev, exe_ino)` corroborated the claimed host path.
    false
}

/// RC7-187: Verify that a claimed system binary path is non-deleted and, in live
/// daemon mode (`!allow_synthetic`), exists on the host as a regular root-owned
/// non-group/world-writable file matching `kernel_inode` when available.
fn is_verified_host_root_binary(
    raw_path: &str,
    kernel_inode: Option<ExeIdentity>,
    allow_synthetic: bool,
) -> bool {
    if raw_path.ends_with(" (deleted)") {
        return false;
    }
    let path = exe_identity(raw_path);
    if path.is_empty() || !path.starts_with('/') {
        return false;
    }
    if allow_synthetic {
        return true;
    }
    use std::os::unix::fs::MetadataExt as _;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    let Some(kid) = kernel_inode else {
        // W4-H01: Fail closed when kernel exe (dev, ino) is unavailable so an
        // unverified or foreign-namespace actor cannot claim a host root path.
        return false;
    };
    ExeIdentity::of_path(path) == Some(kid)
}

/// Can the name the process chose for itself be the reason a finding is dropped?
///
/// A comm is a string the process picked with `prctl(PR_SET_NAME)`, so every
/// comm-keyed suppressor in this file — `benign_reader_comms`,
/// `expected_privilege_comms`, `allow_loaders` — is a switch an attacker can flip
/// for their own process. This function is what makes a *readable* executable
/// argue back: the name clears the finding when it is the name of the binary we
/// found, and does not when the two contradict each other. It is weaker than a
/// path allowlist, which is why every caller consults the allowlist first, and it
/// needs no configuration, which is why it also runs where the operator has pinned
/// nothing.
///
/// `None` agrees by construction — nothing we read contradicts the name — and that
/// is a statement about the evidence, not a pass: the caller decides what a
/// name-only claim is worth at its own boundary.
///
/// Two tolerances, both from how the kernel reports names and neither from
/// anything an attacker could do:
///  - `/proc/<pid>/comm` is cut at [`TASK_COMM_LEN`] minus one byte, so
///    `systemd-journal` IS `systemd-journald`'s name. A truncated prefix is
///    accepted only at exactly that length, because that is the only length at
///    which truncation can have happened.
///  - A process may re-title a *child* of the same binary with a suffixed name
///    (`runc` reports `runc:[1:CHILD]`), so a comm that is the binary's name plus
///    a separator and a suffix is accepted too.
///
/// The residual, stated plainly: an attacker who puts their payload at a path
/// whose basename equals the name they claim (`/tmp/sudo`) still passes here. That
/// is a file-writing step, not a syscall, and the location rules
/// (`exec_rules.untrusted_exe_prefixes`) and the fileless-exe rules judge it
/// separately. An operator who wants the name to buy nothing at all pins the real
/// paths — `benign_reader_exes`, `expected_privilege_exes`, `allow_loader_exes`.
fn name_agrees_with_exe(comm: &str, exe: Option<&str>) -> bool {
    // RASA-005: Fail closed when `/proc/<pid>/exe` is unreadable — a spoofable
    // `comm` must never suppress findings without a verified executable path.
    let Some(exe) = exe else { return false };
    // W8-M69: A deleted executable must never be cleared by name agreement.
    if exe.ends_with(" (deleted)") {
        return false;
    }
    let base = basename(exe).to_ascii_lowercase();
    let comm = comm.to_ascii_lowercase();
    if comm.is_empty() || base.is_empty() {
        return false;
    }
    if comm == base {
        return true;
    }
    if comm.len() == TASK_COMM_LEN - 1 && base.starts_with(&comm) {
        return true;
    }
    match comm.strip_prefix(&base) {
        // The suffix has to look like a suffix, not like a different word: a
        // separator first (`runc:[1:CHILD]`, `sshd: [accepted]`).
        Some(rest) => matches!(rest.as_bytes().first(), Some(b':' | b'-' | b' ')),
        None => false,
    }
}

/// Can a self-chosen name be the whole reason an implant-capable eBPF load is
/// silent?
///
/// Only when there is no process left to ask. A loader that exited before
/// enrichment leaves no identity for anyone to read — that is the case
/// `allow_loaders` exists for, and the finding calls it the weaker posture it is.
/// A loader still sitting at that pid number is a live process whose binary could
/// not be read and whose name it picked for itself, and that is not a pass: it is
/// the shape this rule was written to catch.
///
/// `Unknown` goes with `Gone`. The two answers that produce it — a kernel without
/// pidfd support, a seccomp filter that refuses `pidfd_open` — mean the probe
/// learned nothing, and "the probe learned nothing" is not evidence that a process
/// is running. Refusing a name because a probe failed would turn a kernel-capability
/// question into a Critical finding, which is the wrong direction for a report-only
/// detector. The gap that leaves is the host's, and the report names it.
fn name_only_clears_a_load(liveness: Liveness) -> bool {
    !matches!(liveness, Liveness::Alive)
}

/// What a signal number does, by the kernel's own default, to a process that has
/// no handler for it.
///
/// The detector used a five-number list — KILL, TERM, STOP, QUIT, ABRT — and
/// called every other number a "takedown attempt" at Medium. Both halves were
/// wrong in opposite directions: SIGHUP, SIGINT, SIGUSR1, SIGUSR2, SIGPIPE,
/// SIGALRM and the whole real-time range *terminate* a target that does not catch
/// them, and were reported below the tier that describes them, while SIGCONT,
/// SIGWINCH, SIGCHLD and SIGURG cannot stop a process at all and were still
/// labelled an attempt on a protected pid.
///
/// Report §87 measured this table instead of quoting one: a throwaway target with
/// its handlers reset to `SIG_DFL`, one signal per process, alive-or-dead read
/// back from `/proc`. The default is deliberately the harsher reading, for the
/// same reason the hook guesses `SI_USER` for an si_code it could not read — a
/// number this table does not know is far more likely to be an unfamiliar member
/// of the terminate-by-default set than a new way to do nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalEffect {
    /// Default action is Term or Core: the target stops existing unless it catches
    /// or ignores the signal.
    Terminates,
    /// Default action is Stop: the target keeps its memory and stops running — an
    /// application that is not executing is not signing, and a guardian frozen here
    /// stops beating for the same reason a dead one does.
    Freezes,
    /// Default action is Ign or Cont: this number cannot take the target out of
    /// service by itself.
    Inert,
}

impl SignalEffect {
    fn as_str(self) -> &'static str {
        match self {
            SignalEffect::Terminates => "terminates",
            SignalEffect::Freezes => "freezes",
            SignalEffect::Inert => "inert",
        }
    }

    /// Can this number take a process out of service on its own?
    fn stops_the_target(self) -> bool {
        !matches!(self, SignalEffect::Inert)
    }
}

fn signal_effect(sig: u32) -> SignalEffect {
    let s = sig as i32;
    if matches!(
        s,
        libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
    ) {
        SignalEffect::Freezes
    } else if matches!(
        s,
        libc::SIGCHLD | libc::SIGCONT | libc::SIGURG | libc::SIGWINCH
    ) {
        SignalEffect::Inert
    } else {
        SignalEffect::Terminates
    }
}

/// The one thing `--explain` needs from the table above, exported so the probe
/// wording cannot drift from the tier it describes — a probe that calls SIGHUP
/// "non-lethal" is offering a change that changes nothing.
pub(crate) fn signal_stops_target(sig: u32) -> bool {
    signal_effect(sig).stops_the_target()
}

/// Who the actor is, as far as this host could verify it, in one sentence the
/// finding carries.
///
/// The point is not to decorate the summary. `endpoint:self_tamper` has always said
/// *someone signalled a protected pid*; what an operator needed and could not get is
/// the reason to believe or doubt the identity attached to it. `comm` is a string the
/// process picked, `/proc/<pid>/exe` is a path the kernel read, and pid 1 belongs to
/// exactly one task on a Linux host.
///
/// Callers reach this only after the parent check has been answered, so the sentence
/// says what the hook ruled out rather than re-deriving it.
fn identity_note(proc: &ProcessInfo) -> String {
    // The actor's uid stays in the finding detail for the remote record, but
    // it has no place in a phrase that can be copied into a local log: it is
    // an account identifier, not an operational correlate. PID and executable
    // evidence still say what the kernel could verify.
    let who = match proc.exe.as_deref() {
        Some(path) => format!("{} running {}", proc.comm, exe_identity(path)),
        None => format!(
            "{} whose executable could not be read — identity NOT verified",
            proc.comm
        ),
    };
    // Three different things a small pid number can mean, and the old two-way test
    // conflated the first two: `pid <= 1` called pid 0 init, which is not true of any
    // task, and it is the number `--explain` always shows because its actor is
    // hypothetical. The sentence below is evidence an operator reads as a claim about
    // who sent the signal, so a pid that names no task must not be handed the one
    // privilege that makes a finding look authorized.
    let role = match proc.pid {
        0 => format!("actor pid 0 names no task — this record has no sender identity to check: {who}"),
        1 => format!("actor pid 1 is init, a pid number no other task can hold: {who}"),
        n => format!("actor pid {n} is not the victim's real parent — the hook settled that at send time: {who}"),
    };
    role
}

/// Is `path` `dir` itself or something below it? A bare `starts_with` would call
/// `/tmpish/stage` a child of `/tmp`, so the boundary byte must be a separator.
pub(crate) fn under_dir(path: &str, dir: &str) -> bool {
    // R22-T2-08: Canonicalize both path and dir lexically so `/var/../tmp/...`
    // or `//tmp/...` cannot bypass untrusted-dir staging checks.
    let canon_path = canonicalize_lexical_path(path);
    let canon_dir = canonicalize_lexical_path(dir);
    let dir = canon_dir.trim_end_matches('/');
    let path = canon_path.as_str();
    path == dir
        || (path.len() > dir.len()
            && path.starts_with(dir)
            && path.as_bytes().get(dir.len()) == Some(&b'/'))
}

/// Normalise a configured state file into the directory it lives in.
///
/// A bare root (`/`, `/tmp`, `/var`) is refused: treating it as "the daemon's
/// state dir" would silently excuse every self-write on a common mount point.
/// Only a nested directory (the shipped `/var/lib/warden`) is narrow enough to
/// be a bookkeeping boundary.
fn state_dir_of(path: &Path) -> Option<PathBuf> {
    // R46-T2-03: Canonicalize lexically and require >= 3 components (RootDir +
    // at least two nested directories such as /var/lib) so bare top-level
    // directories (/tmp, /var, count == 2) are genuinely refused.
    let canon = PathBuf::from(canonicalize_lexical_path(&path.to_string_lossy()));
    let parent = canon.parent()?;
    if parent.components().count() < 3 {
        return None;
    }
    Some(parent.to_path_buf())
}

fn own_uplink_literal_ips(cfg: &Config) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for url in [
        cfg.bridge.as_ref().map(|b| b.url.as_str()),
        cfg.heartbeat.as_ref().map(|h| h.url.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(host) = crate::config::url_host(url) {
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.push(ip);
            }
        }
    }
    ips
}

fn own_state_dirs(cfg: &Config) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut add = |path: &Path| {
        if let Some(dir) = state_dir_of(path) {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    };
    if let Some(b) = cfg.bridge.as_ref() {
        add(&b.spool_path);
        if let Some(q) = b.quarantine_path.as_deref() {
            add(q);
        }
    }
    if let Some(h) = cfg.heartbeat.as_ref() {
        add(Path::new(&h.seq_file));
    }
    if let Some(r) = cfg.cloud_control.replay_state_path.as_deref() {
        add(r);
    }
    // The audit head always lives beside the replay ledger when one is
    // configured, so its directory is already covered above. Keep the shipped
    // state root as an explicit member so the daemon recognises its own writes
    // even when every individual path is at its default.
    dirs.push(PathBuf::from("/var/lib/warden"));
    dirs
}

impl Detector {
    pub fn new(cfg: Config) -> Self {
        if cfg.app.cgroup_contains.is_empty()
            && (cfg.cred_rules.app_privesc_only || cfg.network_rules.app_egress_only)
        {
            log::warn!(
                "config coverage notice: [app].cgroup_contains is empty while app_privesc_only={} and app_egress_only={};                  app-scoped shell, non-staging privesc, and non-staging egress rules are inactive until [app].cgroup_contains is configured",
                cfg.cred_rules.app_privesc_only,
                cfg.network_rules.app_egress_only
            );
        }
        let c2 = C2Tracker::new(cfg.c2_rules.clone());
        let exceptions = ExceptionEngine::from_rules(cfg.exceptions.clone());
        let canary_paths: Vec<String> = cfg
            .file_rules
            .watch_names
            .iter()
            .filter(|p| p.starts_with('/'))
            .cloned()
            .collect();
        let mut ransomware_guard = RansomwareGuard::new();
        for cp in &canary_paths {
            ransomware_guard.register_canary_path(cp, cp.as_str());
        }
        let own_uplink_ips = own_uplink_literal_ips(&cfg);
        let own_state_dirs = own_state_dirs(&cfg);
        // WRD-25: Derive a domain-separated HMAC signing key from configured
        // bridge/heartbeat credentials when available so audit seals carry HMAC tags.
        let audit_chain = {
            let seed = cfg
                .bridge
                .as_ref()
                .map(|b| b.api_key.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    cfg.heartbeat
                        .as_ref()
                        .and_then(|h| h.secret.as_deref())
                        .filter(|s| !s.is_empty())
                });
            match seed {
                Some(secret) => {
                    let mut pre = Vec::with_capacity(32 + secret.len());
                    pre.extend_from_slice(b"warden-audit-chain-hmac-v1|");
                    pre.extend_from_slice(secret.as_bytes());
                    let key = crate::hmac::sha256(&pre).to_vec();
                    crate::hmac::zeroize_bytes(&mut pre);
                    AuditChain::with_hmac_key(key)
                }
                None => AuditChain::new(),
            }
        };
        Self {
            cfg,
            proc_reader: ProcReader::local(),
            visibility: VisibilityLedger::default(),
            file_bursts: RefCell::new(HashMap::new()),
            file_burst_anchors: RefCell::new(HashMap::new()),
            proc_evidence: RefCell::new(crate::bounded_lru::BoundedLruMap::new(ENRICH_CACHE_MAX)),
            enrich_fetches: Cell::new(0),
            enrich_hits: Cell::new(0),
            event_proc: RefCell::new(None),
            event_start: Cell::new(None),
            event_scope_depth: Cell::new(0),
            anchor_reads: Cell::new(0),
            provenance_tier_cache: RefCell::new(crate::bounded_lru::BoundedLruMap::new(2048)),
            enrich_failed: Cell::new(0),
            self_pid: std::process::id(),
            self_starttime: crate::events::starttime_of(std::process::id()),
            self_exe_inode: std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().and_then(ExeIdentity::of_path)),
            own_uplink_ips: RefCell::new(own_uplink_ips),
            own_state_dirs,
            protected: RefCell::new(Protected::default()),
            fabricated: None,
            c2: RefCell::new(c2),
            c2_ring_loss: Cell::new(None),
            egress_preflight: Cell::new(None),
            persistence: RefCell::new(PersistenceTracker::new()),
            network_intel: RefCell::new(NetworkIntelTracker::new()),
            cred_attempts: RefCell::new(HashMap::new()),
            cred_attempts_order: RefCell::new(VecDeque::new()),
            kill_chain: RefCell::new(KillChainCorrelator::new()),
            net_defense: RefCell::new(NetworkDefenseEngine::new()),
            quarantine: RefCell::new(QuarantineController::new(QuarantineMode::Shadow)),
            anomaly: RefCell::new(BehavioralAnomalyEngine::new()),
            ransomware: RefCell::new(ransomware_guard),
            audit_chain: RefCell::new(audit_chain),
            audit_persist_warned: std::cell::Cell::new(false),
            taint: RefCell::new(crate::taint::TaintTracker::new()),
            last_taint_evictions: std::cell::Cell::new(0),
            last_taint_pending_dropped: std::cell::Cell::new(0),
            recon_burst: RefCell::new(ReconBurstTracker::new()),
            alert_budget: RefCell::new(AlertBudgetController::default()),
            exceptions: RefCell::new(exceptions),
            ioc_engine: RefCell::new(IocEngine::new()),
            rule_engine: RefCell::new(CustomRuleEngine::with_builtin_pack()),
            incidents: RefCell::new(IncidentCorrelator::new()),
            process_engine: RefCell::new(ProcessIdentityEngine::new()),
            dpi_engine: RefCell::new(DpiIntelligenceEngine::new()),
            provenance: RefCell::new(BinaryProvenanceEngine::new()),
            io_uring_guard: RefCell::new(crate::coverage_upgrade::IoUringBehavioralGuard::new()),
            ransomware_behavior: RefCell::new(
                crate::coverage_upgrade::RansomwareBehaviorEngine::new(canary_paths),
            ),
            exfil_correlator: RefCell::new(
                crate::stage3_hardening::ExfiltrationEvidenceCorrelator::new(),
            ),
            unknown_malware: RefCell::new(crate::stage3_hardening::UnknownMalwareTracker::new()),
        }
    }

    /// Populate the provenance engine with live host `dpkg`/`apk` package DBs
    /// and kernel IMA runtime measurements (called once at daemon startup).
    pub fn load_host_provenance_databases(&self) {
        *self.provenance.borrow_mut() = BinaryProvenanceEngine::with_host_databases();
    }

    /// Bootstrap canonical identities for all pre-existing processes running before Warden started.
    pub fn bootstrap_process_identity(&self, now_ns: u64) -> usize {
        self.process_engine.borrow_mut().bootstrap_from_proc(now_ns)
    }

    /// Resolve real process context (`comm`, `exe`, `cgroup`, `starttime`) from
    /// `ProcessIdentityEngine` for live DPI wire-header attribution.
    pub fn resolve_process_for_pid(&self, pid: u32) -> ProcessInfo {
        if let Some(canon) = self.process_engine.borrow().get_active(pid) {
            return ProcessInfo {
                pid,
                ppid: canon.ppid,
                uid: canon.uid,
                comm: canon.comm.clone(),
                exe: canon.exe.clone(),
                cmdline: canon.cmdline.clone(),
                cgroup: canon.cgroup.clone(),
                starttime: canon.key.starttime(),
            };
        }
        ProcessInfo {
            pid,
            ppid: 0,
            uid: 0,
            comm: format!("pid:{pid}"),
            exe: self.proc_reader.exe(pid),
            cmdline: None,
            cgroup: self.proc_reader.cgroup(pid),
            starttime: self.proc_reader.starttime(pid),
        }
    }

    /// Load or hot-reload file-backed IoC feeds (with provenance & expiration)
    /// and custom TOML rule packs from `cfg.threat_intel`.
    pub fn reload_intel_and_rules(&self, cfg: &Config, now_epoch: u64) {
        if !cfg.threat_intel.ioc_feed_paths.is_empty() {
            match self
                .ioc_engine
                .borrow_mut()
                .reload_feed_files(&cfg.threat_intel.ioc_feed_paths, now_epoch)
            {
                Ok(reps) => {
                    for r in reps {
                        log::info!(
                            "ioc_engine: loaded {} indicator(s) from {} (sha256={}, skipped_expired={})",
                            r.loaded,
                            r.path,
                            &r.sha256[..12.min(r.sha256.len())],
                            r.skipped_expired
                        );
                    }
                }
                Err(errs) => {
                    for e in errs {
                        log::warn!(
                            "ioc_engine: transactional reload aborted (prior IoCs preserved): {e}"
                        );
                    }
                }
            }
        }
        if !cfg.threat_intel.custom_rule_paths.is_empty() {
            let (loaded, errs) = self
                .rule_engine
                .borrow_mut()
                .reload_from_paths(&cfg.threat_intel.custom_rule_paths);
            log::info!("rule_engine: loaded {loaded} custom rule(s) from configured packs");
            for err in errs {
                log::warn!("rule_engine: pack load error: {err}");
            }
        }
    }

    /// Evict expired IoC indicators on periodic maintenance ticks.
    pub fn prune_expired_iocs(&self, now_epoch: u64) -> usize {
        self.ioc_engine.borrow_mut().prune_expired(now_epoch)
    }

    /// Live counters exposed for accurate Prometheus / SIEM health snapshots.
    pub fn audit_chain_seq(&self) -> u64 {
        self.audit_chain.borrow().seq()
    }

    /// Extract the running tamper-evident audit chain so a SIGHUP reload can
    /// transfer it into the replacement `Detector` without resetting `seq` or
    /// breaking `prev_hash` continuity (VULN-18).
    pub fn take_audit_chain(&self) -> AuditChain {
        std::mem::take(&mut *self.audit_chain.borrow_mut())
    }

    /// Restore a previously extracted audit chain into a newly constructed
    /// `Detector` after SIGHUP reload (VULN-18).
    pub fn restore_audit_chain(&self, chain: AuditChain) {
        *self.audit_chain.borrow_mut() = chain;
    }

    /// Seal `f` into the tamper-evident `AuditChain` using flat detail keys
    /// (`audit_seq`, `audit_prev_hash`, `audit_record_hash`, optional `audit_hmac_tag`);
    /// `bridge::envelope_with_health` wraps them into nested `audit_chain` on the wire.
    pub fn seal_and_attach_audit(&self, f: &mut Finding) {
        crate::safe_log::redact_finding_in_place(f);
        let seal = self.audit_chain.borrow_mut().seal_finding(f);
        if let Some(obj) = f.detail.as_object_mut() {
            obj.insert("audit_seq".to_string(), serde_json::json!(seal.seq));
            obj.insert(
                "audit_prev_hash".to_string(),
                serde_json::json!(seal.prev_hash),
            );
            obj.insert(
                "audit_record_hash".to_string(),
                serde_json::json!(seal.record_hash),
            );
            // Ship the preimage schema and the committed detail digest so a
            // remote verifier can reconstruct the v2 preimage without having to
            // re-implement this crate's canonical-JSON rules. Both keys start
            // with `audit_` and are therefore stripped from the digest itself.
            obj.insert(
                "audit_preimage_version".to_string(),
                serde_json::json!(seal.preimage_version),
            );
            obj.insert(
                "audit_detail_hash".to_string(),
                serde_json::json!(seal.detail_hash),
            );
            if let Some(tag) = seal.hmac_tag {
                obj.insert("audit_hmac_tag".to_string(), serde_json::json!(tag));
            }
        }
        // D3: persist the advanced head after every seal so a restart resumes
        // the chain instead of looking like a reset to a Cloud verifier. A
        // failed write is reported once and is not allowed to drop the finding.
        if let Err(e) = self.audit_chain.borrow().persist() {
            if !self.audit_persist_warned.replace(true) {
                log::warn!(
                    "audit_chain: cannot persist chain head ({e}); the in-memory chain keeps \
                     advancing and the on-disk position will be repaired on the next write"
                );
            }
        }
    }

    /// Run auxiliary sensors (`kernel_integrity`, `socket_coverage`,
    /// `binary_provenance`) through kill-chain/incident correlation and audit sealing.
    pub fn finalize_auxiliary_finding(&self, f: Finding) -> Option<Finding> {
        let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
        self.finalize_finding(f, &canon_ancestors, false, false, None)
    }

    /// Apply dynamic IoCs, custom rules, and exception rules from a verified
    /// WardenCloud signed policy bundle (hot-applied with zero downtime).
    #[allow(dead_code)]
    pub fn apply_cloud_bundle_policies(
        &self,
        iocs: Option<&serde_json::Value>,
        rules: Option<&serde_json::Value>,
        exceptions: Option<&serde_json::Value>,
    ) -> (usize, usize, usize) {
        let mut ioc_count = 0usize;
        let mut rule_count = 0usize;
        let mut exc_count = 0usize;
        if let Some(v) = iocs {
            ioc_count = self
                .ioc_engine
                .borrow_mut()
                .load_json_iocs("wardencloud_bundle", v);
        }
        if let Some(v) = rules {
            match self.rule_engine.borrow_mut().load_json_rules(v) {
                Ok(n) => rule_count = n,
                Err(e) => log::warn!("cloud bundle custom rules rejected: {e}"),
            }
        }
        if let Some(v) = exceptions {
            if let Some(arr) = v
                .as_array()
                .or_else(|| v.get("exceptions").and_then(|x| x.as_array()))
            {
                match serde_json::from_value::<Vec<ExceptionRule>>(serde_json::Value::Array(
                    arr.clone(),
                )) {
                    Ok(parsed) => {
                        let valid: Vec<ExceptionRule> = parsed
                            .into_iter()
                            .filter(|r| match r.validate() {
                                Ok(()) => true,
                                Err(e) => {
                                    log::warn!("cloud bundle exception rejected (W8-M74): {e}");
                                    false
                                }
                            })
                            .collect();
                        exc_count = valid.len();
                        self.exceptions.borrow_mut().replace_rules(valid);
                    }
                    Err(e) => log::warn!("cloud bundle exceptions rejected: {e}"),
                }
            }
        }
        (ioc_count, rule_count, exc_count)
    }

    /// Transactionally apply a verified WardenCloud signed bundle (`rules_toml`,
    /// `ioc_csv`, `exceptions_json`) alongside configured local rules/IoCs.
    pub fn apply_signed_cloud_bundle(
        &self,
        rules_toml: &str,
        ioc_csv: &str,
        exceptions_json: &serde_json::Value,
    ) -> anyhow::Result<(usize, usize, usize)> {
        // W8-M75: Build replacement engines into temporary staged instances and fail
        // closed before swapping if any local feed/rule reload fails, so a transient
        // error never wipes live local feeds or rules.
        let mut staged_rules = CustomRuleEngine::with_builtin_pack();
        if !self.cfg.threat_intel.custom_rule_paths.is_empty() {
            let (_, errs) =
                staged_rules.reload_from_paths(&self.cfg.threat_intel.custom_rule_paths);
            if !errs.is_empty() {
                anyhow::bail!(
                    "cloud bundle merge aborted: local rule reload failed ({})",
                    errs.join("; ")
                );
            }
        }
        let mut rules_loaded = 0usize;
        if !rules_toml.trim().is_empty() {
            rules_loaded = staged_rules.load_toml(rules_toml)?;
        }

        let mut staged_iocs = IocEngine::new();
        let now_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if !self.cfg.threat_intel.ioc_feed_paths.is_empty() {
            if let Err(errs) =
                staged_iocs.reload_feed_files(&self.cfg.threat_intel.ioc_feed_paths, now_epoch)
            {
                anyhow::bail!(
                    "cloud bundle merge aborted: local IoC feed reload failed ({})",
                    errs.join("; ")
                );
            }
        }
        let mut iocs_loaded = 0usize;
        if !ioc_csv.trim().is_empty() {
            // W8-M75: Filter expired cloud IoCs on ingest at `now_epoch`.
            let rep = staged_iocs.load_feed_lines_at("wardencloud_bundle", ioc_csv, now_epoch);
            iocs_loaded = rep.loaded;
        }

        let mut staged_exceptions = self.cfg.exceptions.clone();
        let mut exc_loaded = 0usize;
        if let Some(arr) = exceptions_json
            .as_array()
            .or_else(|| exceptions_json.get("exceptions").and_then(|x| x.as_array()))
        {
            let parsed: Vec<ExceptionRule> =
                serde_json::from_value(serde_json::Value::Array(arr.clone()))?;
            // W8-M74: Validate every cloud exception rule before accepting the bundle.
            for rule in &parsed {
                rule.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            exc_loaded = parsed.len();
            staged_exceptions.extend(parsed);
        }

        *self.rule_engine.borrow_mut() = staged_rules;
        *self.ioc_engine.borrow_mut() = staged_iocs;
        self.exceptions
            .borrow_mut()
            .replace_rules(staged_exceptions);
        Ok((rules_loaded, iocs_loaded, exc_loaded))
    }

    /// Seed or replace exception rules (e.g. from config reload).
    #[allow(dead_code)]
    pub fn replace_exceptions(&self, rules: Vec<ExceptionRule>) {
        self.exceptions.borrow_mut().replace_rules(rules);
    }

    pub fn alerts_suppressed_budget(&self) -> u64 {
        self.alert_budget.borrow().total_suppressed()
    }

    pub fn alerts_suppressed_exception(&self) -> u64 {
        self.exceptions.borrow().suppressed_total()
    }

    pub fn c2_ring_loss_ratio(&self) -> Option<f64> {
        self.c2_ring_loss.get()
    }

    /// `(tamper-shaped events observed, findings emitted from them)` since
    /// start, saturating rather than wrapping. Used by the periodic telemetry
    /// line so a benign exemption cannot masquerade as an absent sensor.
    /// Live operational volume exfiltration evaluator wired into `src/main.rs`.
    pub fn evaluate_volume_exfil(
        &self,
        cgroup: &str,
        bytes_out: u64,
        bytes_in: u64,
        ts_ns: u64,
    ) -> Option<Finding> {
        let exfil = analyze_volume_exfil(bytes_out, bytes_in)?;
        let proc = ProcessInfo {
            pid: 0,
            ppid: 0,
            uid: 0,
            comm: "cgroup-volume".to_string(),
            exe: None,
            cmdline: None,
            cgroup: Some(cgroup.to_string()),
            starttime: None,
        };
        let mut detail = serde_json::json!({
            "reason": exfil.reason,
            "mitre_techniques": exfil.mitre_technique,
            "cgroup": cgroup,
            "tx_bytes": exfil.tx_bytes,
            "rx_bytes": exfil.rx_bytes,
            "asymmetry_ratio": exfil.asymmetry_ratio,
        });
        if let Some(cctx) = parse_container_context(cgroup) {
            detail["container_runtime"] = serde_json::json!(cctx.runtime);
            detail["container_id"] = serde_json::json!(cctx.container_id);
            if let Some(pod_uid) = cctx.k8s_pod_uid {
                detail["k8s_pod_uid"] = serde_json::json!(pod_uid);
            }
        }
        let f = Finding {
            source_ts_ns: ts_ns,
            event_type: FindingType::NetworkIntel,
            severity: Severity::High,
            summary: format!(
                "high-asymmetry outbound exfiltration ({}): cgroup {} sent {} bytes ({:.1}% outbound)",
                exfil.mitre_technique,
                cgroup,
                exfil.tx_bytes,
                exfil.asymmetry_ratio * 100.0
            ),
            detail,
            process: proc,
            target_pid: None,
            wants_kill: false,
        };
        let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
        self.finalize_finding(f, &canon_ancestors, true, true, None)
    }

    /// Bind an observed DNS resolution `domain -> dest_ip` for a process so
    /// subsequent `CONNECT` findings carry full domain attribution.
    #[allow(dead_code)]
    pub fn record_domain_ip_binding(&self, pid: u32, domain: &str, dest_ip: &str, ts_ns: u64) {
        self.dpi_engine
            .borrow_mut()
            .record_domain_ip_binding(pid, domain, dest_ip, ts_ns);
    }

    /// Live bounded wire-payload inspector routed through `DpiIngestionPipeline`
    /// and `DpiIntelligenceEngine` (TLS ClientHello/SNI/ALPN/JA4 + JA4 profile
    /// drift + RFC 1035 DNS DGA/NXDOMAIN/subdomain-tunneling + IoC matching).
    #[allow(dead_code)]
    pub fn inspect_wire_payload(
        &self,
        proc: &ProcessInfo,
        dest_ip: &str,
        dest_port: Option<u16>,
        payload: &[u8],
        ts_ns: u64,
    ) -> Option<Finding> {
        self.inspect_wire_payload_with_extra(proc, dest_ip, dest_port, payload, ts_ns, None)
    }

    /// W8-M37: Like `inspect_wire_payload`, but merges caller-supplied wire-tap
    /// context (`socket_attribution_confidence`, `socket_creator_pid`,
    /// `encrypted_dns`, `tls_parse_confidence`) into `detail` *before* calling
    /// `seal_and_attach_audit()` so `audit_chain::verify_chain()` always verifies.
    #[allow(dead_code)]
    pub fn inspect_wire_payload_with_extra(
        &self,
        proc: &ProcessInfo,
        dest_ip: &str,
        dest_port: Option<u16>,
        payload: &[u8],
        ts_ns: u64,
        extra_detail: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Option<Finding> {
        self.inspect_wire_payload_typed(
            proc,
            dest_ip,
            dest_port,
            None,
            payload,
            ts_ns,
            extra_detail,
        )
    }

    /// RC7-247: Protocol-typed variant of [`Self::inspect_wire_payload_with_extra`]
    /// using explicit `WireProtocol` classification for DNS-layer vs TLS-layer checks.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_wire_payload_typed(
        &self,
        proc: &ProcessInfo,
        dest_ip: &str,
        dest_port: Option<u16>,
        wire_proto: Option<crate::dpi_meta::WireProtocol>,
        payload: &[u8],
        ts_ns: u64,
        extra_detail: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Option<Finding> {
        let service_key = proc
            .cgroup
            .as_deref()
            .or(proc.exe.as_deref())
            .unwrap_or(&proc.comm)
            .to_string();
        let pkt = BoundedWirePacket {
            pid: proc.pid,
            starttime: proc.starttime,
            service_key,
            dest_ip: dest_ip.to_string(),
            dest_port,
            ts_ns,
            payload: payload.to_vec(),
        };

        // Always ingest through the bounded pipeline first so Domain↔IP↔Process
        // bindings, DNS NXDOMAIN/cardinality windows, and per-service JA4
        // baselines stay up to date even on benign traffic.
        let dpi_alert = self.dpi_engine.borrow_mut().ingest_and_analyze_wire(pkt);

        // Also check Threat-Intel IoC matches on bounded payloads.
        let mut parsed_proto = None;
        let ioc_override = if !payload.is_empty() && payload.len() <= MAX_PAYLOAD_BYTES {
            if let Some(tls_meta) = parse_tls_client_hello(payload) {
                parsed_proto = Some(crate::dpi_meta::WireProtocol::Tls);
                let ja4_hit = self.ioc_engine.borrow().match_ja4(&tls_meta.ja4);
                let sni_hit = tls_meta
                    .sni
                    .as_deref()
                    .and_then(|sni| self.ioc_engine.borrow().match_domain(sni));
                // RASA-044: Evaluate extracted TLS SNI against domain IoCs
                // independently of JA4 match (choosing highest severity if both fire).
                match (ja4_hit, sni_hit) {
                    (Some(jh), Some(dh)) if dh.severity > jh.severity => {
                        let sni_val = tls_meta.sni.clone().unwrap_or_default();
                        Some((
                            "ioc_domain_match",
                            dh.severity,
                            dh.mitre_technique.clone(),
                            format!(
                                "Threat-Intel TLS SNI match ({}): pid {} ({}) -> {} SNI {} matched {} ({})",
                                dh.mitre_technique,
                                proc.pid,
                                proc.comm,
                                dest_ip,
                                sni_val,
                                dh.threat_actor,
                                tls_meta.ja4
                            ),
                            tls_meta.sni.clone(),
                            Some(tls_meta.ja4),
                        ))
                    }
                    (Some(jh), _) => Some((
                        "ioc_ja4_match",
                        jh.severity,
                        jh.mitre_technique.clone(),
                        format!(
                            "Threat-Intel JA4 match ({}): pid {} ({}) -> {} matched {} ({})",
                            jh.mitre_technique,
                            proc.pid,
                            proc.comm,
                            dest_ip,
                            jh.threat_actor,
                            tls_meta.ja4
                        ),
                        tls_meta.sni.clone(),
                        Some(tls_meta.ja4),
                    )),
                    (None, Some(dh)) => {
                        let sni_val = tls_meta.sni.clone().unwrap_or_default();
                        Some((
                            "ioc_domain_match",
                            dh.severity,
                            dh.mitre_technique.clone(),
                            format!(
                                "Threat-Intel TLS SNI match ({}): pid {} ({}) -> {} SNI {} matched {} ({})",
                                dh.mitre_technique,
                                proc.pid,
                                proc.comm,
                                dest_ip,
                                sni_val,
                                dh.threat_actor,
                                tls_meta.ja4
                            ),
                            tls_meta.sni.clone(),
                            Some(tls_meta.ja4),
                        ))
                    }
                    (None, None) => None,
                }
            } else if let Some(dns_meta) = parse_dns_message(payload) {
                parsed_proto = Some(crate::dpi_meta::WireProtocol::Dns);
                self.ioc_engine
                    .borrow()
                    .match_domain(&dns_meta.qname)
                    .map(|dom_hit| {
                        (
                            "ioc_domain_match",
                            dom_hit.severity,
                            dom_hit.mitre_technique.clone(),
                            format!(
                                "Threat-Intel domain match ({}): pid {} ({}) queried {} ({})",
                                dom_hit.mitre_technique,
                                proc.pid,
                                proc.comm,
                                dns_meta.qname,
                                dom_hit.threat_actor
                            ),
                            Some(dns_meta.qname),
                            None,
                        )
                    })
            } else {
                None
            }
        } else {
            None
        };

        // RC7-112: Pick highest severity across IoC match and behavioral DPI alert
        // so an IoC match never masks a higher-severity DPI escalation.
        let (reason, severity, mitre, summary, domain_opt, ja4_opt) =
            match (ioc_override, dpi_alert) {
                (Some(hit), Some(al)) => {
                    if al.severity > hit.1 {
                        (
                            al.kind,
                            al.severity,
                            al.mitre_technique.to_string(),
                            format!(
                                "DPI intelligence alert ({}): pid {} ({}) -> {} — {}",
                                al.mitre_technique, proc.pid, proc.comm, dest_ip, al.summary
                            ),
                            al.domain,
                            al.ja4,
                        )
                    } else {
                        hit
                    }
                }
                (Some(hit), None) => hit,
                (None, Some(al)) => (
                    al.kind,
                    al.severity,
                    al.mitre_technique.to_string(),
                    format!(
                        "DPI intelligence alert ({}): pid {} ({}) -> {} — {}",
                        al.mitre_technique, proc.pid, proc.comm, dest_ip, al.summary
                    ),
                    al.domain,
                    al.ja4,
                ),
                (None, None) => return None,
            };

        // W8-M13 + RC7-247: Never attach an IP containment proposal for DNS-layer
        // findings (`WireProtocol::Dns`), using explicit protocol classification
        // rather than `reason.contains("dns")` so TLS DGA/SNI findings on port 443
        // still retain destination IP containment proposals.
        let eff_proto = wire_proto.or(parsed_proto).unwrap_or_else(|| {
            if dest_port == Some(53) {
                crate::dpi_meta::WireProtocol::Dns
            } else {
                crate::dpi_meta::WireProtocol::Unknown
            }
        });
        let is_dns_layer = eff_proto == crate::dpi_meta::WireProtocol::Dns;
        let mut detail = serde_json::json!({
            "reason": reason,
            "mitre_techniques": mitre,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
        });
        if !is_dns_layer {
            let proposal = propose_egress_containment(dest_ip, dest_port, reason, 1800);
            detail["containment_proposal"] = serde_json::json!(proposal);
        }
        if let Some(dom) = domain_opt {
            detail["correlated_domain"] = serde_json::json!(dom);
        }
        if let Some(ja4) = ja4_opt {
            detail["correlated_ja4"] = serde_json::json!(ja4);
        }
        let f = Finding {
            source_ts_ns: ts_ns,
            event_type: FindingType::NetworkIntel,
            severity,
            summary,
            detail,
            process: proc.clone(),
            target_pid: None,
            wants_kill: false,
        };
        let (_, ancestor_pids) = self.process_engine.borrow().ancestry(proc);
        self.finalize_finding(f, &ancestor_pids, true, true, extra_detail)
    }

    /// Evaluate parsed TLS server certificate metadata (self-signed, weak key,
    /// throwaway/expired, C2 default CN, or SNI-vs-SAN mismatch) into a sealed
    /// `NetworkIntel` finding.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_cert_metadata(
        &self,
        proc: &ProcessInfo,
        dest_ip: &str,
        dest_port: Option<u16>,
        cert: &CertMetadata,
        requested_sni: Option<&str>,
        now_epoch: u64,
        ts_ns: u64,
    ) -> Option<Finding> {
        let sig = analyze_certificate_metadata(cert, dest_ip, requested_sni, now_epoch)?;
        let proposal = propose_egress_containment(dest_ip, dest_port, sig.kind, 1800);
        let mut detail = serde_json::json!({
            "reason": sig.kind,
            "mitre_techniques": sig.mitre_technique,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "cert_subject_cn": cert.subject_cn,
            "cert_issuer_cn": cert.issuer_cn,
            "cert_key_bits": cert.key_bits,
            "cert_self_signed": cert.self_signed,
            "containment_proposal": proposal,
        });
        if let Some(sni) = requested_sni {
            detail["correlated_domain"] = serde_json::json!(sni);
        }
        let f = Finding {
            source_ts_ns: ts_ns,
            event_type: FindingType::NetworkIntel,
            severity: sig.severity,
            summary: format!(
                "Suspicious TLS certificate ({}): pid {} ({}) -> {} — {}",
                sig.mitre_technique, proc.pid, proc.comm, dest_ip, sig.summary
            ),
            detail,
            process: proc.clone(),
            target_pid: None,
            wants_kill: false,
        };
        let (_, ancestor_pids) = self.process_engine.borrow().ancestry(proc);
        self.finalize_finding(f, &ancestor_pids, true, true, None)
    }

    pub fn visibility_counts(&self) -> (u64, u64) {
        (
            self.visibility.observed_tamper_shaped.get(),
            self.visibility.findings_from_tamper_shaped.get(),
        )
    }

    /// `(fetches, cache hits, incomplete fetches)` since start. Every number is
    /// measured by this process; an unimplemented stage would stay `None` at
    /// the telemetry boundary rather than being reported as a zero here.
    pub fn enrichment_counts(&self) -> (u64, u64, u64) {
        (
            self.enrich_fetches.get(),
            self.enrich_hits.get(),
            self.enrich_failed.get(),
        )
    }

    /// An attribution is complete only when BOTH the kernel identity anchor and
    /// the executable path were read. Either missing value is a real enrichment
    /// failure and must be counted, never silently accepted as "unattributed".
    fn note_enrichment_completeness(&self, proc: &ProcessInfo) {
        if proc.starttime.is_none() || proc.exe.is_none() {
            self.enrich_failed.set(self.enrich_failed.get() + 1);
        }
    }

    /// Phase 7: publish the kernel-verified egress capability to the judge.
    /// `None` degrades every deny annotation to observe-only; `Some` is only
    /// ever built from attach/map facts by `main.rs`, never from config. The
    /// caller passes a plain `Preflight` (Copy) so no map handle is shared with
    /// the single-threaded event loop.
    pub fn set_egress_preflight(&self, preflight: Option<crate::policy::Preflight>) {
        self.egress_preflight.set(preflight);
    }

    /// Phase 1 → Phase 4: hand the latest measured ring-loss ratio to the
    /// beaconing detector. Called from the same tick that logs the counters;
    /// `None` is honest ("not measurable") and caps C2 confidence at Medium.
    pub fn set_ring_loss_ratio(&self, ratio: Option<f64>) {
        self.c2_ring_loss.set(ratio);
    }

    /// A detector that judges a *hypothetical* event: the evidence `--explain`
    /// was given instead of `/proc`, and a self-pid no real process can carry.
    ///
    /// The self-pid is swapped because `judge_ptrace` exempts a READ-mode ptrace
    /// from `self_pid`, and an explaining CLI's own pid is as arbitrary as the
    /// pid the operator typed — a request about "some process reading /proc"
    /// would otherwise be silenced, or a request about Warden reading its own
    /// protected process would not be judged at all. `IMPOSSIBLE_PID` makes the
    /// exemption untriggerable, and `--explain` prints the rule so the reader
    /// knows the exemption exists.
    pub(crate) fn for_explain(cfg: Config, fabricated: FabricatedEvidence) -> Self {
        Self {
            fabricated: Some(fabricated),
            self_pid: IMPOSSIBLE_PID,
            self_starttime: None,
            self_exe_inode: None,
            ..Self::new(cfg)
        }
    }

    /// RASA-006: Verify that a claimed self-PID action genuinely comes from
    /// this running daemon instance (`pid`, `starttime`, and executable inode).
    fn is_verified_self_actor(
        &self,
        pid: u32,
        starttime: Option<u64>,
        exe: Option<&str>,
        kernel_inode: Option<ExeIdentity>,
    ) -> bool {
        if pid != self.self_pid {
            return false;
        }
        if self.fabricated.is_some() {
            return true;
        }
        if let Some(expected_st) = self.self_starttime {
            let eff_st = starttime.or_else(|| crate::events::starttime_of(pid));
            if eff_st != Some(expected_st) {
                return false;
            }
        }
        if let Some(expected_ino) = self.self_exe_inode {
            if let Some(kid) = kernel_inode {
                if kid != expected_ino {
                    return false;
                }
            } else if let Some(path) = exe {
                if path.ends_with(" (deleted)")
                    || ExeIdentity::of_path(exe_identity(path)) != Some(expected_ino)
                {
                    return false;
                }
            } else {
                let live_ino = std::fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .and_then(|p| {
                        p.to_str()
                            .and_then(|s| ExeIdentity::of_path(exe_identity(s)))
                    });
                if live_ino != Some(expected_ino) {
                    return false;
                }
            }
        }
        true
    }

    /// Broker-aware process identity reads for enrichment. Must be called
    /// before the detector starts handling events; a detector defaults to
    /// direct `/proc` reads.
    pub fn set_proc_reader(&mut self, reader: ProcReader) {
        self.proc_reader = reader;
    }

    #[allow(dead_code)]
    pub fn proc_reader(&self) -> &ProcReader {
        &self.proc_reader
    }

    /// W2K-10 / F09: hand the judges the identity table behind the pid set that
    /// was pushed to the kernel. This includes tripwire-only pids (comm matches)
    /// so PID reuse can still be proven for them; it is NOT the responder's
    /// immunity set and is never passed to `Responder::act`. Called by
    /// `src/main.rs` at startup, on every reconciliation tick, and on SIGHUP
    /// reload — the same three places that write the kernel's pid map.
    pub fn set_protected(&mut self, protected: Protected) {
        *self.protected.borrow_mut() = protected;
    }

    /// D4: add the resolved addresses of the configured control-plane uplinks so
    /// a connect by this daemon to its own Cloud/bridge/heartbeat endpoint is
    /// recognised as its own traffic. Called once by `main.rs` after startup
    /// lookup; names never reach this list unresolved.
    pub fn seed_own_uplink_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let mut known = self.own_uplink_ips.borrow_mut();
        for ip in ips {
            let ip = crate::net_canon::canonicalize_ip(ip);
            if !known.contains(&ip) {
                known.push(ip);
            }
        }
    }

    /// D4: is this a control-plane address the daemon itself dials?
    fn is_own_uplink_ip(&self, ip: &str) -> bool {
        let Some(ip) = crate::net_canon::parse_canonical_ip(ip) else {
            return false;
        };
        self.own_uplink_ips.borrow().contains(&ip)
    }

    /// D4: is this path inside a directory the daemon writes as its own state?
    ///
    /// `starts_with` is component-wise, so `/var/lib/warden-old` is not matched
    /// by `/var/lib/warden`.
    fn is_own_state_path(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        let canon = canonicalize_lexical_path(path);
        let path = Path::new(&canon);
        self.own_state_dirs.iter().any(|dir| path.starts_with(dir))
    }

    /// D3: attach the durable audit-chain head path. Wired only by the daemon,
    /// so a detector constructed by a library or a test never writes to
    /// `/var/lib/warden`. A persisted head, when present, is adopted here.
    pub fn set_audit_chain_state_path(&self, path: Option<PathBuf>) {
        self.audit_chain.borrow_mut().set_state_path(path);
    }

    /// Whether `target_pid` still names the protected process the kernel
    /// recorded it for.
    ///
    /// The kernel's `protected_pids` map is pid-keyed, so a signal or ptrace
    /// aimed at a number that has since been reused reaches userspace labelled
    /// "protected" and would be reported as a takedown attempt. A start time
    /// settles the question, and only a *proven* change of hands silences it:
    ///
    ///  - pid absent from the recorded set → keep. Nothing to compare against,
    ///    and the set is the same one the kernel map was written from, so absence
    ///    means the tick hasn't caught up — not that the target is innocent.
    ///  - recorded, but /proc would not give a start time then → keep, same reason.
    ///  - live start time unreadable (process gone, or `hidepid=`) → keep. This is
    ///    the branch that matters: a successful kill makes the victim disappear,
    ///    so "the target is no longer there" is the sound of the attack
    ///    succeeding and must never be read as "nothing happened".
    ///  - start times agree → the same process; keep.
    ///  - start times disagree → the number changed hands. Report only if the
    ///    process sitting on it now matches the protect policy itself, because
    ///    then the takedown claim is still true of a different victim.
    fn target_is_protected(&self, target_pid: u32) -> bool {
        let recorded = match self.protected.borrow().recorded_starttime(target_pid) {
            None => return true,
            Some(None) => return true,
            Some(Some(start)) => start,
        };
        match self.proc_reader.starttime(target_pid) {
            None => true,
            Some(live) if live == recorded => true,
            Some(live) => {
                let reused = self
                    .cfg
                    .protect
                    .protects(&ProcIdentity::read_with(&self.proc_reader, target_pid));
                if !reused {
                    log::debug!(
                        "detect: pid {target_pid} is still in the kernel's protected map but now \
                         starts at {live}, not the recorded {recorded} — the number was recycled, \
                         not a takedown. Silenced until the next protected-set refresh \
                         (W2K-10).",
                    );
                }
                reused
            }
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    #[cfg(feature = "enterprise")]
    pub fn set_mode(&mut self, mode: crate::config::Mode) {
        self.cfg.mode = mode;
    }

    /// Open the per-event enrichment scope unless one is already open. The outer
    /// caller owns the reset, so `judge_and_drain` can wrap `judge` and still let
    /// `evaluate_coverage_upgrade` reuse what `judge` measured.
    fn enter_event_scope(&self) -> Option<EventScope<'_>> {
        if self.event_scope_depth.get() != 0 {
            return None;
        }
        *self.event_proc.borrow_mut() = None;
        self.event_start.set(None);
        self.event_scope_depth.set(1);
        Some(EventScope {
            depth: &self.event_scope_depth,
        })
    }

    /// The anchor resolved during this event, including the honest `None` for an
    /// unreadable `/proc`. `Option<Option<_>>` distinguishes "not asked yet" from
    /// "asked and the answer was no".
    fn cached_event_start(&self, pid: u32) -> Option<Option<u64>> {
        if self.event_scope_depth.get() == 0 {
            return None;
        }
        match self.event_start.get() {
            Some((p, start)) if p == pid => Some(start),
            _ => None,
        }
    }

    fn remember_event_start(&self, pid: u32, start: Option<u64>) {
        if self.event_scope_depth.get() != 0 {
            self.event_start.set(Some((pid, start)));
        }
    }

    fn cached_event_proc(&self, pid: u32) -> Option<ProcessInfo> {
        if self.event_scope_depth.get() == 0 {
            return None;
        }
        let slot = self.event_proc.borrow();
        slot.as_ref()
            .and_then(|(p, proc)| (*p == pid).then(|| proc.clone()))
    }

    fn remember_event_proc(&self, pid: u32, proc: &ProcessInfo) {
        if self.event_scope_depth.get() != 0 {
            *self.event_proc.borrow_mut() = Some((pid, proc.clone()));
        }
    }

    /// The pid-recycling anchor for this event's actor, read at most once.
    fn resolve_event_start(&self, pid: u32) -> Option<u64> {
        match self.cached_event_start(pid) {
            Some(start) => start,
            None => {
                self.anchor_reads.set(self.anchor_reads.get() + 1);
                let start = self.proc_reader.starttime(pid);
                self.remember_event_start(pid, start);
                start
            }
        }
    }

    /// The process evidence block an event is judged and reported on.
    ///
    /// This used to cost four `/proc` reads per event — `stat` for the identity
    /// anchor, then `exe`, `cmdline` and `cgroup` — however busy the actor was.
    /// W2K-13 keeps the anchor read and serves the other three from
    /// `proc_evidence` for `[runtime] enrich_cache_ms`, so an actor producing a
    /// storm of file or connect records now costs one read per event instead of
    /// four.
    ///
    /// Three rules keep a cached answer from ever becoming a wrong one:
    ///
    ///  - **The key is `(pid, starttime)`, never the pid alone.** A recycled
    ///    number necessarily starts later, so it misses and re-reads. With no
    ///    anchor at all — `hidepid=`, or the process already gone — nothing is
    ///    cached and the event pays the original four reads, which is the honest
    ///    fallback rather than a performance bug.
    ///  - **An exec always re-reads.** `execve` is the one operation that changes
    ///    `exe` and `cmdline` under an unchanged `(pid, starttime)` — same number,
    ///    same clock, different binary — and the deleted-exe and staged-binary
    ///    rules from W2K-15 are judged on exactly those fields. The exec's fresh
    ///    read is what republishes the entry.
    ///  - **The window bounds the staleness a finding can carry.** `cgroup`
    ///    membership really does move under a live process (`cgclassify`, a unit
    ///    reload), so app-cgroup attribution can be up to the window old: 100 ms
    ///    by default, refused above [`crate::config::MAX_ENRICH_CACHE_MS`].
    ///    `cmdline` is writable by the process itself (`setproctitle`), and no
    ///    rule in this file keys on it — it is evidence inside a finding, never
    ///    the reason for one.
    ///
    /// The residual, and it is a real one: an exec *record* lost to a ring
    /// overrun leaves the previous image cached for one window. That is why the
    /// same audit pairs this cache with the ring size and the per-sensor drop
    /// counters — the counters are how an operator learns the cache is being fed
    /// incomplete execs.
    ///
    /// Within one event, every judge gets the block the first read produced (see
    /// `enter_event_scope`), so the anchor is not re-read by each of them; the
    /// scope is cleared when the next event opens one.
    fn enrich(&self, e: &Event) -> ProcessInfo {
        if let Some(f) = &self.fabricated {
            return ProcessInfo {
                pid: e.actor_pid,
                ppid: e.actor_ppid,
                uid: e.actor_uid,
                comm: e.comm.clone(),
                exe: f.exe.clone(),
                cmdline: f.cmdline.clone(),
                cgroup: f.cgroup.clone(),
                // No start time: there is no process to have started. `None` is
                // the same claim a live agent makes when `/proc` refuses it
                // (`hidepid=`, or the process already exited), and the responder
                // reads it as unverified identity rather than as a match.
                starttime: None,
            };
        }
        if let Some(proc) = self.cached_event_proc(e.actor_pid) {
            return proc;
        }
        // Resolve the pid-recycling anchor once per event. Every judge for this
        // event gets the same answer, including the honest "unreadable" one.
        let starttime = self.resolve_event_start(e.actor_pid);
        let ttl = self.cfg.runtime.enrich_cache_ttl();
        if let (Some(ttl), Some(start)) = (ttl, starttime) {
            if e.kind != Kind::Exec {
                if let Some(hit) = self.cached_proc(e.actor_pid, start, ttl) {
                    self.enrich_hits.set(self.enrich_hits.get() + 1);
                    let proc = hit.into_process(e, start);
                    self.remember_event_proc(e.actor_pid, &proc);
                    return proc;
                }
            }
            let proc = self.read_actor(e, Some(start));
            self.remember(e.actor_pid, start, &proc);
            self.remember_event_proc(e.actor_pid, &proc);
            let k_inode = e.actor_exe_file.map(|id| ExeInode {
                dev: id.dev,
                ino: id.ino,
            });
            let transition = if matches!(e.kind, Kind::Exec) {
                LifecycleTransition::Exec
            } else {
                LifecycleTransition::Observed
            };
            let _ = self
                .process_engine
                .borrow_mut()
                .upsert_process(&proc, transition, k_inode, e.ts_ns);
            return proc;
        }
        let proc = self.read_actor(e, starttime);
        self.remember_event_proc(e.actor_pid, &proc);
        let k_inode = e.actor_exe_file.map(|id| ExeInode {
            dev: id.dev,
            ino: id.ino,
        });
        let transition = if matches!(e.kind, Kind::Exec) {
            LifecycleTransition::Exec
        } else {
            LifecycleTransition::Observed
        };
        let _ = self
            .process_engine
            .borrow_mut()
            .upsert_process(&proc, transition, k_inode, e.ts_ns);
        proc
    }

    /// The three `/proc` reads the cache exists to avoid. One call is one
    /// increment of `enrich_fetches`, which is what the tests measure.
    fn read_actor(&self, e: &Event, starttime: Option<u64>) -> ProcessInfo {
        self.enrich_fetches.set(self.enrich_fetches.get() + 1);
        let meta = self.proc_reader.metadata(e.actor_pid);
        let proc = ProcessInfo {
            pid: e.actor_pid,
            ppid: e.actor_ppid,
            uid: e.actor_uid,
            comm: e.comm.clone(),
            exe: meta.exe,
            cmdline: meta.cmdline,
            cgroup: meta.cgroup,
            starttime,
        };
        self.note_enrichment_completeness(&proc);
        proc
    }

    /// Process-level attribution for the credential audit stream and sensitive
    /// file observations. Deliberately NEVER calls `cmdline_of`: argv routinely
    /// carries passwords, tokens and shell snippets, and none of these rules
    /// needs it. The executable path and cgroup are metadata, and start time is
    /// the pid-recycling anchor; no file content is read here.
    fn enrich_metadata(&self, e: &Event) -> ProcessInfo {
        if let Some(proc) = self.cached_event_proc(e.actor_pid) {
            // Reuse the evidence this event already read, but never let argv ride
            // along: this path's contract is `cmdline: None`.
            return ProcessInfo {
                cmdline: None,
                ..proc
            };
        }
        let (exe, cgroup, starttime) = match self.fabricated.as_ref() {
            Some(f) => (f.exe.clone(), f.cgroup.clone(), None),
            None => {
                let starttime = self.resolve_event_start(e.actor_pid);
                let meta = self.proc_reader.metadata(e.actor_pid);
                (meta.exe, meta.cgroup, starttime)
            }
        };
        let proc = ProcessInfo {
            pid: e.actor_pid,
            ppid: e.actor_ppid,
            uid: e.actor_uid,
            comm: e.comm.clone(),
            exe,
            // Not `None` by omission: asserted by the privacy tests. A finding
            // from these kinds must not carry a process's arguments.
            cmdline: None,
            cgroup,
            starttime,
        };
        // This path deliberately never reads argv, so `cmdline: None` is NOT a
        // failure; a missing anchor or exe still is.
        self.note_enrichment_completeness(&proc);
        proc
    }

    /// Cached evidence for this exact process image, if the window has not
    /// passed. An expired entry is left where it is: `remember` overwrites it on
    /// the next read, and the eviction walk in `remember` owns removal, so the
    /// hot path stays a single lookup.
    fn cached_proc(&self, pid: u32, start: u64, ttl: Duration) -> Option<CachedProc> {
        let hit = self.proc_evidence.borrow().peek(&(pid, start)).cloned()?;
        (hit.fetched_at.elapsed() <= ttl).then_some(hit)
    }

    fn remember(&self, pid: u32, start: u64, proc: &ProcessInfo) {
        let mut cache = self.proc_evidence.borrow_mut();
        cache.insert((pid, start), CachedProc::from(proc));
    }

    /// A READ-mode ptrace from a process whose job is to read /proc is not
    /// credential recon: known scanner comms, or a container runtime joining a
    /// target's namespaces (every `docker exec` and healthcheck does this).
    ///
    /// Two authorisations, strongest first (W2K-30b). The exe list decides whenever
    /// the path could be read — it is compared against `/proc/<pid>/exe`, a path the
    /// process did not choose. The comm list is matched case-insensitively and now
    /// clears a read only when the executable we read *agrees* with the name:
    /// `prctl(PR_SET_NAME)` lets any process call itself `systemd`, and a bare
    /// comm-match made the list an evasion target rather than a suppression. Where
    /// no exe could be read the name still carries the read, because a `runc` that
    /// joins namespaces and exits before enrichment is the routine shape.
    /// Returns true if `raw_exe` (after lexical canonicalization) sits under any
    /// untrusted/staging directory prefix (configured or default ephemeral paths).
    fn matches_untrusted_prefix(&self, raw_exe: &str) -> bool {
        // A kernel-resolved executable path never contains traversal segments;
        // reject them rather than letting `..` spellings evade staging checks.
        if raw_exe.split('/').any(|seg| seg == "..") {
            return true;
        }
        let canon = canonicalize_lexical_path(raw_exe);
        if is_staging_or_ephemeral_exe(&canon) {
            return true;
        }
        self.cfg
            .exec_rules
            .untrusted_exe_prefixes
            .iter()
            .any(|dir| under_dir(&canon, &canonicalize_lexical_path(dir)))
    }

    /// Unified host-binary trust check (`RC-3`): enforces non-deleted, non-untrusted
    /// prefix, verified root-owned non-writable host binary, and host `(dev, ino)`
    /// binding (same mount namespace / matching kernel inode).
    fn verify_trusted_host_actor(
        &self,
        raw_exe: &str,
        actor_pid: u32,
        actor_cgroup: Option<&str>,
        kernel_inode: Option<ExeIdentity>,
    ) -> bool {
        if raw_exe.ends_with(" (deleted)") {
            return false;
        }
        if self.matches_untrusted_prefix(raw_exe) {
            return false;
        }
        let allow_synthetic = self.fabricated.is_some();
        is_verified_host_root_binary(raw_exe, kernel_inode, allow_synthetic)
            && actor_exe_matches_host_binding(
                raw_exe,
                actor_pid,
                actor_cgroup,
                kernel_inode,
                allow_synthetic,
            )
    }

    #[cfg(test)]
    fn benign_reader(&self, comm: &str, exe: Option<&str>) -> bool {
        // W8-M69 / R16-H-01: Deleted or untrusted-prefix executables are never benign readers.
        // Host-inode/mount-namespace binding is enforced by `benign_reader_for_proc`
        // on the production path; this deterministic predicate test seam stops at the
        // lexical path checks so unit tests need not install root-owned host binaries.
        if let Some(path) = exe {
            if path.ends_with(" (deleted)") || self.matches_untrusted_prefix(path) {
                return false;
            }
        }
        self.benign_reader_match(comm, exe)
    }

    fn benign_reader_for_proc(
        &self,
        comm: &str,
        proc: &ProcessInfo,
        kernel_inode: Option<ExeIdentity>,
    ) -> bool {
        if let Some(path) = proc.exe.as_deref() {
            if !self.verify_trusted_host_actor(
                path,
                proc.pid,
                proc.cgroup.as_deref(),
                kernel_inode,
            ) {
                return false;
            }
        }
        self.benign_reader_match(comm, proc.exe.as_deref())
    }

    fn benign_reader_match(&self, comm: &str, exe: Option<&str>) -> bool {
        let pinned = &self.cfg.ptrace_rules.benign_reader_exes;
        if let Some(path) = exe {
            let canon = canonicalize_lexical_path(path);
            if pinned
                .iter()
                .any(|allowed| canonicalize_lexical_path(allowed) == canon)
            {
                return true;
            }
        }
        // W8-M69: When `benign_reader_exes` pins an executable for this comm (or was
        // customized by the operator beyond the shipped runc/crun default), it is
        // authoritative and disables `benign_reader_comms` fallback for readable exes.
        if !pinned.is_empty() {
            let is_shipped_default =
                pinned.len() == 2 && pinned[0] == "/usr/bin/runc" && pinned[1] == "/usr/bin/crun";
            let comm_pinned = pinned
                .iter()
                .any(|allowed| name_agrees_with_exe(comm, Some(allowed.as_str())));
            if !is_shipped_default || (exe.is_some() && comm_pinned) {
                return false;
            }
        }
        self.cfg
            .ptrace_rules
            .benign_reader_comms
            .iter()
            .any(|c| c.eq_ignore_ascii_case(comm))
            && name_agrees_with_exe(comm, exe)
    }

    /// Is this actor inside the application's cgroup? Attribution for T1: a
    /// shell spawned *by the app* is an incident; the same shell in an admin's
    /// login session is routine.
    fn actor_in_app_cgroup(&self, proc: &ProcessInfo) -> bool {
        match &proc.cgroup {
            Some(cg) => self
                .cfg
                .app
                .cgroup_contains
                .iter()
                .any(|needle| cg.contains(needle)),
            None => false,
        }
    }

    /// Is there still a process at this pid? Asked of the kernel's pid table, not
    /// of `/proc`.
    ///
    /// The difference matters exactly where W2K-29 lives. A load whose loader has
    /// exited leaves no identity for anyone to read, so honouring its self-chosen
    /// `comm` is the weakest available evidence. A load whose loader is *still
    /// running* is not that case: the process is there, its name was read from
    /// nowhere the kernel controls, and the only thing standing between it and a
    /// silent implant-capable program is that name. `pidfd_open` is the only syscall
    /// that answers this without going through `/proc` (W2K-39 established it on the
    /// kill path), and the branch is rare enough — implant-capable type, allowlisted
    /// comm, unreadable exe — that asking costs nothing in the common path.
    ///
    /// What the answer is worth depends on who asks, so the fall-back is stated
    /// rather than assumed: the shipped unit grants `CAP_SYS_PTRACE`, and for a
    /// process this task may not reach the kernel may refuse the handle. Either way
    /// only a positive `Alive` changes the verdict — every other answer, including
    /// one the probe could not give, lands in [`name_only_clears_a_load`] and keeps
    /// the behaviour this stage replaced. Report §77 measured the arm that matters
    /// on Debian 13 / 6.12.107: uid 1000 with no capabilities, behind
    /// `hidepid=invisible`, got `ALIVE` for three root-owned processes whose
    /// `/proc/<pid>/exe` read `ENOENT` in the same breath — so on that kernel a
    /// hidden live loader is caught, not excused. The refused arm stays unmeasured
    /// because the shipped unit does not install a filter that refuses it.
    ///
    /// `--explain` runs have no process behind the event at all, so there is nothing
    /// to ask: the hypothetical is treated as the exited loader, which is what those
    /// runs did before and what the finding then says in its `authorization` field.
    fn loader_is_live(&self, pid: u32) -> bool {
        if self.fabricated.is_some() {
            return false;
        }
        !name_only_clears_a_load(pidfd_liveness(pid))
    }

    /// RC7-262 / RC7-076: Unified post-detection pipeline shared by primary and
    /// auxiliary finding emitters so exception rules, kill-chain correlation,
    /// alert budgeting, incident correlation, optional extra metadata, and
    /// tamper-evident audit sealing execute consistently in one place.
    fn finalize_finding(
        &self,
        mut f: Finding,
        canon_ancestors: &[u32],
        respect_budget_gate: bool,
        apply_exceptions_and_budget: bool,
        extra_detail: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Option<Finding> {
        if apply_exceptions_and_budget {
            let now_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if self
                .exceptions
                .borrow_mut()
                .match_exception(&f, now_epoch)
                .is_some()
            {
                return None;
            }
        }
        // R43-T2-03: Run kill-chain correlation after exception filtering and
        // BEFORE alert_budget.admit() so confirmed multi-stage `kill_chain`
        // escalations are genuinely exempt from budget suppression.
        self.kill_chain
            .borrow_mut()
            .correlate_and_enrich(&mut f, canon_ancestors);
        if apply_exceptions_and_budget && (!respect_budget_gate || is_budget_eligible(f.event_type))
        {
            match self.alert_budget.borrow_mut().admit(&f) {
                BudgetDecision::Suppress => return None,
                BudgetDecision::Emit { suppressed_prior } => {
                    if suppressed_prior > 0 {
                        if let Some(obj) = f.detail.as_object_mut() {
                            obj.insert(
                                "suppressed_prior".to_string(),
                                serde_json::json!(suppressed_prior),
                            );
                        }
                    }
                }
            }
        }
        let inc = self.incidents.borrow_mut().correlate(&f, canon_ancestors);
        if let Some(obj) = f.detail.as_object_mut() {
            obj.insert(
                "incident_id".to_string(),
                serde_json::json!(inc.incident_id),
            );
            obj.insert(
                "incident_finding_count".to_string(),
                serde_json::json!(inc.finding_count),
            );
            obj.insert(
                "playbook_code".to_string(),
                serde_json::json!(inc.playbook_code),
            );
            if let Some(extra) = extra_detail {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        self.seal_and_attach_audit(&mut f);
        Some(f)
    }

    /// Judge one event. Returns None when the event is benign in context (e.g.
    /// a routine non-shell exec, or a shell outside the app cgroup when we have
    /// an app cgroup configured).
    pub fn judge(&self, e: &Event) -> Option<Finding> {
        // Every judge below reads the same actor's `/proc` evidence. Opening the
        // scope here makes the first read the only one; `judge_and_drain` opens it
        // first when it will also call `evaluate_coverage_upgrade` for this event.
        let _scope = self.enter_event_scope();
        // Phase 4: count the observation BEFORE any judge applies an exemption.
        // The kinds named here are the kernel's self-protection tripwires:
        // signals and ptrace against the protected set, BPF loads, guarded-file
        // accesses and service-manager lifecycle events. A returned `None` is a
        // verdict ("benign in context"), never evidence that the hook stayed
        // quiet. Counting at dispatch keeps this a ledger, not a second engine.
        let tamper_shaped = matches!(
            e.kind,
            Kind::Signal | Kind::Ptrace | Kind::BpfLoad | Kind::Access | Kind::Service
        );
        if tamper_shaped {
            self.visibility.observed_tamper_shaped.set(
                self.visibility
                    .observed_tamper_shaped
                    .get()
                    .saturating_add(1),
            );
        }
        // Single anchoring point for the kernel's own event time. Every
        // per-kind judge builds a Finding from this Event; stamping here means
        // no judge can forget the timestamp, and a finding synthesised without
        // a kernel event (degradation reports, tests) keeps the explicit 0.
        // `ts_ns` is CLOCK_MONOTONIC from bpf_ktime_get_ns(), never a Unix time.
        // Pre-Detection Stage: update the unified Process Identity & Lifecycle Engine
        // BEFORE any detection judge runs, capturing pre-exit starttime first for taint cleanup.
        let pre_exit_starttime = if e.kind == Kind::ProcExit {
            self.process_engine.borrow().starttime_of_pid(e.actor_pid)
        } else {
            None
        };
        self.process_engine.borrow_mut().ingest_kernel_event(e);
        let mut non_exec_anomaly: Option<(ProcessInfo, crate::anomaly::AnomalySignal)> = None;
        if !matches!(e.kind, Kind::Exec) {
            if let Some(canon) = self
                .process_engine
                .borrow()
                .get_active(e.actor_pid)
                .cloned()
            {
                let pinfo = canon.to_process_info();
                if let Some(sig) = self
                    .anomaly
                    .borrow_mut()
                    .observe_event(&pinfo, false, e.ts_ns)
                {
                    non_exec_anomaly = Some((pinfo, sig));
                }
            }
        }

        let judged = match e.kind {
            Kind::Exec => self.judge_exec(e),
            Kind::Signal => self.judge_signal(e),
            Kind::Ptrace => self.judge_ptrace(e),
            Kind::Connect => self.judge_connect(e),
            // The dial's VERDICT (N-02) deliberately produces no host finding here.
            // `judge_connect` already raises the one High finding per unsanctioned
            // egress at the moment the socket is aimed; raising again when the
            // transport answers would double-count the same dial — the finding-flood
            // failure this detector was explicitly tuned down for. The outcome
            // record's consumer is the platform flow contract (`conn_state`, see
            // `Event::conn_state_hint`), and that path is the owner-gated F-38.1
            // wiring, not this build. Attaching a verdict to the finding it belongs
            // to needs correlation state userspace does not keep yet.
            Kind::ConnectResult => None,
            // The accept record (N-03 accept half) is journal-only in this build, and
            // for a reason that is a policy rather than an oversight: an accepted
            // connection is *expected* traffic on a host whose whole job is serving
            // connections. The deployment host measured ≈3.9 accepts per second in a
            // quiet window — a finding per accept would bury the detector, which is
            // the failure mode this file's history is full of. The value is in the
            // record (who accepted whom, on which port, in which namespace), and the
            // judgement that can use it is "this peer is not one of the listeners'
            // sanctioned peers" — an allowlist the platform owns, not a host rule this
            // agent has. Until that wiring exists, no finding: see the roadmap's F-38
            // flow contract, which is owner-gated.
            Kind::Flow => None,
            Kind::Creds => self.judge_creds(e),
            Kind::Module => self.judge_module(e),
            Kind::File => self.judge_file(e),
            Kind::Service => self.judge_service(e),
            Kind::Listen => self.judge_listen(e),
            Kind::BpfLoad => self.judge_bpf(e),
            Kind::Mount => self.judge_mount(e),
            Kind::Access => self.judge_access(e),
            Kind::CredState => self.judge_cred_state(e),
            Kind::CredAttempt => self.judge_cred_attempt(e),
            // Lifecycle-only edges already ingested pre-detection by ProcessIdentityEngine.
            Kind::ProcFork | Kind::ProcExit => None,
            Kind::Mprotect => self.judge_mprotect(e),
        }
        .or_else(|| {
            non_exec_anomaly.map(|(proc, anom)| Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::ProcessCreation,
                severity: anom.severity,
                summary: format!(
                    "behavioral baseline anomaly ({}): pid {} ({}) — {}",
                    anom.mitre_technique, proc.pid, proc.comm, anom.summary
                ),
                detail: serde_json::json!({
                    "reason": anom.kind,
                    "mitre_techniques": anom.mitre_technique,
                    "behavioral_anomaly": anom,
                }),
                process: proc,
                target_pid: None,
                wants_kill: false,
            })
        });
        // Lifecycle correlation runs for every decoded event of the three
        // kinds that can advance a persistence chain, including events the
        // normal judges deliberately leave alone. Its findings are queued and
        // drained by main.rs rather than returned from this function, because
        // one event can both produce a normal finding and advance a chain.
        self.observe_persistence(e);
        // Network intelligence runs for every kind it can learn from, including
        // verdicts and accepts the ordinary judges deliberately leave silent.
        // Its findings are queued and drained by main.rs so one event can yield
        // a normal finding, a persistence finding, and a network finding.
        self.observe_network_intel(e);
        self.observe_taint_lineage(e, pre_exit_starttime);
        if tamper_shaped && judged.is_some() {
            self.visibility.findings_from_tamper_shaped.set(
                self.visibility
                    .findings_from_tamper_shaped
                    .get()
                    .saturating_add(1),
            );
        }
        judged.and_then(|mut f| {
            f.source_ts_ns = e.ts_ns;
            let k_inode = e.actor_exe_file.map(|id| ExeInode {
                dev: id.dev,
                ino: id.ino,
            });
            let canon = self.process_engine.borrow_mut().upsert_process(
                &f.process,
                LifecycleTransition::Observed,
                k_inode,
                e.ts_ns,
            );
            let (_, canon_ancestor_pids) = self.process_engine.borrow().ancestry(&f.process);
            if let Some(kernel_sig) = analyze_kernel_threat(&f) {
                if kernel_sig.severity > f.severity
                    && kernel_sig.indicator != "rootkit_capable_ebpf_prog_type"
                {
                    f.severity = kernel_sig.severity;
                }
                if let Some(obj) = f.detail.as_object_mut() {
                    obj.insert(
                        "kernel_threat_indicator".to_string(),
                        serde_json::json!(kernel_sig.indicator),
                    );
                    obj.insert(
                        "kernel_threat_mitre".to_string(),
                        serde_json::json!(kernel_sig.mitre_technique),
                    );
                    merge_mitre_technique(obj, kernel_sig.mitre_technique);
                }
            }
            if let Some(obj) = f.detail.as_object_mut() {
                if let Some(ns) = canon.pid_ns {
                    obj.insert("pid_ns".to_string(), serde_json::json!(ns));
                }
                if let Some(ref cctx) = canon.container {
                    obj.insert(
                        "container_runtime".to_string(),
                        serde_json::json!(cctx.runtime),
                    );
                    obj.insert(
                        "container_id".to_string(),
                        serde_json::json!(cctx.container_id),
                    );
                    if let Some(ref pod_uid) = cctx.k8s_pod_uid {
                        obj.insert("k8s_pod_uid".to_string(), serde_json::json!(pod_uid));
                    }
                    if let Some(qos) = cctx.k8s_qos_class {
                        obj.insert("k8s_qos_class".to_string(), serde_json::json!(qos));
                    }
                    if let Some(ref ns) = cctx.k8s_namespace {
                        obj.insert("k8s_namespace".to_string(), serde_json::json!(ns));
                    }
                    if let Some(ref pod_name) = cctx.k8s_pod_name {
                        obj.insert("k8s_pod_name".to_string(), serde_json::json!(pod_name));
                    }
                    if let Some(ref cname) = cctx.k8s_container_name {
                        obj.insert("k8s_container_name".to_string(), serde_json::json!(cname));
                    }
                    if let Some(src) = cctx.k8s_metadata_source {
                        obj.insert("k8s_metadata_source".to_string(), serde_json::json!(src));
                    }
                }
            }
            self.finalize_finding(f, &canon_ancestor_pids, true, true, None)
        })
    }

    /// Feed one decoded event into the bounded persistence tracker. Uses only
    /// the process identity `enrich` already provides; no new proc reads are
    /// issued for SERVICE/EXEC (they enrich anyway), and FILE events only
    /// enrich when a tracked artifact has a matching leaf.
    fn observe_persistence(&self, e: &Event) {
        let (source, operation, path, peer_path) = match e.kind {
            Kind::Service => (
                "service",
                ServiceOp::from_u32(e.aux)
                    .map(|o| o.as_str())
                    .unwrap_or("create"),
                e.filename.as_str(),
                "",
            ),
            Kind::File => {
                // RASA-072: Forward persistence-targeting renames into PersistenceTracker
                // even before an existing leaf was tracked on create.
                let is_persist_rename = e.aux == FileOp::Rename as u32
                    && crate::persistence::classify_artifact(&e.filename).is_some();
                if !is_persist_rename
                    && !self.persistence.borrow().has_leaf_candidate(basename(
                        &crate::persistence::normalize_path(&e.filename),
                    ))
                {
                    return;
                }
                (
                    "file",
                    FileOp::from_u32(e.aux)
                        .map(|o| o.as_str())
                        .unwrap_or("modify"),
                    e.filename.as_str(),
                    "",
                )
            }
            Kind::Exec => ("exec", "exec", "", e.filename.as_str()),
            _ => return,
        };
        let proc = self.enrich(e);
        let obs = Observation {
            ts_ns: e.ts_ns,
            source,
            operation,
            actor_pid: proc.pid,
            actor_starttime: proc.starttime,
            actor_uid: proc.uid,
            actor_comm: proc.comm.as_str(),
            actor_exe: proc.exe.as_deref().unwrap_or(""),
            actor_cgroup: proc.cgroup.as_deref().unwrap_or(""),
            path,
            peer_path,
        };
        self.persistence.borrow_mut().observe(&obs);
    }

    /// Take the lifecycle findings queued since the last drain and render them
    /// through the *same* `Finding` type the rest of the detector emits. Report
    /// only: killing the writer cannot un-plant an artifact.
    #[cfg(test)]
    pub(crate) fn drain_persistence(&self) -> Vec<Finding> {
        self.persistence
            .borrow_mut()
            .drain()
            .into_iter()
            .filter_map(|p| {
                let f = self.build_persistence_finding(p);
                let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
                self.finalize_finding(f, &canon_ancestors, true, true, None)
            })
            .collect()
    }

    /// Feed one decoded event into the bounded network-intelligence tracker.
    /// The process identity comes from the same `/proc` cache the other judges
    /// use; no second scanner, socket reader, or config engine is involved.
    fn observe_network_intel(&self, e: &Event) {
        let source = match e.kind {
            Kind::Connect => "connect",
            Kind::ConnectResult => "connect_result",
            Kind::Flow => "flow",
            Kind::Listen => "listen",
            Kind::Exec => "exec",
            Kind::File => "file",
            Kind::Service => "service",
            Kind::Access => "access_observed",
            _ => return,
        };
        // Cross-domain markers are derived from evidence the existing judges
        // already classify: a shell identity match, a persistence-shaped path,
        // or an ACCESS record the kernel stamped as observed (not denied).
        let prep = match e.kind {
            Kind::Exec => self.shell_identity(e, None).map(|_| PrepKind::ShellExec),
            Kind::File | Kind::Service => crate::persistence::classify_artifact(&e.filename)
                .map(|_| PrepKind::PersistenceArtifact),
            Kind::Access => e.access.as_ref().and_then(|a| {
                if !a.observed || a.denied {
                    return None;
                }
                Some(if a.intent & WARDEN_INTENT_WRITE != 0 {
                    PrepKind::SensitiveFileWriteIntent
                } else {
                    PrepKind::SensitiveFileObserved
                })
            }),
            _ => None,
        };
        let is_net = matches!(
            e.kind,
            Kind::Connect | Kind::ConnectResult | Kind::Flow | Kind::Listen
        );
        if !is_net && prep.is_none() {
            return;
        }
        let proc = self.enrich(e);
        let shell_label = if is_net || e.kind == Kind::Exec {
            self.shell_identity(e, proc.exe.as_deref())
                .map(|(label, _)| label.to_string())
        } else {
            None
        };
        let (ip, port) = split_ip_port(e.dest.as_deref().unwrap_or(""));
        // W8-M22: Never apply outbound [network_rules].allow_ports / egress_allow to
        // inbound Kind::Listen events; gate listeners strictly on [listen_rules].allow_ports.
        let (port_allowlisted, dest_allowlisted) =
            if e.kind == Kind::Listen {
                (
                    port.is_some_and(|p| self.cfg.listen_rules.allow_ports.contains(&p)),
                    false,
                )
            } else {
                (
                    port.is_some_and(|p| self.cfg.network_rules.allow_ports.contains(&p)),
                    e.dest.as_ref().is_some_and(|d| {
                        self.cfg.network_rules.egress_allow.iter().any(|allowed| {
                            crate::net_canon::endpoint_matches_rule_entry(
                                allowed,
                                Some(d.as_str()),
                                ip.as_deref(),
                                port,
                            )
                        })
                    }),
                )
            };
        let obs = NetworkObservation {
            ts_ns: e.ts_ns,
            source,
            pid: proc.pid,
            starttime: proc.starttime,
            uid: proc.uid,
            comm: proc.comm.as_str(),
            exe: proc.exe.as_deref(),
            cgroup: proc.cgroup.as_deref(),
            dest: e.dest.as_deref(),
            protocol: e.protocol.map(|p| p.as_str()),
            outcome: e.connect_outcome.map(|o| o.as_str()),
            flow_local_port: e.flow.map(|f| f.local_port),
            flow_netns_ino: e.flow.map(|f| f.netns_ino),
            shell_match: shell_label.as_deref(),
            port_allowlisted,
            dest_allowlisted,
            loopback_allowed: self.cfg.network_rules.allow_loopback,
            prep,
        };
        self.network_intel.borrow_mut().observe(&obs);
    }

    /// Drain focused network findings and render them through the same `Finding`
    /// type as every other rule. Report-only: none of these signals can become
    /// a kill request, and none of them claims content-level visibility.
    pub(crate) fn drain_network_intel(&self) -> Vec<Finding> {
        self.network_intel
            .borrow_mut()
            .drain()
            .into_iter()
            .filter_map(|n| {
                let f = self.network_intel_finding(n);
                let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
                self.finalize_finding(f, &canon_ancestors, true, true, None)
            })
            .collect()
    }

    /// Zero-Content-Read Kernel-Anchored Taint-Tracking Exfiltration Guard.
    /// Marks processes that touch sensitive/guarded inodes (`Kind::Access`) or
    /// stage RWX memory (`Kind::Mprotect`), propagates taint across `ProcFork`,
    /// cleans up on `ProcExit`, and escalates on external `Kind::Connect`.
    fn observe_taint_lineage(&self, e: &Event, pre_exit_starttime: Option<u64>) {
        let mut tracker = self.taint.borrow_mut();
        let proc_engine = self.process_engine.borrow();
        let actor_st = proc_engine
            .starttime_of_pid(e.actor_pid)
            .or(pre_exit_starttime);
        match e.kind {
            Kind::Access => {
                // Only taint when an unauthorized process actually read/observed a
                // sensitive inode (never taint blocked attempts or authorized owners).
                let Some(ref a) = e.access else {
                    return;
                };
                if a.denied || !a.observed {
                    return;
                }
                // W8-M47: `allow_root` only exempts actual root (uid 0), never non-root actors.
                if e.actor_uid == a.authorized_uid || (a.allow_root && e.actor_uid == 0) {
                    return;
                }
                let detail = format!("inode {}:{} hook={:?}", a.dev, a.ino, a.hook);
                tracker.mark_tainted_anchored(
                    e.actor_pid,
                    actor_st,
                    &e.comm,
                    crate::taint::TaintSource::SensitiveInodeAccess,
                    detail,
                    e.ts_ns,
                );
            }
            Kind::Mprotect => {
                // R43-T2-01: Delegate to the shared is_exempt_trusted_jit_mprotect()
                // helper so judge_mprotect and observe_taint_lineage enforce identical
                // boundaries (mmap_file_rwx, mmap_memfd_exec, cgroup_contains, None cgroup).
                if let Some(canon) = proc_engine.get_active(e.actor_pid) {
                    let proc_info = canon.to_process_info();
                    if self.is_exempt_trusted_jit_mprotect(e, &proc_info) {
                        return;
                    }
                }
                let detail = if e.filename.is_empty() {
                    "mprotect_rwx".to_string()
                } else {
                    e.filename.clone()
                };
                tracker.mark_tainted_anchored(
                    e.actor_pid,
                    actor_st,
                    &e.comm,
                    crate::taint::TaintSource::InMemoryRwxStaging,
                    detail,
                    e.ts_ns,
                );
            }
            // W8-M52: Only taint on actual PTRACE_MODE_ATTACH (aux & 0x02 != 0)
            // targeting a protected workload from another process (not self_pid / routine /proc reads).
            Kind::Ptrace
                if e.target_pid > 1
                    && (e.aux & 0x02) != 0
                    && !self.is_verified_self_actor(
                        e.actor_pid,
                        actor_st,
                        None,
                        e.actor_exe_file.map(|id| ExeIdentity {
                            dev: id.dev,
                            ino: id.ino,
                        }),
                    )
                    && self.target_is_protected(e.target_pid) =>
            {
                let target_st = proc_engine.starttime_of_pid(e.target_pid);
                tracker.on_ptrace_attach(e.actor_pid, e.target_pid, target_st, &e.comm, e.ts_ns);
            }
            Kind::ProcFork if e.target_pid > 1 => {
                let child_st = proc_engine.starttime_of_pid(e.target_pid);
                tracker.on_fork_anchored(e.actor_pid, actor_st, e.target_pid, child_st, e.ts_ns);
            }
            Kind::ProcExit => {
                tracker.on_exit(e.actor_pid, pre_exit_starttime);
            }
            Kind::Connect => {
                if let Some(dest) = e.dest.as_deref() {
                    tracker.on_connect_anchored(
                        e.actor_pid,
                        actor_st,
                        e.actor_uid,
                        &e.comm,
                        dest,
                        e.ts_ns,
                    );
                }
            }
            _ => {}
        }
    }

    /// Drain queued taint-exfiltration alerts as enriched, sealed `Finding` records.
    fn drain_taint_exfil(&self) -> Vec<Finding> {
        let (alerts, evictions_now, dropped_now) = {
            let mut tr = self.taint.borrow_mut();
            let a = tr.drain();
            let ev = tr.evictions_total();
            let dr = tr.pending_dropped_total();
            (a, ev, dr)
        };
        let mut out = Vec::with_capacity(alerts.len() + 2);
        let prev_ev = self.last_taint_evictions.get();
        if evictions_now > prev_ev {
            self.last_taint_evictions.set(evictions_now);
            let delta = evictions_now.saturating_sub(prev_ev);
            let blind = Finding {
                event_type: FindingType::SelfTamper,
                severity: Severity::High,
                summary: format!(
                    "telemetry blindness: taint table reached MAX_TAINTED_PIDS and evicted {} active entries (total={})",
                    delta, evictions_now
                ),
                source_ts_ns: 0,
                process: ProcessInfo {
                    pid: std::process::id(),
                    ppid: 0,
                    uid: 0,
                    comm: "warden".to_string(),
                    exe: None,
                    cmdline: None,
                    cgroup: None,
                    starttime: None,
                },
                target_pid: None,
                wants_kill: false,
                detail: serde_json::json!({
                    "reason": "telemetry_blindness_taint_eviction",
                    "evictions_delta": delta,
                    "evictions_total": evictions_now,
                    "mitre_techniques": "T1562.001",
                }),
            };
            if let Some(finalized) = self.finalize_finding(blind, &[], false, false, None) {
                out.push(finalized);
            }
        }
        let prev_dr = self.last_taint_pending_dropped.get();
        if dropped_now > prev_dr {
            self.last_taint_pending_dropped.set(dropped_now);
            let delta = dropped_now.saturating_sub(prev_dr);
            let blind = Finding {
                event_type: FindingType::SelfTamper,
                severity: Severity::High,
                summary: format!(
                    "telemetry blindness: taint exfil pending queue saturated and dropped {} alert(s) (total={})",
                    delta, dropped_now
                ),
                source_ts_ns: 0,
                process: ProcessInfo {
                    pid: std::process::id(),
                    ppid: 0,
                    uid: 0,
                    comm: "warden".to_string(),
                    exe: None,
                    cmdline: None,
                    cgroup: None,
                    starttime: None,
                },
                target_pid: None,
                wants_kill: false,
                detail: serde_json::json!({
                    "reason": "telemetry_blindness_taint_queue_dropped",
                    "dropped_delta": delta,
                    "dropped_total": dropped_now,
                    "mitre_techniques": "T1562.001",
                }),
            };
            if let Some(finalized) = self.finalize_finding(blind, &[], false, false, None) {
                out.push(finalized);
            }
        }
        for a in alerts {
            let proc = self
                .process_engine
                .borrow()
                .get_active(a.actor_pid)
                .map(|c| c.to_process_info())
                .unwrap_or_else(|| ProcessInfo {
                    pid: a.actor_pid,
                    ppid: 0,
                    uid: a.actor_uid,
                    comm: a.actor_comm.clone(),
                    exe: None,
                    cmdline: None,
                    cgroup: None,
                    starttime: None,
                });
            let f = Finding {
                event_type: FindingType::NetworkIntel,
                severity: Severity::Critical,
                summary: format!(
                    "tainted-lineage exfiltration: pid {} ({}) dialed {} (origin pid {} {}, source={}, hops={})",
                    a.actor_pid,
                    a.actor_comm,
                    a.dest,
                    a.origin_pid,
                    a.origin_comm,
                    a.source.as_str(),
                    a.hop_depth
                ),
                source_ts_ns: a.ts_ns,
                process: proc,
                target_pid: None,
                wants_kill: false,
                detail: serde_json::json!({
                    "reason": "exfiltration_from_tainted_lineage",
                    "taint_source": a.source.as_str(),
                    "origin_pid": a.origin_pid,
                    "origin_comm": a.origin_comm,
                    "origin_detail": a.origin_detail,
                    "lineage_hops": a.hop_depth,
                    "dest": a.dest,
                    "mitre_techniques": "T1041,T1005",
                    "privacy_invariant": "metadata_only_zero_content_read"
                }),
            };
            let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
            if let Some(finalized) = self.finalize_finding(f, &canon_ancestors, false, true, None) {
                out.push(finalized);
            }
        }
        out
    }

    /// Phase 5: the ONE seam through which an event's findings leave the
    /// detector. Ordering is fixed — primary judge, persistence lifecycle,
    /// network intelligence — so a downstream accumulator cannot accidentally
    /// drop one branch on an early continue or apply a response twice. This
    /// consolidates delivery of findings; it does not add a detector, a
    /// correlation engine, or a second copy of any rule.
    pub fn judge_and_drain(&self, e: &Event) -> Vec<Finding> {
        // Held across `judge` and `evaluate_coverage_upgrade`, so the evidence
        // read while judging this event also serves the coverage engines.
        let _scope = self.enter_event_scope();
        // Capture the active starttime anchor BEFORE `self.judge(e)` ingests
        // `ProcExit` and removes `e.actor_pid` from `process_engine.active_by_pid`.
        let exit_anchor = if e.kind == Kind::ProcExit {
            self.process_engine
                .borrow()
                .get_active(e.actor_pid)
                .and_then(|r| r.key.starttime())
        } else {
            None
        };
        let mut out = Vec::with_capacity(2);
        if let Some(f) = self.judge(e) {
            out.push(f);
        }
        // Phase 7: hand newly advanced lifecycle stages to the EXISTING
        // network-intelligence tracker as cross-domain markers before draining
        // it. No new state store is introduced: the same identity-scoped prep
        // queue that already carries sensitive-file and shell observations now
        // also carries activation/execution evidence. A chain whose identity is
        // unresolved is still fed in, so the tracker can count it as a gap
        // rather than silently lose it.
        let lifecycle = self.persistence.borrow_mut().drain();
        for p in &lifecycle {
            let anchor = crate::persistence::measured_actor_anchor(p);
            let kind = match p.stage {
                crate::persistence::LifecycleStage::ExecutionObserved => {
                    PrepKind::PersistenceExecution
                }
                crate::persistence::LifecycleStage::ActivationObserved
                | crate::persistence::LifecycleStage::ActivationConfigured => {
                    PrepKind::PersistenceActivation
                }
                _ => PrepKind::PersistenceArtifact,
            };
            let actor = p.actors.first();
            let obs = NetworkObservation {
                ts_ns: p.source_ts_ns,
                source: "persistence_chain",
                pid: actor.map(|a| a.pid).unwrap_or(0),
                starttime: anchor,
                uid: actor.map(|a| a.uid).unwrap_or(0),
                comm: actor.map(|a| a.comm.as_str()).unwrap_or("unknown"),
                exe: actor.and_then(|a| (!a.exe.is_empty()).then_some(a.exe.as_str())),
                cgroup: actor.and_then(|a| (!a.cgroup.is_empty()).then_some(a.cgroup.as_str())),
                dest: None,
                protocol: None,
                outcome: None,
                flow_local_port: None,
                flow_netns_ino: None,
                shell_match: None,
                port_allowlisted: false,
                dest_allowlisted: false,
                loopback_allowed: self.cfg.network_rules.allow_loopback,
                prep: Some(kind),
            };
            self.network_intel.borrow_mut().observe(&obs);
        }
        out.extend(lifecycle.into_iter().filter_map(|p| {
            let f = self.build_persistence_finding(p);
            let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
            self.finalize_finding(f, &canon_ancestors, true, true, None)
        }));
        out.extend(self.drain_network_intel());
        out.extend(self.drain_taint_exfil());
        // WZ-11: Run live coverage-upgrade behavioral engines on the canonical event stream.
        //
        // Two engines own a canary rule (RansomwareGuard in the primary judge and
        // RansomwareBehaviorEngine here) and both paths classify a rename into a
        // persistence directory. A single file operation is one fact, so emit it
        // once: if the primary judge already reported it, drop the duplicate from
        // the coverage upgrade instead of double-counting a Critical.
        let guard_canary = out.iter().any(|f| {
            f.detail.get("reason").and_then(|v| v.as_str()) == Some("canary_file_tampered")
        });
        let guard_rename_into = out.iter().any(|f| {
            matches!(f.event_type, FindingType::NewService)
                && f.summary.contains("persistence rename-into-path")
        });
        for f in self.evaluate_coverage_upgrade(e, exit_anchor) {
            let reason = f.detail.get("reason").and_then(|v| v.as_str());
            if guard_canary && reason == Some("ransomware_canary_file_touched") {
                // W8-H14: Never let canary deduplication discard an armed `wants_kill`
                // signal from `RansomwareBehaviorEngine`.
                if f.wants_kill {
                    for existing in &mut out {
                        if existing.detail.get("reason").and_then(|v| v.as_str())
                            == Some("canary_file_tampered")
                        {
                            existing.wants_kill = true;
                        }
                    }
                }
                continue;
            }
            if guard_rename_into && reason == Some("persistence_rename_into_path") {
                continue;
            }
            let (_, canon_ancestors) = self.process_engine.borrow().ancestry(&f.process);
            if let Some(finalized) = self.finalize_finding(f, &canon_ancestors, false, true, None) {
                out.push(finalized);
            }
        }
        out
    }

    /// W8-M62 / W8-M66: Resolve a `Kind::Access` event to a canonical path label,
    /// file size in bytes, and canary flag. Checks `e.filename`, configured
    /// `guarded_files` / `sensitive_files`, and registered canary inodes, falling
    /// back to `inode:<dev>:<ino>` when no path resolves.
    fn resolve_access_target(&self, e: &Event) -> Option<(String, u64, bool, bool)> {
        use std::os::unix::fs::MetadataExt;
        if !e.filename.is_empty() {
            let size = std::fs::symlink_metadata(&e.filename)
                .map(|m| m.len())
                .unwrap_or(0);
            let fid = e.access.as_ref().map(|a| FileId {
                dev: a.dev,
                ino: a.ino,
            });
            let is_canary = self
                .ransomware
                .borrow()
                .match_canary(fid, Some(&e.filename))
                .is_some();
            return Some((e.filename.clone(), size, is_canary, true));
        }
        let a = e.access.as_ref()?;
        let fid = FileId {
            dev: a.dev,
            ino: a.ino,
        };
        if let Some(canary_path) = self.ransomware.borrow().match_canary(Some(fid), None) {
            let size = std::fs::symlink_metadata(canary_path)
                .map(|m| m.len())
                .unwrap_or(0);
            return Some((canary_path.to_string(), size, true, true));
        }
        for gf in &self.cfg.enforce.guarded_files {
            if let Ok(m) = std::fs::symlink_metadata(&gf.path) {
                if crate::guard::to_kernel_dev(m.dev()) == a.dev && m.ino() == a.ino {
                    return Some((gf.path.clone(), m.len(), false, true));
                }
            }
        }
        for sf in &self.cfg.sensitive_files.files {
            if let Ok(m) = std::fs::symlink_metadata(&sf.path) {
                if crate::guard::to_kernel_dev(m.dev()) == a.dev && m.ino() == a.ino {
                    return Some((sf.path.clone(), m.len(), false, true));
                }
            }
        }
        Some((format!("inode:{}:{}", a.dev, a.ino), 0, false, false))
    }

    /// Phase 5: turn a measured policy-file integrity observation into a
    /// report-only self-tamper finding. No process join is implied: this is the
    /// agent describing its own policy file, and the absent `starttime` says
    /// that no kernel task identity was correlated.
    pub fn config_integrity_finding(obs: &ConfigIntegrityObservation) -> Finding {
        let source_ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let (summary, severity) = match obs.refusal {
            Some(reason) => (
                format!(
                    "warden config integrity REFUSED ({reason}): {}; the previous policy was preserved",
                    obs.path
                ),
                Severity::High,
            ),
            None => (
                format!(
                    "warden config integrity DEGRADED (evidence {}, mode {}, uid {:?}): {}",
                    obs.evidence,
                    obs.mode_octal.as_deref().unwrap_or("UNKNOWN"),
                    obs.uid,
                    obs.path
                ),
                Severity::Medium,
            ),
        };
        Finding {
            event_type: FindingType::SelfTamper,
            severity,
            summary,
            source_ts_ns,
            process: ProcessInfo {
                pid: std::process::id(),
                ppid: 0,
                uid: unsafe { libc::geteuid() },
                comm: "warden".to_string(),
                exe: None,
                cmdline: None,
                cgroup: None,
                starttime: None,
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({
                "reason": "config_integrity",
                "evidence": obs.evidence,
                "refusal": obs.refusal,
                "mode_octal": obs.mode_octal,
                "uid": obs.uid,
                "owner_matches_agent": obs.owner_matches_agent,
                "group_world_writable": obs.group_world_writable,
                "path": obs.path,
                "file_contents_read": obs.file_contents_read,
                "process_identity_correlated": false,
                "enforcement_requested": false,
            }),
        }
    }

    fn network_intel_finding(&self, n: NetworkIntelEvent) -> Finding {
        let severity = match n.severity_level {
            0 => Severity::Info,
            1 => Severity::Low,
            2 => Severity::Medium,
            _ => Severity::High,
        };
        let mut detail = serde_json::to_value(&n).unwrap_or_else(
            |_| serde_json::json!({"error": "network_intel_detail_unserializable"}),
        );
        // Flatten the signal-specific fields into the Finding's detail object so
        // `reason`, `outcome`, `bind_scope` and friends sit alongside `signal` —
        // the same shape the rest of this detector's findings use.
        if let Some(inner) = detail.get("detail").cloned() {
            if let (Some(obj), Some(inner_obj)) = (detail.as_object_mut(), inner.as_object()) {
                for (key, value) in inner_obj {
                    obj.insert(key.clone(), value.clone());
                }
                obj.remove("detail");
            }
        }
        let summary = n.summary.clone();
        let source_ts_ns = n.source_ts_ns;
        let actor = n.actor;
        Finding {
            event_type: FindingType::NetworkIntel,
            severity,
            summary,
            source_ts_ns,
            process: ProcessInfo {
                pid: actor.pid,
                ppid: 0,
                uid: actor.uid,
                comm: actor.comm,
                exe: actor.exe,
                cmdline: None,
                cgroup: actor.cgroup,
                starttime: actor.starttime,
            },
            target_pid: None,
            wants_kill: false,
            detail,
        }
    }

    fn build_persistence_finding(&self, p: PersistenceEvent) -> Finding {
        let level = p.severity_level;
        let severity = match level {
            1 => Severity::Low,
            2 => Severity::Medium,
            3 => Severity::High,
            _ => Severity::Critical,
        };
        let stage = p.stage.as_str();
        let mechanism = p.mechanism.as_str();
        // Cross-subsystem identity: the finding's process block and the
        // lifecycle evidence must name the SAME kernel task. This used to be
        // hard-coded to `None` even when every retained record carried one
        // measured start time, which made the finding weaker than its own
        // evidence. When the chain is unresolved it stays unresolved here too.
        let anchor = crate::persistence::measured_actor_anchor(&p);
        let detail = serde_json::to_value(&p)
            .unwrap_or_else(|_| serde_json::json!({"error": "persistence_detail_unserializable"}));
        let mut finding = Finding {
            event_type: FindingType::PersistenceChain,
            severity,
            summary: format!(
                "persistence chain {stage}: {} ({mechanism}, {} confidence)",
                p.path, p.confidence
            ),
            source_ts_ns: p.source_ts_ns,
            process: crate::detect::ProcessInfo {
                pid: p.actors.first().map(|a| a.pid).unwrap_or(0),
                ppid: 0,
                uid: p.actors.first().map(|a| a.uid).unwrap_or(0),
                comm: p
                    .actors
                    .first()
                    .map(|a| a.comm.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                exe: p.actors.first().map(|a| a.exe.clone()),
                cmdline: None,
                cgroup: p.actors.first().map(|a| a.cgroup.clone()),
                starttime: anchor,
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({
                "reason": "persistence_lifecycle",
                "stage": stage,
                "mechanism": mechanism,
                "role": p.role.as_str(),
                "path": p.path,
                "confidence": p.confidence,
                "persistence": detail,
            }),
        };
        // One authority for the verdict, shared with the wire envelope, so the
        // finding's own detail and what WardenCloud sees cannot disagree.
        let consistency = crate::bridge::identity_consistency(&finding);
        if let Some(obj) = finding.detail.as_object_mut() {
            obj.insert(
                "identity_consistency".to_string(),
                serde_json::json!(consistency.as_str()),
            );
        }
        finding.source_ts_ns = p.source_ts_ns;
        finding
    }

    #[cfg(test)]
    fn persistence_finding(&self, p: PersistenceEvent) -> Finding {
        let mut finding = self.build_persistence_finding(p);
        self.seal_and_attach_audit(&mut finding);
        finding
    }

    /// Which identity, if any, names a shell or scripting host.
    ///
    /// `comm` alone was the W2K-15 hole: 15 bytes the process itself rewrites
    /// with `prctl(PR_SET_NAME)`, and the field an attacker is guaranteed to
    /// control. `/proc/<pid>/exe` is a readlink the kernel owns and `filename`
    /// is the path the `execve` tracepoint actually resolved, so each is
    /// consulted in that order and any of them naming a shell is enough. They
    /// disagree when a symlink or a hardlinked copy is exec'd, which is exactly
    /// when the trusted identity matters.
    ///
    /// Returns the source label — written into `detail.matched_by` so the
    /// analyst sees *why* this matched — and the name it matched.
    fn shell_identity(&self, e: &Event, exe: Option<&str>) -> Option<(&'static str, String)> {
        let filename = if e.filename.is_empty() {
            None
        } else {
            Some(e.filename.as_str())
        };
        for (label, candidate) in [
            ("exe", exe.map(basename)),
            ("filename", filename.map(basename)),
            ("comm", Some(e.comm.as_str())),
        ] {
            if let Some(name) = candidate {
                if self.cfg.exec_rules.shell_comms.iter().any(|s| s == name) {
                    return Some((label, name.to_string()));
                }
            }
        }
        None
    }

    /// `[app].exe_allowlist`, consulted on the resolved exe only: naming
    /// `/usr/local/bin/python3.11` declares that binary legitimate wherever it
    /// lives, so the staged-location rule stands down for it. A `(deleted)` exe
    /// never matches — a fileless binary is the signal, not the exception — and
    /// `comm` is never consulted, because ceasing to trust it is the point.
    fn exe_allowlisted(&self, proc: &ProcessInfo) -> bool {
        self.exe_allowlisted_for_event(proc, None)
    }

    fn exe_allowlisted_for_event(
        &self,
        proc: &ProcessInfo,
        kernel_inode: Option<ExeIdentity>,
    ) -> bool {
        proc.exe.as_deref().is_some_and(|raw| {
            if raw.ends_with(" (deleted)") {
                return false;
            }
            let canon = canonicalize_lexical_path(raw);
            let named = self
                .cfg
                .app
                .exe_allowlist
                .iter()
                .any(|allowed| canonicalize_lexical_path(allowed) == canon);
            if !named {
                return false;
            }
            if self.fabricated.is_some() {
                return true;
            }
            // Bind the operator-vouched path to the real host file/process. Unlike
            // system-daemon trust checks, an application binary need not be root-owned:
            // the authorization is the configured path plus kernel/host identity.
            actor_exe_matches_host_binding(
                raw,
                proc.pid,
                proc.cgroup.as_deref(),
                kernel_inode,
                false,
            )
        })
    }

    /// Was this binary staged somewhere world-writable rather than installed?
    /// The evasion the location rule exists for is `cp /bin/bash /tmp/svc-agent`:
    /// no name in `shell_comms` matches any identity, but the path still says a
    /// directory any local user can write into handed out the executable.
    /// Returns the path that sits under an untrusted prefix.
    fn staged_in_untrusted_dir<'a>(&self, e: &'a Event, exe: Option<&'a str>) -> Option<&'a str> {
        let filename = if e.filename.is_empty() {
            None
        } else {
            Some(e.filename.as_str())
        };
        [exe, filename].into_iter().flatten().find(|path| {
            self.cfg
                .exec_rules
                .untrusted_exe_prefixes
                .iter()
                .any(|dir| under_dir(path, dir))
        })
    }

    /// Judge a kernel-module load. A module runs in ring 0 with total authority —
    /// the classic rootkit vector — so on a locked-down host every runtime load is
    /// interesting. This is a pure allowlist decision, mirroring egress: the
    /// kernel told us "a module named X loaded"; whether X is sanctioned is the
    /// operator's list to answer.
    ///
    /// Returns None (benign) only when the module name is explicitly allowlisted.
    /// Unlike the process-attributed sensors there is no cgroup narrowing: a
    /// module load is a host-global event with no meaningful "app" actor, so the
    /// allowlist is the whole gate. A non-allowlisted load is a finding at the
    /// configured severity (default Critical).
    fn judge_module(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.module_rules;
        let proc = self.enrich(e);
        // The module name rode in on `filename` (best-effort from the tracepoint);
        // the kernel taint flags (mod->taints, standard TAINT_* bit positions)
        // rode in on `aux`.
        let module = e.filename.clone();

        // TAINT_OUT_OF_TREE (bit 12) and TAINT_UNSIGNED_MODULE (bit 13): a stock
        // in-tree signed module carries NEITHER (taints==0), whereas essentially
        // every LKM rootkit / implant .ko is out-of-tree and unsigned. So the name
        // allowlist is honoured ONLY for an untainted module — a hostile .ko that
        // spoofs an allowlisted module name (e.g. names itself "wireguard") still
        // fires, because it carries the out-of-tree/unsigned taint the real module
        // does not. This closes the name-spoof hole a bare name allowlist leaves.
        // RASA-071: Check TAINT_FORCED_MODULE (bit 1), TAINT_OUT_OF_TREE (bit 12),
        // TAINT_UNSIGNED_MODULE (bit 13), and TAINT_LIVEPATCH (bit 15), plus live
        // `/sys/module/<name>/taint` when present, so MODULE_INFO(intree,"Y") on
        // CONFIG_MODULE_SIG=n kernels or forced/livepatch loads cannot bypass.
        const TAINT_FORCED_MODULE: u32 = 1 << 1;
        const TAINT_OUT_OF_TREE: u32 = 1 << 12;
        const TAINT_UNSIGNED_MODULE: u32 = 1 << 13;
        const TAINT_LIVEPATCH: u32 = 1 << 15;
        let sysfs_tainted = !module.is_empty()
            && !module.contains('/')
            && !module.contains("..")
            && std::fs::read_to_string(format!("/sys/module/{module}/taint"))
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        let is_tainted = (e.aux
            & (TAINT_FORCED_MODULE | TAINT_OUT_OF_TREE | TAINT_UNSIGNED_MODULE | TAINT_LIVEPATCH))
            != 0
            || sysfs_tainted;

        if !module.is_empty() && !is_tainted && rules.allow_modules.iter().any(|m| m == &module) {
            return None;
        }

        let severity = parse_severity(&rules.severity).unwrap_or(Severity::Critical);
        let shown = if module.is_empty() {
            "an unnamed module".to_string()
        } else {
            module.clone()
        };
        // RC7-268: Verify the module loader binary against host `(dev, ino)` and
        // root ownership when in live mode so mount-namespace spoofed `/usr/bin/kmod`
        // cannot bypass `analyze_module_load` in `rootkit_defense`.
        let module_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        let unverified_loader_identity = if self.fabricated.is_some() {
            false
        } else {
            // R46-T2-01: Require full host-actor verification (mount namespace
            // binding + non-container cgroup + root binary) so a bind-mounted
            // host kmod inside a container cannot suppress tainted-LKM signals.
            proc.exe.as_deref().is_none_or(|p| {
                !self.verify_trusted_host_actor(p, proc.pid, proc.cgroup.as_deref(), module_k_ino)
            })
        };

        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::ModuleLoad,
            severity,
            summary: format!(
                "kernel module loaded: pid {} ({}) loaded {} at runtime",
                proc.pid, proc.comm, shown
            ),
            detail: serde_json::json!({
                "reason": if is_tainted && rules.allow_modules.iter().any(|m| m == &module) {
                    "allowlisted_name_but_tainted"
                } else {
                    "module_not_allowlisted"
                },
                "module": module,
                "taints": e.aux,
                "tainted_out_of_tree_or_unsigned": is_tainted,
                "loader_exe_dev": module_k_ino.map(|id| id.dev),
                "loader_exe_ino": module_k_ino.map(|id| id.ino),
                "unverified_loader_identity": unverified_loader_identity,
            }),
            process: proc,
            target_pid: None,
            // No auto-kill: by the time a module is loaded the damage is in-kernel,
            // and killing the loader process doesn't unload it. This is a report-only
            // class; response is an operator's off-box decision.
            wants_kill: false,
        })
    }

    /// `window_secs`, and return the current count. Bounded per actor by the
    /// window itself, and the map is pruned once enough distinct actors have
    /// been seen: a deque that only ever ages out is still a map entry, so
    /// without the prune a host that churns short-lived pids kept one entry per
    /// pid for the life of the process.
    #[allow(dead_code)]
    fn record_and_count_burst(&self, pid: u32, ts_ns: u64, window_secs: u64) -> usize {
        self.record_and_count_burst_for(pid, None, ts_ns, window_secs)
    }

    fn record_and_count_burst_for(
        &self,
        pid: u32,
        starttime: Option<u64>,
        ts_ns: u64,
        window_secs: u64,
    ) -> usize {
        let window_ns = window_secs.saturating_mul(1_000_000_000);
        let mut map = self.file_bursts.borrow_mut();
        let mut anchors = self.file_burst_anchors.borrow_mut();
        if let Some(st) = starttime {
            if anchors.get(&pid).is_some_and(|&prev| prev != st) {
                map.remove(&pid);
            }
            anchors.insert(pid, st);
        }
        const MAX_BURST_TIMESTAMPS_PER_PID: usize = 2048;
        let count = {
            let dq = map.entry(pid).or_default();
            // R36-T2-13: Clamp out-of-order per-CPU ring-buffer timestamps monotonically
            // so a slightly earlier timestamp cannot sit behind a newer one and stall front eviction.
            let eff_ts = dq.back().copied().unwrap_or(0).max(ts_ns);
            dq.push_back(eff_ts);
            // Evict from the front anything outside [eff_ts - window_ns, eff_ts].
            let cutoff = eff_ts.saturating_sub(window_ns);
            while let Some(&front) = dq.front() {
                if front < cutoff {
                    dq.pop_front();
                } else {
                    break;
                }
            }
            while dq.len() > MAX_BURST_TIMESTAMPS_PER_PID {
                dq.pop_front();
            }
            dq.len()
        };
        if map.len() > BURST_MAP_PRUNE_AT {
            let cutoff = ts_ns.saturating_sub(window_ns);
            map.retain(|_, dq| dq.back().is_some_and(|&t| t >= cutoff));
            // H-17: Hard cap even if all tracked PIDs are active in the current
            // window (fork-storm DoS), evicting the oldest entries by tail ts.
            let hard_cap = BURST_MAP_PRUNE_AT * 2;
            if map.len() > hard_cap {
                let mut by_age: Vec<(u32, u64)> = map
                    .iter()
                    .map(|(&k, dq)| (k, dq.back().copied().unwrap_or(0)))
                    .collect();
                by_age.sort_unstable_by_key(|&(_, t)| t);
                let to_drop = map.len() - BURST_MAP_PRUNE_AT;
                for (k, _) in by_age.into_iter().take(to_drop) {
                    map.remove(&k);
                }
            }
            anchors.retain(|pid_k, _| map.contains_key(pid_k));
        }
        count
    }
}

fn merge_mitre_technique(obj: &mut serde_json::Map<String, serde_json::Value>, tech: &str) {
    let trimmed = tech.trim();
    if trimmed.is_empty() {
        return;
    }
    let existing = obj
        .get("mitre_techniques")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if existing.is_empty() {
        obj.insert("mitre_techniques".to_string(), serde_json::json!(trimmed));
        return;
    }
    let mut parts: Vec<String> = existing
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for piece in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !parts.iter().any(|p| p == piece) {
            parts.push(piece.to_string());
        }
    }
    obj.insert(
        "mitre_techniques".to_string(),
        serde_json::json!(parts.join(",")),
    );
}

/// A readable name for a `bpf_prog_type`, for finding evidence. Only the kinds
/// Warden reasons about are named; anything else degrades to "type_<n>" so a
/// newer kernel's program type is never silently dropped from the report. Values
/// track `enum bpf_prog_type` in the kernel UAPI (a stable ABI).
pub(crate) fn bpf_prog_type_name(t: u32) -> String {
    let name = match t {
        0 => "unspec",
        1 => "socket_filter",
        2 => "kprobe",
        3 => "sched_cls",
        4 => "sched_act",
        5 => "tracepoint",
        6 => "xdp",
        7 => "perf_event",
        8 => "cgroup_skb",
        9 => "cgroup_sock",
        13 => "sock_ops",
        14 => "sk_skb",
        15 => "cgroup_device",
        16 => "sk_msg",
        17 => "raw_tracepoint",
        18 => "cgroup_sock_addr",
        24 => "raw_tracepoint_writable",
        26 => "tracing",
        27 => "struct_ops",
        28 => "ext",
        29 => "lsm",
        30 => "sk_lookup",
        31 => "syscall",
        32 => "netfilter",
        _ => return format!("type_{t}"),
    };
    name.to_string()
}

/// Parse a config severity string into the ladder, case-insensitively. Returns
/// None for an unknown string so the caller can fall back to a safe default
/// rather than silently mis-tagging.
pub(crate) fn parse_severity(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// Split a resolved destination into (ip, port). Handles both IPv4 "1.2.3.4:443"
/// and bracketed IPv6 "[::1]:443". Either part may be None if unparseable — the
/// caller degrades gracefully (a finding with a partial destination still fires).
pub(crate) fn split_ip_port(dest: &str) -> (Option<String>, Option<u16>) {
    let canon = |addr: &str| -> String {
        crate::net_canon::canonicalize_ip_str(addr).unwrap_or_else(|| addr.to_string())
    };
    if let Some(rest) = dest.strip_prefix('[') {
        // IPv6: "[addr]:port" — W8-M17: unwrap ::ffff:a.b.c.d to IPv4.
        if let Some((addr, port)) = rest.split_once("]:") {
            return (Some(canon(addr)), port.parse().ok());
        }
        if let Some(addr) = rest.strip_suffix(']') {
            return (Some(canon(addr)), None);
        }
        return (None, None);
    }
    // Unbracketed IPv6 literal (e.g. "2001:db8::1", "::ffff:192.0.2.1", "fe80::1%eth0")
    // contains more than one ':'; never split on the last colon.
    if dest.matches(':').count() > 1 {
        return (Some(canon(dest)), None);
    }
    // IPv4: "addr:port"
    match dest.rsplit_once(':') {
        Some((addr, port)) => (Some(canon(addr)), port.parse().ok()),
        None => (Some(canon(dest)), None),
    }
}

/// Is this the unspecified address — 0.0.0.0, ::, or an IPv4-mapped zero?
///
/// The kernel reports it for a socket that has no peer yet (never connected, or
/// a listener), so it names a local state rather than somewhere the process
/// dialled. Parsing rather than string matching keeps the zero spellings
/// (`::0`, `0:0:0:0:0:0:0:0`, `::ffff:0.0.0.0`) in one place.
pub(crate) fn is_unspecified_addr(ip: &str) -> bool {
    crate::net_canon::parse_canonical_ip(ip).is_some_and(|addr| addr.is_unspecified())
}

/// Is this address loopback? Covers the whole 127.0.0.0/8 block and IPv6 ::1.
pub(crate) fn is_loopback(ip: &str) -> bool {
    crate::net_canon::parse_canonical_ip(ip).is_some_and(|addr| addr.is_loopback())
}

/// Does `path` begin with `prefix` at a *path-component boundary*, rather than as
/// a raw substring? This is the fix for the mount false-positive storm: raw
/// `contains("/dev")` matched a sandbox's `/oldroot/dev/null`, and raw
/// `starts_with("/etc")` would match a sibling directory `/etcetera`. A component
/// boundary means the prefix is the whole string, or the character right after it
/// is a `/`. Two intentional exceptions let a prefix name a *partial* trailing
/// component: a prefix ending in `/` already carries its own boundary, and a
/// prefix ending in `-` (e.g. systemd's `namespace-`) is meant to match the
/// `namespace-<rand>` directory family. Both inputs are expected pre-lowercased.
pub(crate) fn has_path_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let path_c = if path.contains("//") || path.contains("/.") {
        std::borrow::Cow::Owned(canonicalize_lexical_path(path))
    } else {
        std::borrow::Cow::Borrowed(path)
    };
    let prefix_c = if prefix.contains("//") || prefix.contains("/.") {
        std::borrow::Cow::Owned(canonicalize_lexical_path(prefix))
    } else {
        std::borrow::Cow::Borrowed(prefix)
    };
    let path = path_c.as_ref();
    let prefix = prefix_c.as_ref();
    if prefix.is_empty() || !path.starts_with(prefix) {
        return false;
    }
    if path.len() == prefix.len() {
        return true; // exact match
    }
    // prefix carries its own boundary, or names a partial-component family.
    if prefix.ends_with('/') || prefix.ends_with('-') {
        return true;
    }
    // Otherwise the next byte in `path` must be the path separator, so "/etc"
    // matches "/etc/shadow" but not "/etcetera".
    path.as_bytes()[prefix.len()] == b'/'
}

/// Does a watched host path `watch` overlap the mount `source`, judging by path
/// components (not raw substring)? A bind-mount escape is caught in either
/// direction: the source is the watched path or lives *under* it (grafting
/// `/etc/shadow`, watch `/etc`), or the source is an *ancestor* of the watched
/// path (grafting host `/` or `/var/run`, exposing `/var/run/docker.sock`). Both
/// inputs are expected pre-lowercased.
fn watch_overlaps_source(source: &str, watch: &str) -> bool {
    has_path_prefix(source, watch) || has_path_prefix(watch, source)
}

/// Resolve a mount source through the ACTOR's own `/proc`, so
/// `/proc/self/fd/N`, `/proc/<pid>/root/...` and `/proc/<pid>/cwd/...` name the
/// path the kernel actually resolved instead of their camouflage. `self` and
/// `thread-self` are rewritten to the actor pid first: evaluated in Warden's own
/// `/proc` they would name Warden's descriptors, which is exactly the wrong answer.
/// None when the link is already gone (or unreadable) — the caller decides
/// whether that is an unresolvable indirection or an ordinary staging root.
/// WARDEN-V6-06: Lexically canonicalize repeated slashes, `.` and `..` components
/// before matching `/proc/self/` or `/proc/thread-self/` so paths like
/// `/proc/./self/fd/5` or `/proc/1/../self/fd/5` cannot evade actor rewriting or
/// indirection detection.
pub fn normalize_proc_slashes(s: &str) -> String {
    let abs = s.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if !parts.is_empty() && *parts.last().unwrap_or(&"") != ".." {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn resolve_through_actor(actor_pid: u32, source: &str) -> Option<String> {
    let clean = normalize_proc_slashes(source);
    let same_mnt_ns = || {
        let mine = std::fs::read_link("/proc/self/ns/mnt").ok();
        let actor = std::fs::read_link(format!("/proc/{actor_pid}/ns/mnt")).ok();
        mine.is_some() && mine == actor
    };
    let rewritten = if clean == "/proc/self" || clean == "/proc/thread-self" {
        format!("/proc/{actor_pid}")
    } else if let Some(rest) = clean.strip_prefix("/proc/self/") {
        format!("/proc/{actor_pid}/{rest}")
    } else if let Some(rest) = clean.strip_prefix("/proc/thread-self/") {
        format!("/proc/{actor_pid}/{rest}")
    } else if !clean.starts_with('/') && !clean.is_empty() {
        format!("/proc/{actor_pid}/cwd/{clean}")
    } else if clean.starts_with('/') && !clean.starts_with("/proc/") && !same_mnt_ns() {
        let in_actor_root = format!("/proc/{actor_pid}/root{clean}");
        if std::path::Path::new(&in_actor_root).exists() {
            in_actor_root
        } else {
            clean
        }
    } else {
        clean
    };
    let canon = std::fs::canonicalize(&rewritten)
        .ok()?
        .to_str()?
        .to_string();
    let actor_root_prefix = format!("/proc/{actor_pid}/root");
    if canon == actor_root_prefix {
        Some("/".to_string())
    } else if let Some(stripped) = canon.strip_prefix(&format!("{actor_root_prefix}/")) {
        Some(format!("/{stripped}"))
    } else {
        Some(canon)
    }
}

/// The indirection shapes whose target can be any path: `/proc/.../fd/N`,
/// `/proc/.../root/...`, `/proc/.../cwd/...`. Only these fail closed when the
/// link can no longer be resolved. Ordinary staging roots (`/oldroot`,
/// `/run/user/…`) are opaque literals with no fd indirection, so they stay exempt.
fn is_proc_indirection(source_l: &str) -> bool {
    let clean = normalize_proc_slashes(source_l);
    clean.starts_with("/proc/")
        && (["/fd/", "/root/", "/cwd/"]
            .iter()
            .any(|m| clean.contains(m))
            || clean.ends_with("/root")
            || clean.ends_with("/cwd"))
}

/// Does `pattern` occur in `path` STARTING at a path-component boundary — the
/// start of the string, right after a `/`, or (self-anchored) a pattern that
/// itself begins with `/`? This is the persistence-dir analogue of
/// `has_path_prefix`: it keeps the prefix-of-component matching the defaults rely
/// on ("cron" → "cron.d", "ld.so.conf" → "ld.so.conf.d/") while refusing a match
/// that begins MID-component, which is what made the xdg generator's
/// `app-<id>@autostart.service` leaf trip the "autostart" rule (the token sits
/// inside the filename, not at a boundary). Both inputs expected pre-lowercased.
pub(crate) fn persistence_match(path: &str, pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > path.len() {
        return false;
    }
    let (hb, pb) = (path.as_bytes(), pattern.as_bytes());
    for i in 0..=(hb.len() - pb.len()) {
        if &hb[i..i + pb.len()] != pb || !(i == 0 || hb[i - 1] == b'/' || pb[0] == b'/') {
            continue;
        }
        // The match must also END at a token boundary. Prefix-of-component is
        // wanted ("cron" → "cron.d", "ld.so.conf" → "ld.so.conf.d/"), but a
        // longer word that merely starts with the pattern is not the directory
        // it names: "systemd/user" matched logind's /run/systemd/users/ state
        // files on every session update, so each one became Critical
        // persistence. A following '/', end of path, or punctuation (the dot in
        // "cron.d") is a boundary; another word character is not.
        match hb.get(i + pb.len()) {
            Some(&c) if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' => continue,
            _ => return true,
        }
    }
    false
}

#[cfg(test)]
mod tests;

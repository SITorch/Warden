//! loader.rs — the aya glue. Loads the CO-RE eBPF object compiled from
//! `bpf/warden.bpf.c`, attaches the sensor programs, and hands back typed
//! handles to the maps the event loop needs (ring buffer + protected-pids +
//! runtime config + the W-02 ring-buffer drop counter).
//!
//! The compiled object is embedded in the binary at build time (see the
//! `include_bytes_aligned!` below), so the shipped `warden` is one Rust
//! executable with no external .o to lose or tamper with at runtime. It is not
//! fully static: the optional mTLS transport is compiled from the pinned
//! `rustls`/`ring` crates, so no host OpenSSL library is loaded.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use aya::maps::lpm_trie::LpmTrie;
use aya::maps::{loaded_maps, Array, HashMap, Map, MapData, PerCpuArray, RingBuf};
use aya::programs::lsm::LsmLinkId;
use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, FEntry, FExit, KProbe, Lsm,
    TracePoint, Xdp,
};
use aya::{Btf, Ebpf, EbpfLoader};

use crate::xdp::{
    MirroredXdpShunV4, MirroredXdpShunV6, XdpShunV4HashKey, XdpShunV6HashKey,
    attach_xdp_interface, build_allow_sets, CidrNet, XdpAllowState, XdpAttachKind,
    XdpAttachModePref, XdpMode, XdpPolicyCfg, XdpShunState, XdpShunVal, XdpStats, CFG_XDP_MODE,
    CFG_XDP_SYNPROXY_ARM,
};

use crate::egress::{
    LpmV4HashKey, LpmV6HashKey, MirroredEgressLpmV4, MirroredEgressLpmV6,
    apply_egress_reload_with_stats as apply_egress_reload_facts, EgressCidrRule, EgressDeny,
    EgressHook, EgressHooks, EgressKey, EgressLpmV4Map, EgressLpmV6Map, EgressReloadReport,
    EgressReloadTransition, EgressRule, EgressRuntime, EgressStats, LpmRule, LpmV4Data, LpmV6Data,
    CFG_EGRESS_ARM, CFG_EGRESS_PKT_ARM, EGRESS_PKT_PROGRAM_NAME, EGRESS_POLICY_MAX,
};
use crate::guard::{GuardPolicy, InodeKey};
use crate::net_vol::{
    self, CgroupVolume, VolumeHooks, VolumeInvocations, VolumeRecord, VolumeTotals,
};
use crate::wire_tap::{WireTapStats, CFG_WIRE_TAP_EMIT, WIRE_STAT_SLOTS};

mod object;
use object::WARDEN_OBJ;
pub use object::{obj_bytes, obj_fingerprint, obj_len};

mod cgroup;
use cgroup::file_identity;
pub use cgroup::open_validated_cgroup;

/// Counter slots in the kernel's per-sensor maps — must match
/// `WARDEN_KIND_SLOTS` in `bpf/warden.h`, and is asserted against the shipped
/// object by `tests/ringbuf_drop_counter.rs`. Indexed by `Kind as u32`.
pub const KIND_SLOTS: usize = 20;

/// Per-sensor kernel counters (W2K-14), summed across CPUs, indexed by
/// `enum warden_event_kind`. Slot 0 is never written, so it reads zero.
#[derive(Debug, Clone, Copy, Default)]
pub struct SensorCounters {
    /// Records the sensor tried to emit while the ring was full.
    pub drops: [u64; KIND_SLOTS],
    /// Records the sensor actually handed to the ring.
    pub submitted: [u64; KIND_SLOTS],
}

impl SensorCounters {
    /// The sensor that lost the most, for a one-line attribution in the journal.
    /// `None` when nothing was lost.
    pub fn worst_drop(&self) -> Option<(crate::events::Kind, u64)> {
        crate::events::Kind::ALL
            .iter()
            .map(|k| (*k, self.drops[*k as usize]))
            .filter(|(_, n)| *n > 0)
            .max_by_key(|(_, n)| *n)
    }
}

/// Sum one PERCPU_ARRAY slot across every CPU's copy. A slot the kernel never
/// wrote reads zero, which is the right answer for slot 0 — the only index no
/// event kind uses.
fn per_cpu_total(map: &PerCpuArray<MapData, u64>, slot: u32) -> anyhow::Result<u64> {
    Ok(map.get(&slot, 0)?.iter().copied().sum::<u64>())
}

/// Everything the event loop needs after load+attach: the ring buffer to poll,
/// and the two maps it writes policy into. `_ebpf` is retained only to keep the
/// program links alive — dropping it detaches every sensor and restores the
/// kernel to its normal behaviour, so Warden leaves no trace when it exits.
pub struct Loaded {
    pub events: RingBuf<MapData>,
    protected_pids: HashMap<MapData, u32, u8>,
    runtime_cfg: Array<MapData, u32>,
    /// W-02: one counter per CPU per event kind (index = `enum warden_event_kind`,
    /// slot 0 unused), bumped by the kernel every time `bpf_ringbuf_reserve`
    /// failed. Nothing here is ever written by userspace — it is the only surviving
    /// record that a flood happened at all, so it is retained for the life of the
    /// process and read by `dropped()` / `sensor_counters()`.
    ringbuf_drops: PerCpuArray<MapData, u64>,
    /// W2K-14: the mirror of `ringbuf_drops` for records that were handed to the
    /// ring. Without it, "0 drops, 0 events" is ambiguous between a quiet host and
    /// a sensor that never fired; with it, each sensor has its own denominator.
    ringbuf_events: PerCpuArray<MapData, u64>,
    /// N-05: the per-cgroup byte/operation totals the six fexit programs add to.
    /// A hard requirement like the two counters above — the object is embedded in
    /// this binary, so a missing map here means the kernel side and the reader have
    /// diverged, and continuing would print a `0 cgroup(s) tracked` line that reads
    /// as an idle host instead of the broken pairing it is.
    net_volume: HashMap<MapData, u64, VolumeRecord>,
    /// N-05: `[0]` refused, `[1]` landed bumps, `[2..8)` per-hook fexit
    /// invocations. The denominator for the totals: without it, an empty map is
    /// ambiguous between "nothing moved", "gate off" and "no hook ever fired".
    net_volume_stats: PerCpuArray<MapData, u64>,
    /// Which of the six volume hooks actually attached. `net_volume_totals`
    /// carries it into every read so a one-sided total cannot be presented as a
    /// measurement, and `main.rs` prints it on the coverage line at startup.
    pub volume_hooks: VolumeHooks,
    /// Which optional set*id LSM probes attached. Kept on the live handle so
    /// startup, `--doctor`-adjacent logs and SIGHUP can all state the same truth
    /// about attempt coverage.
    pub cred_hooks: CredHookCoverage,
    /// The (dev, ino) → policy map the BPF-LSM guard programs consult. `None` when
    /// the object carries the map but the LSM programs could NOT attach (no "bpf"
    /// LSM active on this kernel — see `attach`): with nothing enforcing, writing
    /// guard policy would be a lie, so we drop the handle and `sync_guarded_inodes`
    /// becomes a no-op that says so.
    guarded_inodes: Option<HashMap<MapData, InodeKey, GuardPolicy>>,
    /// RC7-091: BPF_MAP_TYPE_INODE_STORAGE maps for Btrfs/OverlayFS inode pinning.
    guarded_inode_storage: Option<aya::maps::Map>,
    authorized_exe_storage: Option<aya::maps::Map>,
    synced_guarded_storage_paths: std::collections::BTreeSet<String>,
    synced_authorized_storage_paths: std::collections::BTreeSet<String>,
    /// W8-HI-04: last resolved identity for each configured guard/sensitive
    /// path. A path whose identity moves to a wanted inode on a different device
    /// is treated as an overmount: its previous key is retained as an underlying
    /// guard and this mapping is intentionally kept pinned to that old identity.
    guarded_path_identities: BTreeMap<String, (u64, u64)>,
    /// Stale keys already reported as retained overmount evidence, so the tamper
    /// log fires once per retained key rather than every refresh tick.
    overmount_retained_keys: BTreeSet<(u64, u64)>,
    last_guarded_inodes_overflow: usize,
    /// W8-HI-01: kernel-confirmed values of the non-arm runtime_cfg gates, updated
    /// only after a successful map write. The periodic tamper check compares the
    /// live kernel slots against these applied values (never against a stdout of
    /// config that may have been refused), so out-of-band edits are both detected
    /// and restored to the last accepted state.
    net_volume_emit_applied: bool,
    cred_state_emit_applied: bool,
    cred_attempt_emit_applied: bool,
    wire_tap_emit_applied: bool,
    containment_arm_applied: bool,
    xdp_mode_applied: XdpMode,
    xdp_synproxy_arm_applied: bool,
    /// RC7-159: Non-fatal optional hook attach warnings recorded at startup.
    pub optional_hook_warnings: Vec<String>,
    /// Whether the seven required BPF-LSM enforcing programs actually attached.
    /// The optional `inode_rmdir` hook is attached separately and does not gate
    /// this flag. False on a kernel without the "bpf" LSM in its active list; the
    /// sensor half still runs. Derived from `lsm_hooks.complete()`; never set
    /// independently.
    pub lsm_attached: bool,
    /// Per-hook lifecycle states. Required when explaining partial attachment
    /// or when deciding whether Guarded-Inode enforcement can be claimed.
    pub lsm_hooks: LsmCoverage,
    /// Optional network-hook attachment truth. Partial coverage is reported,
    /// never silently upgraded to "network fully instrumented".
    pub network_hooks: NetworkHookCoverage,
    /// Phase 7 egress: the verified hook/arm/policy state. Every fact inside is
    /// set from the kernel's attach result or a map read-back, never from config
    /// alone, so `policy.rs` can tell "attached" from "wanted".
    pub egress_runtime: EgressRuntime,
    /// The exact-destination policy map the cgroup programs consult. Held even
    /// when egress is disabled (the map exists in the embedded object) so the
    /// reader can always report its true generation and readiness.
    egress_policy: HashMap<MapData, EgressKey, EgressRule>,
    /// Phase 1 V3 LPM_TRIE maps for multi-cgroup CIDR + TTL egress policy.
    egress_lpm_v4: MirroredEgressLpmV4,
    egress_lpm_v6: MirroredEgressLpmV6,
    /// Kernel counters that distinguish "no rule matched" from "shadow" from
    /// "armed rule denied" (both socket-addr and cgroup_skb packet cutoff).
    egress_stats: Array<MapData, u64>,
    /// Phase 2 V3: dedicated ring buffer for DNS/TLS/QUIC wire metadata headers.
    pub wire_meta_ring: RingBuf<MapData>,
    /// Per-CPU counters for the kernel Wire Metadata Tap.
    wire_meta_stats: PerCpuArray<MapData, u64>,
    /// True when `cgroup_skb/ingress` and companion socket hooks attached for full wire tap coverage.
    pub wire_tap_attached: bool,
    /// RASA-090: True when ANY wire-tap eBPF hook (`warden_egress_pkt` or `warden_wire_ingress`)
    /// attached and can write to `wire_meta_ring`, even if coverage is partial.
    pub wire_tap_any_attached: bool,
    /// Phase 3 (V3): attached XDP interfaces and their verified kernel mode (`xdpdrv`/`xdpoffload`/`xdpgeneric_degraded`).
    pub xdp_attached: Vec<(String, XdpAttachKind)>,
    xdp_policy_cfg: Array<MapData, XdpPolicyCfg>,
    xdp_allow_v4: LpmTrie<MapData, [u8; 4], u32>,
    xdp_allow_v6: LpmTrie<MapData, [u8; 16], u32>,
    xdp_shun_v4: MirroredXdpShunV4,
    xdp_shun_v6: MirroredXdpShunV6,
    xdp_stats: PerCpuArray<MapData, u64>,
    pub xdp_allow_state: XdpAllowState,
    pub xdp_shun_state: XdpShunState,
    /// W2K-13: the capacity the kernel actually built for `events`, read back from
    /// the created map. The drop-rate warning quotes this, because a warning that
    /// says "N events dropped" against a capacity nobody measured is advice with
    /// a missing half. `None` only when `BPF_OBJ_GET_INFO_BY_FD` would not answer;
    /// the counters keep counting either way.
    pub ring_capacity_bytes: Option<u32>,
    /// Phase 5: what the kernel actually held at attach time, scoped to this
    /// agent. Never used to claim current attachment — `reconcile_bpf()` reads
    /// the kernel again on demand and reports any difference.
    expected_bpf: BpfSnapshot,
    on_exit_attached: bool,
    /// WRD-22 fallback reaper handles. Taking them out of `ebpf` lets both the
    /// in-process loader and the broker-reconstructed core reap with the same
    /// typed code. `None` means the map was absent or unreadable.
    connect_pending: Option<HashMap<MapData, u64, [u8; 28]>>,
    accept_pending: Option<HashMap<MapData, u64, [u8; 8]>>,
    cred_pending: Option<HashMap<MapData, u64, [u8; 64]>>,
    /// Retained only to keep attached programs and links alive. `None` when the
    /// core received map descriptors from the privileged broker; the broker
    /// process owns the loaded object and links instead.
    _ebpf: Option<Ebpf>,
    /// Connection to the broker that owns the loaded programs/links. Dropping
    /// it closes the socket, which makes the broker drop its handles and detach.
    _broker_conn: Option<OwnedFd>,
    /// R14-H-01 / H-04: Verified root-PID-namespace `CFG_AGENT_TGID` written at
    /// load/attach time (never zero after a successful attach).
    expected_agent_tgid: u32,
}

/// runtime_cfg slot indices — must match `enum warden_cfg_slot` in warden.h.
/// The kernel reads these to decide whether a sensor emits; userspace writes
/// them here. Numbered, never reused.
pub const CFG_EXEC_EMIT: u32 = 0;
pub const CFG_CONNECT_EMIT: u32 = 1;
pub const CFG_MODULE_EMIT: u32 = 2;
pub const CFG_FILE_EMIT: u32 = 3;
pub const CFG_SERVICE_EMIT: u32 = 4;
pub const CFG_LISTEN_EMIT: u32 = 5;
pub const CFG_BPF_EMIT: u32 = 6;
pub const CFG_MOUNT_EMIT: u32 = 7;
pub const CFG_ACCESS_EMIT: u32 = 8;
pub const CFG_ENFORCE_ARM: u32 = 9;
pub const CFG_CONNECT_RESULT_EMIT: u32 = 10;
pub const CFG_FLOW_EMIT: u32 = 11;
pub const CFG_NET_VOLUME_EMIT: u32 = 12;
/// CFG slots 13 (egress arm) lives in `egress.rs`; these two are the append-only
/// credential telemetry gates. They must match `warden.h`.
pub const CFG_CRED_STATE_EMIT: u32 = 14;
pub const CFG_CRED_ATTEMPT_EMIT: u32 = 15;
pub const CFG_AGENT_TGID: u32 = 20;

/// Link target of the initial PID namespace (`/proc/self/ns/pid` on an
/// ordinary host or init namespace).
pub(crate) const INIT_PID_NAMESPACE_LINK: &str = "pid:[4026531836]";

/// Extract the TGID in the root/initial PID namespace (the value the kernel's
/// `bpf_get_current_pid_tgid() >> 32` reports) from `/proc/self/status`.
///
/// `NStgid:` only exposes namespaces at or below the PID namespace that mounted
/// the procfs superblock. Inside a standard container with a private `/proc`,
/// the line has a single field: the container-local TGID, which is NOT the
/// host/root TGID and must never be published as `CFG_AGENT_TGID`.
///
/// Therefore:
/// - Inside the init PID namespace (`in_init_pid_ns`), `process_id` is the
///   kernel-visible TGID.
/// - Outside it, the leftmost `NStgid:` field is accepted only when
///   `procfs_in_init_pid_ns` proves the procfs superblock was mounted in the
///   init PID namespace, there are at least two fields (an ancestor plus this
///   namespace), the leftmost field is nonzero, and the rightmost field is
///   this process's own TGID.
/// - Anything else is a fatal attach error: Warden refuses to guess a host TGID
///   rather than mis-protecting an unrelated host PID while leaving itself
///   unprotected.
pub(crate) fn root_pid_namespace_tgid_from_status(
    status: &str,
    process_id: u32,
    in_init_pid_ns: bool,
    procfs_in_init_pid_ns: bool,
) -> anyhow::Result<u32> {
    if process_id == 0 {
        anyhow::bail!("cannot resolve root PID namespace TGID: local process id is zero");
    }
    if in_init_pid_ns {
        return Ok(process_id);
    }
    let fields: Vec<&str> = status
        .lines()
        .find_map(|line| line.strip_prefix("NStgid:"))
        .map(|rest| rest.split_whitespace().collect())
        .unwrap_or_default();
    let parsed: Option<Vec<u32>> = fields
        .iter()
        .map(|raw| raw.parse::<u32>().ok())
        .collect();
    if procfs_in_init_pid_ns {
        if let Some(ids) = parsed {
            if ids.len() >= 2 && ids.first().copied().is_some_and(|tgid| tgid != 0)
                && ids.last().copied() == Some(process_id)
            {
                return Ok(ids[0]);
            }
        }
    }
    anyhow::bail!(
        "cannot resolve root PID namespace TGID from /proc/self/status NStgid \
         outside the init PID namespace (process id {process_id}); private procfs \
         NStgid is namespace-local and is never accepted as the host TGID; \
         refusing to leave CFG_AGENT_TGID unset"
    )
}
pub const CFG_CONTAINMENT_ARM: u32 = crate::egress::CFG_CONTAINMENT_ARM;

/// Cgroups the kernel's volume map can track — must match `WARDEN_NET_VOLUME_MAX`
/// in `bpf/warden.h`, and is asserted against the shipped object by
/// `tests/net_volume_abi.rs`. Quoted by the coverage line, because "at most N
/// cgroups, and here is how many were refused" is the difference between a
/// partial view and a smaller truth.
pub const NET_VOLUME_MAX: usize = 4096;

/// The eight health slots of `net_volume_stats`, matching
/// `enum warden_net_volume_stat` in `bpf/warden.h`. Slots 2..8 are lifetime
/// fexit invocations in `VolumeHook::ALL` order.
const NET_VOLUME_STAT_FULL: u32 = 0;
const NET_VOLUME_STAT_BUMP: u32 = 1;
const NET_VOLUME_STAT_TCP_OUT: u32 = 2;
const NET_VOLUME_STAT_TCP_IN: u32 = 3;
const NET_VOLUME_STAT_UDP_OUT: u32 = 4;
const NET_VOLUME_STAT_UDP_IN: u32 = 5;
const NET_VOLUME_STAT_UDP6_OUT: u32 = 6;
const NET_VOLUME_STAT_UDP6_IN: u32 = 7;

/// The seven required BPF-LSM enforcing programs, in `bpf/warden.bpf.c`, paired
/// with the LSM hook each attaches to. The shipped object also carries the
/// optional `warden_guard_inode_rmdir` hook (see `OPTIONAL_LSM_PROGRAMS`), for
/// eight `lsm/*` programs in total. `Lsm::load` takes the bare hook name (no
/// `bpf_lsm_` prefix) and resolves it through BTF. Kept as a table so the attach
/// loop reads as data.
pub const LSM_PROGRAMS: &[(&str, &str)] = &[
    ("warden_guard_file_open", "file_open"),
    ("warden_guard_mmap_file", "mmap_file"),
    ("warden_guard_inode_unlink", "inode_unlink"),
    ("warden_guard_inode_rename", "inode_rename"),
    ("warden_guard_inode_setattr", "inode_setattr"),
    ("warden_guard_file_permission", "file_permission"),
    ("warden_guard_file_mprotect", "file_mprotect"),
];

/// RC7-091: Update a `BPF_MAP_TYPE_INODE_STORAGE` map entry keyed by open `target_fd`.
fn bpf_inode_storage_update_pod<T>(
    map_fd: std::os::fd::RawFd,
    target_fd: std::os::fd::RawFd,
    val: &T,
) -> std::io::Result<()> {
    #[repr(C)]
    struct BpfMapUpdateAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
        _rest: [u64; 12],
    }
    let key_fd: i32 = target_fd;
    let mut attr = BpfMapUpdateAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: (&key_fd as *const i32) as u64,
        value: (val as *const T) as u64,
        flags: 0, // BPF_ANY
        _rest: [0; 12],
    };
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            (&mut attr as *mut BpfMapUpdateAttr) as *mut libc::c_void,
            32usize,
        )
    };
    if rc == 0 {
        // R30-T1-03: Trigger lsm/inode_getattr on the open fd so guard_inode()
        // immediately mirrors the kernel's (i_sb->s_dev, i_ino) into guard_kdev_map
        // for Btrfs subvolume / OverlayFS FICLONE & FIDEDUPERANGE enforcement.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let _ = unsafe { libc::fstat(target_fd, &mut st) };
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// RC7-091: Delete an entry from `BPF_MAP_TYPE_INODE_STORAGE` keyed by `target_fd`.
fn bpf_inode_storage_delete_fd(
    map_fd: std::os::fd::RawFd,
    target_fd: std::os::fd::RawFd,
) -> std::io::Result<()> {
    #[repr(C)]
    struct BpfMapDeleteAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        _rest: [u64; 13],
    }
    let key_fd: i32 = target_fd;
    let mut attr = BpfMapDeleteAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: (&key_fd as *const i32) as u64,
        _rest: [0; 13],
    };
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_DELETE_ELEM,
            (&mut attr as *mut BpfMapDeleteAttr) as *mut libc::c_void,
            16usize,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// W8-HI-11 / W8-HI-01..09: Security-critical additive LSM hooks that enforce
/// anti-bypass interlocks (tainting, PR_SET_MM_EXE_FILE, ptrace, BPF map protection,
/// mount overmount blocking, AF_PACKET containment, rmdir/link). Failure to attach
/// any of these when enforcement is armed marks enforcement DEGRADED rather than
/// silently reporting full readiness.
pub const CRITICAL_ADDITIVE_LSM_PROGRAMS: &[(&str, &str)] = &[
    ("warden_guard_inode_getattr", "inode_getattr"),
    ("warden_guard_inode_rmdir", "inode_rmdir"),
    ("warden_guard_inode_link", "inode_link"),
    ("warden_guard_bprm_check", "bprm_check_security"),
    ("warden_guard_bprm_commit", "bprm_committing_creds"),
    ("warden_guard_task_alloc", "task_alloc"),
    ("warden_guard_task_prctl", "task_prctl"),
    ("warden_guard_ptrace_access", "ptrace_access_check"),
    ("warden_guard_ptrace_traceme", "ptrace_traceme"),
    ("warden_guard_bpf_map", "bpf_map"),
    ("warden_guard_task_kill", "task_kill"),
    ("warden_guard_bpf", "bpf"),
    ("warden_guard_sb_mount", "sb_mount"),
    ("warden_guard_move_mount", "move_mount"),
    ("warden_guard_sb_umount", "sb_umount"),
    ("warden_guard_sb_pivotroot", "sb_pivotroot"),
    ("warden_guard_inode_setxattr", "inode_setxattr"),
    ("warden_guard_inode_removexattr", "inode_removexattr"),
    ("warden_guard_file_ioctl", "file_ioctl"),
    ("warden_guard_socket_create", "socket_create"),
    ("warden_guard_socket_sendmsg", "socket_sendmsg"),
    ("warden_guard_netlink_send", "netlink_send"),
];

/// Truly optional observe-only additive LSM hooks.
pub const OPTIONAL_LSM_PROGRAMS: &[(&str, &str)] = &[
    ("warden_on_file_receive", "file_receive"),
];

/// Per-hook lifecycle state. An earlier implementation attached these seven
/// programs in sequence and flipped one boolean only after all of them succeeded;
/// a late failure left the early links live while the agent reported
/// "enforcement unavailable". That is a false statement about kernel state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LsmHookState {
    #[default]
    NotAttempted,
    Attaching,
    Attached,
    Failed,
    Detached,
    Unknown,
}

impl LsmHookState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAttempted => "NOT_ATTEMPTED",
            Self::Attaching => "ATTACHING",
            Self::Attached => "ATTACHED",
            Self::Failed => "FAILED",
            Self::Detached => "DETACHED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Attachment truth for the four internal-function network probes. They are
/// enrichment, not the core Process/Credential sensors: an unavailable
/// `__inet_stream_connect` or `inet_accept` must degrade Network coverage
/// without taking the agent down, but the missing dependency must be named in
/// the claim so a Network finding is not presented as fully evidenced.
#[derive(Debug, Clone, Default)]
pub struct NetworkHookCoverage {
    connect_start: LsmHookState,
    connect_result: LsmHookState,
    accept_start: LsmHookState,
    accept_flow: LsmHookState,
}

impl NetworkHookCoverage {
    pub fn set(&mut self, slot: &str, state: LsmHookState) {
        let target = match slot {
            "connect_start" => &mut self.connect_start,
            "connect_result" => &mut self.connect_result,
            "accept_start" => &mut self.accept_start,
            "accept_flow" => &mut self.accept_flow,
            _ => return,
        };
        *target = state;
    }

    pub fn state(&self, slot: &str) -> LsmHookState {
        match slot {
            "connect_start" => self.connect_start,
            "connect_result" => self.connect_result,
            "accept_start" => self.accept_start,
            "accept_flow" => self.accept_flow,
            _ => LsmHookState::Unknown,
        }
    }

    /// A dial verdict is only evidence when BOTH halves attached: the start
    /// probe supplies the destination, the result probe supplies the outcome.
    pub fn connect_pair_complete(&self) -> bool {
        self.connect_start == LsmHookState::Attached
            && self.connect_result == LsmHookState::Attached
    }

    /// Same for the accepted-socket/flow pair.
    pub fn accept_pair_complete(&self) -> bool {
        self.accept_start == LsmHookState::Attached && self.accept_flow == LsmHookState::Attached
    }

    pub fn attached_count(&self) -> usize {
        [
            self.connect_start,
            self.connect_result,
            self.accept_start,
            self.accept_flow,
        ]
        .iter()
        .filter(|s| **s == LsmHookState::Attached)
        .count()
    }
}

/// Exact per-hook truth for the seven enforcing LSM programs. `complete()` is the
/// only predicate allowed to produce "guarded-inode capability available".
#[derive(Debug, Clone)]
pub struct LsmCoverage {
    states: BTreeMap<&'static str, LsmHookState>,
    reason: Option<String>,
}

impl LsmCoverage {
    fn new() -> Self {
        let mut states = BTreeMap::new();
        for (prog, _) in LSM_PROGRAMS {
            states.insert(*prog, LsmHookState::NotAttempted);
        }
        Self {
            states,
            reason: None,
        }
    }

    fn set(&mut self, prog: &'static str, state: LsmHookState) {
        self.states.insert(prog, state);
    }

    fn fail_rest(&mut self, state: LsmHookState) {
        for (prog, slot) in self.states.iter_mut() {
            if *slot == LsmHookState::NotAttempted || *slot == LsmHookState::Attaching {
                *slot = state;
            }
            let _ = prog;
        }
    }

    /// Rebuild coverage from broker metadata: per-program states in
    /// [`LSM_PROGRAMS`] order and the optional shared reason.
    pub(crate) fn restore(states: &[LsmHookState], reason: Option<String>) -> Option<Self> {
        if states.len() != LSM_PROGRAMS.len() {
            return None;
        }
        let mut cov = Self::new();
        for ((prog, _), state) in LSM_PROGRAMS.iter().zip(states.iter()) {
            cov.set(prog, *state);
        }
        cov.reason = reason;
        Some(cov)
    }

    /// Whether every declared hook is ATTACHED. Partial attachment is
    /// never rounded up to a capability claim.
    pub fn complete(&self) -> bool {
        self.states.len() == LSM_PROGRAMS.len()
            && self.states.values().all(|s| *s == LsmHookState::Attached)
    }

    pub fn state(&self, prog: &str) -> LsmHookState {
        self.states
            .get(prog)
            .copied()
            .unwrap_or(LsmHookState::Unknown)
    }

    pub fn attached_count(&self) -> usize {
        self.states
            .values()
            .filter(|s| **s == LsmHookState::Attached)
            .count()
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Compact, credential-free line for logs and health output.
    pub fn summary(&self) -> String {
        let attached = self.attached_count();
        let total = self.states.len();
        let failed: Vec<_> = self
            .states
            .iter()
            .filter(|(_, s)| **s != LsmHookState::Attached)
            .map(|(p, s)| format!("{p}={}", s.as_str()))
            .collect();
        let failed = failed.join(", ");
        match &self.reason {
            Some(reason) => {
                format!("{attached}/{total} LSM hooks attached ({failed}); reason: {reason}")
            }
            None => format!("{attached}/{total} LSM hooks attached ({failed})"),
        }
    }
}

/// One optional set*id LSM probe pair. `security_task_fix_set*` is a static
/// kernel function: its symbols can be absent, blacklisted or renamed even on a
/// kernel that accepts Warden's other probes. These are detection-only and are
/// deliberately NOT a load requirement — but a missing one is a real coverage
/// gap, so it is recorded and reported rather than silently folded into "all
/// sensors attached".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CredProbe {
    SetuidEntry,
    SetuidResult,
    SetgidEntry,
    SetgidResult,
    SetgroupsEntry,
    SetgroupsResult,
}

impl CredProbe {
    /// Declaration order; also the attach order.
    pub const ALL: [CredProbe; 6] = [
        CredProbe::SetuidEntry,
        CredProbe::SetuidResult,
        CredProbe::SetgidEntry,
        CredProbe::SetgidResult,
        CredProbe::SetgroupsEntry,
        CredProbe::SetgroupsResult,
    ];

    /// Program name in the embedded object.
    pub fn program_name(self) -> &'static str {
        match self {
            CredProbe::SetuidEntry => "warden_on_fix_setuid_entry",
            CredProbe::SetuidResult => "warden_on_fix_setuid_result",
            CredProbe::SetgidEntry => "warden_on_fix_setgid_entry",
            CredProbe::SetgidResult => "warden_on_fix_setgid_result",
            CredProbe::SetgroupsEntry => "warden_on_fix_setgroups_entry",
            CredProbe::SetgroupsResult => "warden_on_fix_setgroups_result",
        }
    }

    /// The static kernel function this probe attaches to.
    pub fn target(self) -> &'static str {
        match self {
            CredProbe::SetuidEntry | CredProbe::SetuidResult => "security_task_fix_setuid",
            CredProbe::SetgidEntry | CredProbe::SetgidResult => "security_task_fix_setgid",
            CredProbe::SetgroupsEntry | CredProbe::SetgroupsResult => "security_task_fix_setgroups",
        }
    }

    /// Which half of the attempt/result pair this is, for coverage language.
    pub fn half(self) -> &'static str {
        match self {
            CredProbe::SetuidEntry | CredProbe::SetgidEntry | CredProbe::SetgroupsEntry => {
                "LSM check entry"
            }
            CredProbe::SetuidResult | CredProbe::SetgidResult | CredProbe::SetgroupsResult => {
                "LSM check result"
            }
        }
    }
}

/// Which of the six optional probes actually attached, plus the reason a probe
/// could not. A bool would erase the difference between "this kernel hides
/// setgroups" and "all three set*id families are observable here".
#[derive(Debug, Clone, Default)]
pub struct CredHookCoverage {
    attached: BTreeSet<CredProbe>,
    failures: BTreeMap<CredProbe, String>,
}

impl CredHookCoverage {
    pub fn attach(&mut self, probe: CredProbe) {
        self.attached.insert(probe);
        self.failures.remove(&probe);
    }

    pub fn fail(&mut self, probe: CredProbe, reason: impl Into<String>) {
        self.attached.remove(&probe);
        self.failures.insert(probe, reason.into());
    }

    pub fn all_attached(&self) -> bool {
        self.attached.len() == CredProbe::ALL.len()
    }

    pub fn attached_count(&self) -> usize {
        self.attached.len()
    }

    pub fn missing(&self) -> Vec<CredProbe> {
        CredProbe::ALL
            .iter()
            .copied()
            .filter(|p| !self.attached.contains(p))
            .collect()
    }

    /// Whether one probe is in the attached set.
    pub fn is_attached(&self, probe: CredProbe) -> bool {
        self.attached.contains(&probe)
    }

    /// Failure reason recorded for an unattached probe, if any.
    pub fn failure_reason(&self, probe: CredProbe) -> Option<&str> {
        self.failures.get(&probe).map(String::as_str)
    }

    /// One labelled sentence for startup/reload logs. `None` is full coverage;
    /// a partial failure names the target and the reason, never "0 attempts".
    pub fn missing_claim(&self) -> Option<String> {
        let missing = self.missing();
        if missing.is_empty() {
            return None;
        }
        Some(
            missing
                .iter()
                .map(|p| match self.failures.get(p) {
                    Some(reason) => format!("{}/{p:?} ({reason})", p.target()),
                    None => format!("{}/{p:?} (not attached)", p.target()),
                })
                .collect::<Vec<_>>()
                .join(", "),
        )
    }

    /// A family is only observable end-to-end when BOTH its entry and result
    /// probes attached: the result record is stashed by the entry probe, so one
    /// half alone cannot carry an attempt/result correlation.
    #[allow(dead_code)] // used by coverage reports/tests on kernels where attempts are partial
    pub fn family_complete(&self, family: &str) -> bool {
        let probes: &[CredProbe] = match family {
            "setuid_family" => &[CredProbe::SetuidEntry, CredProbe::SetuidResult],
            "setgid_family" => &[CredProbe::SetgidEntry, CredProbe::SetgidResult],
            "setgroups" => &[CredProbe::SetgroupsEntry, CredProbe::SetgroupsResult],
            _ => &[],
        };
        !probes.is_empty() && probes.iter().all(|p| self.attached.contains(p))
    }
}

mod broker_fds;
use broker_fds::{broker_map_data, export_map_fds, raw_fd_of_map, required_map_fd, FdCursor};
pub use broker_fds::{MapFdBundle, BROKER_MAP_SLOTS, BROKER_REQUIRED_MAP_COUNT};

mod attach;
mod broker_attach;

mod perf_gate;
pub use perf_gate::PerfGate;

mod inspection;
use inspection::{capture_expected_bpf, capture_map_identity, map_data};
#[cfg(test)]
use inspection::{kernel_bpf_obj_name, warden_scoped};
#[allow(unused_imports)]
pub use inspection::{
    reconcile_bpf, BpfInspection, BpfReconciliationVerdict, BpfSnapshot, KernelBpfInspection,
    LinkProgramDrift, MapIdentityDrift, MapIdentitySnapshot, MapShape, ObservedLink, ObservedMap,
    ObservedProgram, ReconciliationReport, BPF_SNAPSHOT_MAX,
};

/// W8-HI-04: Compute which stale guarded keys are genuine overmount evidence.
///
/// A stale key is retained only when some tracked path previously resolved to it
/// and that same path now resolves to a currently wanted key on a different
/// device. Everything else (a removed rule, a missing path, or a same-device
/// inode replacement) is safe to reap.
fn stale_guard_keys_to_retain(
    have: &BTreeSet<(u64, u64)>,
    want_keys: &BTreeSet<(u64, u64)>,
    previous_paths: &BTreeMap<String, (u64, u64)>,
    current_paths: &BTreeMap<String, Option<(u64, u64)>>,
) -> BTreeSet<(u64, u64)> {
    let mut retained = BTreeSet::new();
    for (path, previous) in previous_paths {
        if have.contains(previous) && !want_keys.contains(previous) {
            if let Some(Some(current)) = current_paths.get(path) {
                if want_keys.contains(current) && current.0 != previous.0 {
                    retained.insert(*previous);
                }
            }
        }
    }
    retained
}

impl Loaded {
    /// R14-H-01 / H-04: Verified root-PID-namespace `CFG_AGENT_TGID` captured
    /// at load/attach time (never zero after a successful attach).
    pub fn expected_agent_tgid(&self) -> u32 {
        self.expected_agent_tgid
    }
    /// Compare the CURRENT kernel inventory against the one captured at attach.
    /// Read-only: no reattachment, no repair, no state change. Programs, links,
    /// link→program identity and object-manifest map shapes are separate
    /// dimensions. A partial walk is `INCOMPLETE`, an unreadable walk is
    /// `UNAVAILABLE`, and either must never be read as "inventory clean".
    /// WRD-22: Whether `warden_on_exit` attached cleanly to reap per-thread stash maps.
    pub fn on_exit_attached(&self) -> bool {
        self.on_exit_attached
    }

    /// R27-T3-04: Number of guarded_inodes entries dropped on the most recent sync due to map capacity.
    pub fn last_guarded_inodes_overflow(&self) -> usize {
        self.last_guarded_inodes_overflow
    }

    /// WRD-22: Userspace fallback reaper for `connect_pending`, `accept_pending`, and
    /// `cred_pending` when `warden_on_exit` is unavailable. Removes entries whose thread-group
    /// leader (`/proc/<tgid>`) no longer exists so the 4096-entry stash maps cannot fill up.
    /// DEFECT-02: Drain one per-thread BPF stash map using its exact kernel Pod value size.
    fn drain_one_stash_map<V: aya::Pod>(map: &mut Option<HashMap<MapData, u64, V>>) -> usize {
        let Some(map) = map.as_mut() else {
            return 0;
        };
        let stale: Vec<u64> = map
            .keys()
            .filter_map(|k| k.ok())
            .filter(|&pid_tgid| {
                // W8-L02: Check `/proc/<tgid>/task/<tid>` using both halves of `pid_tgid`
                // so exited non-leader threads are reaped even while the leader TGID lives.
                let tgid = (pid_tgid >> 32) as u32;
                let tid = (pid_tgid & 0xffff_ffff) as u32;
                // R31-T3-02: Use symlink_metadata and treat ONLY ErrorKind::NotFound
                // as exited so EACCES/EPERM under hidepid=2 or brokered mode never
                // prematurely deletes live cross-UID stash entries.
                tgid == 0
                    || tid == 0
                    || matches!(
                        std::fs::symlink_metadata(format!("/proc/{tgid}/task/{tid}")),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    )
            })
            .collect();
        let mut reaped = 0usize;
        for k in stale {
            if map.remove(&k).is_ok() {
                reaped += 1;
            }
        }
        reaped
    }

    pub fn drain_stale_stash_maps(&mut self) -> usize {
        if self.on_exit_attached {
            return 0;
        }
        // DEFECT-02: Exact kernel value sizes:
        // connect_pending = sizeof(struct warden_connect_stash) = 28 bytes
        // accept_pending  = sizeof(struct warden_accept_stash)  = 8 bytes
        // cred_pending    = sizeof(struct warden_cred_attempt)  = 64 bytes
        let mut reaped = 0usize;
        reaped += Self::drain_one_stash_map::<[u8; 28]>(&mut self.connect_pending);
        reaped += Self::drain_one_stash_map::<[u8; 8]>(&mut self.accept_pending);
        reaped += Self::drain_one_stash_map::<[u8; 64]>(&mut self.cred_pending);
        reaped
    }

    pub fn reconcile_bpf(&self) -> ReconciliationReport {
        reconcile_bpf(&self.expected_bpf, &KernelBpfInspection.snapshot())
    }
}

mod control;
mod guard_sync;

#[cfg(test)]
mod tests;

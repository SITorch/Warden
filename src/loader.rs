//! loader.rs — the aya glue. Loads the CO-RE eBPF object compiled from
//! `bpf/warden.bpf.c`, attaches the sensor programs, and hands back typed
//! handles to the maps the event loop needs (ring buffer + protected-pids +
//! runtime config + the W-02 ring-buffer drop counter).
//!
//! The compiled object is embedded in the binary at build time (see the
//! `include_bytes_aligned!` below), so the shipped `warden` is one Rust
//! executable with no external .o to lose or tamper with at runtime. It is not
//! fully static: the optional mTLS transport links the host's libssl/libcrypto.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use aya::maps::lpm_trie::LpmTrie;
use aya::maps::{loaded_maps, Array, HashMap, Map, MapData, PerCpuArray, RingBuf};
use aya::programs::lsm::LsmLinkId;
use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, FEntry, FExit, KProbe, Lsm,
    TracePoint, Xdp,
};
use aya::{include_bytes_aligned, Btf, Ebpf, EbpfLoader};

use crate::xdp::{
    attach_xdp_interface, build_allow_sets, CidrNet, XdpAllowState, XdpAttachKind,
    XdpAttachModePref, XdpMode, XdpPolicyCfg, XdpShunState, XdpShunVal, XdpStats, CFG_XDP_MODE,
    CFG_XDP_SYNPROXY_ARM,
};

use crate::egress::{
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

/// The CO-RE object, baked in at compile time. Rebuilt by the Makefile's
/// `clang -target bpf` step before every `cargo build`.
static WARDEN_OBJ: &[u8] =
    include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.o"));

/// Length of the embedded object — surfaced by `--check` as a wiring smoke test
/// that doesn't require kernel privileges.
pub fn obj_len() -> usize {
    WARDEN_OBJ.len()
}

/// FNV-1a/64 over the embedded object, printed by `--doctor` and `--version`.
///
/// Length alone cannot tell two builds of the same file apart, and §51 of the
/// report shows why that matters here: a comment-only edit to `bpf/warden.bpf.c`
/// changes the object's bytes (DWARF line info) while leaving its size exactly as it
/// was — 1 211 600 for a long run of builds, 1 216 656 from the W2K-29 exe-inode stamp
/// onward. A digest is the cheapest way for an operator to answer "WHICH object
/// is in this binary" without loading anything. Not a security hash — it
/// distinguishes builds, it does not authenticate them.
pub fn obj_fingerprint() -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in WARDEN_OBJ {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// Decode the handful of escapes mountinfo uses in path fields. A mount point
/// with a space is unusual but legal; treating the escaped spelling as a
/// different path would make the root comparison silently weaker.
fn unescape_mountinfo_path(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// All cgroup2 mount points visible in this process's mount namespace. The
/// mount point — not the textual `/sys/fs/cgroup` default — is the effective
/// root in a cgroup or mount namespace; comparing the opened target's identity
/// against it is what rejects namespace-local roots and bind-mounted aliases.
fn cgroup2_mount_points() -> anyhow::Result<Vec<PathBuf>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| anyhow::anyhow!("cannot read /proc/self/mountinfo: {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = fields.iter().position(|f| *f == "-") else {
            continue;
        };
        if sep + 1 >= fields.len() || fields[sep + 1] != "cgroup2" {
            continue;
        }
        if fields.len() < 5 {
            continue;
        }
        out.push(PathBuf::from(unescape_mountinfo_path(fields[4])));
    }
    Ok(out)
}

fn path_has_prefix(path: &Path, prefix: &Path) -> bool {
    let path_parts: Vec<_> = path.components().collect();
    let prefix_parts: Vec<_> = prefix.components().collect();
    path_parts.len() >= prefix_parts.len()
        && path_parts
            .iter()
            .zip(prefix_parts.iter())
            .all(|(p, q)| p == q)
}

/// Open a directory one component at a time with `O_NOFOLLOW` on every link.
/// This refuses both a final symlink and an intermediate symlink alias before
/// any BPF attach happens, and returns an fd that is the object we validated.
fn open_directory_nofollow(path: &Path) -> anyhow::Result<File> {
    if !path.is_absolute() {
        anyhow::bail!("cgroup path must be absolute");
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = unsafe { libc::open(c"/".as_ptr(), flags) };
    if root < 0 {
        return Err(anyhow::anyhow!(
            "cannot open / while resolving cgroup path {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut current = unsafe { OwnedFd::from_raw_fd(root) };
    for component in path.components().skip(1) {
        let name = match component {
            Component::Normal(part) => part,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                anyhow::bail!(
                    "cgroup path {} contains a traversal or non-normal component",
                    path.display()
                )
            }
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("cgroup path component contains a NUL byte"))?;
        let next = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if next < 0 {
            return Err(anyhow::anyhow!(
                "cannot open cgroup path {} at {:?}: {}",
                path.display(),
                name,
                std::io::Error::last_os_error()
            ));
        }
        current = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(unsafe { File::from_raw_fd(current.into_raw_fd()) })
}

fn ensure_cgroup2_fs(file: &File, path: &Path) -> anyhow::Result<()> {
    if !file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot stat {}: {e}", path.display()))?
        .is_dir()
    {
        anyhow::bail!("cgroup path {} is not a directory", path.display());
    }
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut info) } != 0 {
        return Err(anyhow::anyhow!(
            "cannot fstatfs {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if info.f_type as u64 != CGROUP2_SUPER_MAGIC {
        anyhow::bail!(
            "cgroup path {} is not on cgroup2 (f_type=0x{:x}); a normal directory is not a cgroup",
            path.display(),
            info.f_type as u64
        );
    }
    Ok(())
}

fn file_identity(file: &File) -> anyhow::Result<(u64, u64)> {
    let meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot stat validated cgroup fd: {e}"))?;
    Ok((meta.dev(), meta.ino()))
}

/// Validate a cgroup v2 destination and return the SAME opened fd that was
/// checked. Config validation calls this to fail early; the loader calls it
/// again and attaches from the returned fd, so a path swapped after validation
/// cannot redirect the hooks.
pub fn open_validated_cgroup(path: &Path) -> anyhow::Result<File> {
    if !path.is_absolute() || path.as_os_str().is_empty() {
        anyhow::bail!("egress.cgroup_path must be an absolute path");
    }
    for component in path.components() {
        if matches!(
            component,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        ) {
            anyhow::bail!(
                "egress.cgroup_path {} contains a traversal or alias component; name the \
                 isolated cgroup directly",
                path.display()
            );
        }
    }
    let file = open_directory_nofollow(path)?;
    ensure_cgroup2_fs(&file, path)?;

    let mounts = cgroup2_mount_points()?;
    let matching: Vec<&PathBuf> = mounts
        .iter()
        .filter(|mount| path_has_prefix(path, mount))
        .collect();
    if matching.is_empty() {
        anyhow::bail!(
            "egress.cgroup_path {} is not under any cgroup2 mount visible in this mount namespace",
            path.display()
        );
    }
    if matching.len() > 1 {
        anyhow::bail!(
            "egress.cgroup_path {} is ambiguous: {} cgroup2 mounts could own it; refusing to \
             guess which root it aliases",
            path.display(),
            matching.len()
        );
    }
    let root_path = matching[0];
    let root_file = open_directory_nofollow(root_path)?;
    ensure_cgroup2_fs(&root_file, root_path)?;
    if file_identity(&file)? == file_identity(&root_file)? {
        anyhow::bail!(
            "egress.cgroup_path {} is the cgroup root (or an alias of it): attaching there \
             would affect every process in this cgroup namespace. Name an isolated child cgroup.",
            path.display()
        );
    }
    Ok(file)
}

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
    egress_lpm_v4: LpmTrie<MapData, LpmV4Data, LpmRule>,
    egress_lpm_v6: LpmTrie<MapData, LpmV6Data, LpmRule>,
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
    xdp_shun_v4: LpmTrie<MapData, [u8; 4], XdpShunVal>,
    xdp_shun_v6: LpmTrie<MapData, [u8; 16], XdpShunVal>,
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
    _ebpf: Ebpf,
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

fn raw_fd_of_map(map: &aya::maps::Map) -> std::os::fd::RawFd {
    use std::os::fd::{AsFd, AsRawFd};
    match map {
        aya::maps::Map::Unsupported(d)
        | aya::maps::Map::HashMap(d)
        | aya::maps::Map::Array(d)
        | aya::maps::Map::BloomFilter(d)
        | aya::maps::Map::CpuMap(d)
        | aya::maps::Map::DevMap(d)
        | aya::maps::Map::DevMapHash(d)
        | aya::maps::Map::LpmTrie(d)
        | aya::maps::Map::LruHashMap(d)
        | aya::maps::Map::PerCpuArray(d)
        | aya::maps::Map::PerCpuHashMap(d)
        | aya::maps::Map::PerCpuLruHashMap(d)
        | aya::maps::Map::PerfEventArray(d)
        | aya::maps::Map::ProgramArray(d)
        | aya::maps::Map::Queue(d)
        | aya::maps::Map::RingBuf(d)
        | aya::maps::Map::SockHash(d)
        | aya::maps::Map::SockMap(d)
        | aya::maps::Map::Stack(d)
        | aya::maps::Map::StackTraceMap(d)
        | aya::maps::Map::XskMap(d) => d.fd().as_fd().as_raw_fd(),
    }
}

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
];

/// Truly optional observe-only additive LSM hooks.
pub const OPTIONAL_LSM_PROGRAMS: &[(&str, &str)] = &[
    ("warden_on_file_receive", "file_receive"),
    ("warden_guard_inode_getattr", "inode_getattr"),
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

    /// Only true when every declared hook is ATTACHED. Partial attachment is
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

/// The two host facts that decide whether `perf_event_open(2)` will accept a
/// tracepoint or kprobe at all — a gate that has nothing to do with BPF.
///
/// `paranoid > 1` makes the kernel require **CAP_SYS_ADMIN** for those two event
/// types, and `CAP_PERFMON` does not satisfy it. Measured on the lab VM (Debian
/// 13, 6.12.107+deb13-amd64, `perf_event_paranoid = 3`): a process holding
/// CAP_BPF+CAP_PERFMON+CAP_SYS_PTRACE+CAP_KILL — the set the unit shipped until
/// this measurement existed — gets `EACCES` on the very first attach, so Warden
/// exits before any sensor, any BPF-LSM program, or any protection is live.
/// Mainline's default for the knob is 2, so `> 1` is the ordinary case rather
/// than a hardened one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerfGate {
    /// `/proc/sys/kernel/perf_event_paranoid`, or `None` if it could not be read.
    paranoid: Option<i64>,
    /// Whether CAP_SYS_ADMIN is in THIS process's effective set, or `None` if
    /// `/proc/self/status` could not be read.
    sys_admin: Option<bool>,
}

/// CAP_SYS_ADMIN's bit position in the `CapEff` mask (linux/capability.h).
const CAP_SYS_ADMIN_BIT: u32 = 21;

impl PerfGate {
    /// Read the two facts. Nothing here is privileged: both files are
    /// world-readable, and no syscall that needs a capability is attempted — so
    /// `warden --doctor` can answer this question as any user, which is the point.
    pub fn read() -> Self {
        let paranoid = std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        let sys_admin = std::fs::read_to_string("/proc/self/status")
            .ok()
            .map(|body| {
                body.lines()
                    .find_map(|l| l.strip_prefix("CapEff:"))
                    .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                    .map(|mask| (mask >> CAP_SYS_ADMIN_BIT) & 1 == 1)
                    .unwrap_or(false)
            });
        PerfGate {
            paranoid,
            sys_admin,
        }
    }

    /// Would this process be refused a tracepoint/kprobe perf event?
    ///
    /// An unknown fact answers `false`. The preflight exists to replace an
    /// anonymous `EACCES` with a named cause, and a preflight that guessed would
    /// refuse a start that was going to work — the same false-negative rule
    /// `doctor::State::Unreadable` exists for.
    pub fn refuses_tracepoints(&self) -> bool {
        matches!(self.paranoid, Some(p) if p > 1) && self.sys_admin == Some(false)
    }

    /// The two facts, for `--doctor` to print. Exposed as accessors rather than
    /// public fields so the "unknown" case cannot be flattened into a number.
    pub fn paranoid(&self) -> Option<i64> {
        self.paranoid
    }

    pub fn holds_sys_admin(&self) -> Option<bool> {
        self.sys_admin
    }

    /// A gate built from the two facts, for tests and for callers that already
    /// read them (a unit test cannot change the host's `/proc`).
    #[cfg(test)]
    pub fn from_parts(paranoid: Option<i64>, sys_admin: Option<bool>) -> Self {
        PerfGate {
            paranoid,
            sys_admin,
        }
    }

    /// The sentence an operator needs: what was seen, and both remedies.
    pub fn explain(&self) -> String {
        let paranoid = self
            .paranoid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "unreadable".to_string());
        format!(
            "kernel.perf_event_paranoid is {paranoid} and this process does not hold \
             CAP_SYS_ADMIN. While the knob is above 1 the kernel gates perf_event_open() for \
             tracepoints and kprobes on CAP_SYS_ADMIN specifically — CAP_BPF and CAP_PERFMON do \
             not satisfy it — so Warden's exec tracepoint and every security_* kprobe would fail \
             with EACCES and the agent would run with no sensors at all. Either grant \
             CAP_SYS_ADMIN in the unit's AmbientCapabilities (what systemd/warden.service does \
             now; the syscall filter keeps mount/reboot/kexec/ptrace-injection refused \
             regardless), or set kernel.perf_event_paranoid = 1 host-wide, which is the weaker \
             choice because it opens kernel tracing to every unprivileged process on the host."
        )
    }
}

// ── Phase 5: bounded kernel BPF reconciliation ──────────────────────────────
//
// The attachment booleans elsewhere in this module answer "did OUR attach calls
// return Ok?". They cannot answer "is the hook still in the kernel now?". This
// section asks the kernel for the current program/link inventory, compares it
// against the inventory captured at attach time, and reports the difference.
// It NEVER repairs, reattaches, unloads or otherwise changes kernel state: an
// operator, not the sensor, decides what a drift means.

/// Hard bound on one side of one comparison. The host may be running unrelated
/// BPF programs; a snapshot is a bounded sample, never an unbounded mirror of
/// kernel state.
pub const BPF_SNAPSHOT_MAX: usize = 256;
/// Work bound for the iteration itself. Past this many items the scan stops and
/// reports a lower bound on what it omitted instead of walking an arbitrary
/// kernel-supplied list.
const BPF_SCAN_MAX: usize = 4 * BPF_SNAPSHOT_MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProgram {
    pub id: u32,
    /// Kernel program names are capped at 16 bytes by the kernel; `None` means
    /// the kernel did not expose one. Identity is always the id, never the name.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedLink {
    pub id: u32,
    /// The link's parent program. Retained so reconciliation can distinguish a
    /// stable link id that was rebound to a different program from an unchanged
    /// identity.
    pub prog_id: u32,
}

/// The kernel-exposed shape of a map. Contents are never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapShape {
    /// `None` means the kernel did not expose a map type this Aya version can
    /// name; it is never coerced to a benign zero.
    pub map_type: Option<u32>,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedMap {
    pub id: u32,
    pub name: Option<String>,
    pub shape: MapShape,
}

/// Kernel ids captured from THIS agent's loaded map handles, before any map is
/// moved into a typed reader. This is the attribution evidence the name/shape
/// inventory cannot provide: an id read back from our own map fd is a fact
/// about our object, not a guess from a kernel-wide name match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapIdentitySnapshot {
    pub maps: Vec<ObservedMap>,
    /// Every map in the loaded object was read and answered
    /// `BPF_OBJ_GET_INFO_BY_FD`. False means identity is UNPROVEN, never clean.
    pub complete: bool,
}

/// Borrow the `MapData` behind any Aya map enum variant. Aya does not expose a
/// generic accessor on `Map`; the variants all wrap the same descriptor-bearing
/// type, so this match is only about reaching it without cloning a map.
fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(m)
        | Map::BloomFilter(m)
        | Map::CpuMap(m)
        | Map::DevMap(m)
        | Map::DevMapHash(m)
        | Map::HashMap(m)
        | Map::LpmTrie(m)
        | Map::LruHashMap(m)
        | Map::PerCpuArray(m)
        | Map::PerCpuHashMap(m)
        | Map::PerCpuLruHashMap(m)
        | Map::PerfEventArray(m)
        | Map::ProgramArray(m)
        | Map::Queue(m)
        | Map::RingBuf(m)
        | Map::SockHash(m)
        | Map::SockMap(m)
        | Map::Stack(m)
        | Map::StackTraceMap(m)
        | Map::Unsupported(m)
        | Map::XskMap(m) => m,
    }
}

/// Read the kernel id and shape of every map still owned by `ebpf`. Metadata
/// only; no map contents are read and no map is mutated. Called before the
/// first `take_map`, when the loaded object still owns all of its descriptors.
/// Linux truncates BPF object names in `bpf_map_info.name` to
/// `BPF_OBJ_NAME_LEN - 1` (15 bytes) because the 16-byte kernel buffer is
/// NUL-terminated. Normalizing ELF manifest and captured map names to the same
/// 15-byte boundary eliminates false drift on 16+ byte ELF map names such as
/// `net_volume_stats` (which the kernel reports as `net_volume_stat`).
const BPF_OBJ_NAME_MAX_LEN: usize = 15;

fn kernel_bpf_obj_name(name: &str) -> String {
    if name.len() <= BPF_OBJ_NAME_MAX_LEN {
        return name.to_string();
    }
    let mut end = BPF_OBJ_NAME_MAX_LEN;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}

fn capture_map_identity(ebpf: &Ebpf) -> MapIdentitySnapshot {
    let mut out = MapIdentitySnapshot {
        maps: Vec::with_capacity(ebpf.maps().count()),
        complete: true,
    };
    for (name, map) in ebpf.maps() {
        match map_data(map).info() {
            Ok(info) => out.maps.push(ObservedMap {
                id: info.id(),
                name: Some(kernel_bpf_obj_name(name)),
                shape: MapShape {
                    map_type: info.map_type().ok().map(|kind| kind as u32),
                    key_size: info.key_size(),
                    value_size: info.value_size(),
                    max_entries: info.max_entries(),
                    flags: info.map_flags(),
                },
            }),
            Err(e) => {
                out.complete = false;
                log::warn!(
                    "bpf identity: could not read the kernel id of map {name} ({e}); map \
                     ownership will be reported as UNPROVEN, not MATCHED"
                );
            }
        }
    }
    out
}

/// A bounded view of `BPF_PROG_GET_NEXT_ID` / `BPF_LINK_GET_NEXT_ID` and
/// `BPF_MAP_GET_NEXT_ID`. Used for BOTH the expected inventory and a later live
/// observation, so both sides go through exactly the same reduction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BpfSnapshot {
    pub programs: Vec<ObservedProgram>,
    pub links: Vec<ObservedLink>,
    pub maps: Vec<ObservedMap>,
    /// Lower bound on retained entries omitted because the bound was reached.
    /// Non-zero means this snapshot is NOT a complete inventory.
    pub programs_omitted_at_least: u64,
    pub links_omitted_at_least: u64,
    pub maps_omitted_at_least: u64,
    /// Aya yields a single error item when iteration cannot be performed (for
    /// example, without privilege). That is `UNAVAILABLE`, never an empty clean
    /// inventory.
    pub program_iteration_failed: bool,
    pub link_iteration_failed: bool,
    pub map_iteration_failed: bool,
    /// The expected map manifest could not be parsed from the embedded object.
    /// This is a local definition failure, not a kernel read failure.
    pub map_definition_failed: bool,
    /// RASA-087: Cgroup BPF links whose `cgroup_id` collapsed to 0 (detached
    /// after cgroup rmdir / container death while the link fd stayed open).
    pub detached_cgroup_links: Vec<u32>,
    /// IDs captured from this agent's own loaded map handles. Used only on the
    /// expected side; an observed snapshot leaves this default/incomplete.
    pub map_identity: MapIdentitySnapshot,
}

impl BpfSnapshot {
    fn programs_complete(&self) -> bool {
        !self.program_iteration_failed && self.programs_omitted_at_least == 0
    }

    fn links_complete(&self) -> bool {
        !self.link_iteration_failed && self.links_omitted_at_least == 0
    }

    fn maps_complete(&self) -> bool {
        !self.map_iteration_failed && !self.map_definition_failed && self.maps_omitted_at_least == 0
    }
}

/// The seam the reconciliation is tested against. The real implementation reads
/// the kernel; tests supply a fixed snapshot so drift and unreadability can be
/// exercised without loading BPF.
pub trait BpfInspection {
    fn snapshot(&self) -> BpfSnapshot;
}

pub struct KernelBpfInspection;

impl BpfInspection for KernelBpfInspection {
    fn snapshot(&self) -> BpfSnapshot {
        let mut out = BpfSnapshot::default();
        let mut seen_programs = BTreeSet::new();

        // `loaded_programs()` is a stable aya API. An Err item means the kernel
        // refused the walk; stop and say so instead of presenting the entries
        // collected so far as if they were the whole answer.
        for (index, item) in aya::programs::loaded_programs().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.programs_omitted_at_least = out.programs_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_programs.insert(info.id()) {
                        continue;
                    }
                    if out.programs.len() < BPF_SNAPSHOT_MAX {
                        out.programs.push(ObservedProgram {
                            id: info.id(),
                            name: info.name_as_str().map(str::to_owned),
                        });
                    } else {
                        out.programs_omitted_at_least =
                            out.programs_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.program_iteration_failed = true;
                    break;
                }
            }
        }

        let mut seen_links = BTreeSet::new();
        // `BPF_LINK_TYPE_CGROUP` from linux/bpf.h (`enum bpf_link_type`).
        const BPF_LINK_TYPE_CGROUP: u32 = 3;
        // `loaded_links()` is public but `#[doc(hidden)]` in aya 0.13 (upstream
        // issue 645). It is the only in-tree way to enumerate links; if a later
        // aya removes it, the link dimension degrades to UNAVAILABLE at compile
        // time rather than silently reporting a clean inventory.
        for (index, item) in aya::programs::loaded_links().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.links_omitted_at_least = out.links_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_links.insert(info.id) {
                        continue;
                    }
                    if out.links.len() < BPF_SNAPSHOT_MAX {
                        out.links.push(ObservedLink {
                            id: info.id,
                            prog_id: info.prog_id,
                        });
                        // RASA-087: When an attached cgroup directory is removed,
                        // the kernel orphans the bpf_link with `cgroup_id == 0`
                        // even though `link_id` & `prog_id` keep enumerating.
                        if info.type_ == BPF_LINK_TYPE_CGROUP
                            && unsafe { info.__bindgen_anon_1.cgroup.cgroup_id } == 0
                        {
                            out.detached_cgroup_links.push(info.id);
                        }
                    } else {
                        out.links_omitted_at_least = out.links_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.link_iteration_failed = true;
                    break;
                }
            }
        }

        // `loaded_maps()` is stable public Aya API and uses BPF_MAP_GET_NEXT_ID,
        // BPF_MAP_GET_FD_BY_ID and BPF_OBJ_GET_INFO_BY_FD. It exposes metadata
        // only; no map contents are read. The kernel does not expose a reliable
        // owning-process field for maps, so ownership remains a documented
        // limitation rather than an inferred fact.
        let mut seen_maps = BTreeSet::new();
        for (index, item) in loaded_maps().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.maps_omitted_at_least = out.maps_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_maps.insert(info.id()) {
                        continue;
                    }
                    if out.maps.len() < BPF_SNAPSHOT_MAX {
                        out.maps.push(ObservedMap {
                            id: info.id(),
                            name: info.name_as_str().map(str::to_owned),
                            shape: MapShape {
                                map_type: info.map_type().ok().map(|kind| kind as u32),
                                key_size: info.key_size(),
                                value_size: info.value_size(),
                                max_entries: info.max_entries(),
                                flags: info.map_flags(),
                            },
                        });
                    } else {
                        out.maps_omitted_at_least = out.maps_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.map_iteration_failed = true;
                    break;
                }
            }
        }
        out
    }
}

/// Scope a raw snapshot to this agent. Programs are identified by the kernel's
/// `warden_` name prefix because that is the only handle that survives a
/// process restart and id change; links are then scoped to those program ids,
/// never to every link on the host. Maps cannot be scoped by owner because the
/// kernel exposes no reliable ownership field: the bounded raw set is carried
/// through and the reducer applies an explicit name/shape policy.
fn warden_scoped(raw: &BpfSnapshot) -> BpfSnapshot {
    let mut out = BpfSnapshot {
        programs: raw
            .programs
            .iter()
            .filter(|p| {
                p.name
                    .as_deref()
                    // WRD-21: Kernel truncates BPF prog names to 15 bytes (BPF_OBJ_NAME_LEN - 1),
                    // so `handle_io_uring_create` is reported by the kernel as `handle_io_uring`.
                    .is_some_and(|name| {
                        name.starts_with("warden_")
                            || name == "handle_io_uring_create"
                            || name == "handle_io_uring"
                    })
            })
            .cloned()
            .collect(),
        links: Vec::new(),
        maps: raw.maps.clone(),
        map_identity: raw.map_identity.clone(),
        ..BpfSnapshot::default()
    };
    let our_ids: BTreeSet<u32> = out.programs.iter().map(|p| p.id).collect();
    out.links.extend(
        raw.links
            .iter()
            .filter(|l| our_ids.contains(&l.prog_id))
            .cloned(),
    );
    let our_link_ids: BTreeSet<u32> = out.links.iter().map(|l| l.id).collect();
    out.detached_cgroup_links.extend(
        raw.detached_cgroup_links
            .iter()
            .filter(|id| our_link_ids.contains(id))
            .copied(),
    );
    // Carry the limits through: scoping removes entries, so an incomplete walk
    // remains incomplete even if everything retained happens to be ours.
    out.programs_omitted_at_least = raw.programs_omitted_at_least;
    out.links_omitted_at_least = raw.links_omitted_at_least;
    out.maps_omitted_at_least = raw.maps_omitted_at_least;
    out.program_iteration_failed = raw.program_iteration_failed;
    out.link_iteration_failed = raw.link_iteration_failed;
    out.map_iteration_failed = raw.map_iteration_failed;
    out.map_definition_failed = raw.map_definition_failed;
    out
}

/// Expected map shapes come from the embedded object, not from whatever the
/// kernel happened to show after attach. The manifest is the inventory
/// compatibility check; it deliberately carries synthetic ordinals, and those
/// ordinals are NEVER compared to kernel map ids. Attribution lives in
/// [`MapIdentitySnapshot`], captured from the agent's own map fds.
fn expected_map_shapes(ring_bytes_override: Option<u32>) -> (BTreeMap<String, MapShape>, bool) {
    let Ok(obj) = aya_obj::Object::parse(WARDEN_OBJ) else {
        return (BTreeMap::new(), true);
    };
    let maps = obj
        .maps
        .iter()
        .map(|(name, map)| {
            let kname = kernel_bpf_obj_name(name);
            let max_entries = if kname == "events" {
                ring_bytes_override.unwrap_or_else(|| map.max_entries())
            } else {
                map.max_entries()
            };
            (
                kname,
                MapShape {
                    map_type: Some(map.map_type()),
                    key_size: map.key_size(),
                    value_size: map.value_size(),
                    max_entries,
                    flags: map.map_flags(),
                },
            )
        })
        .collect();
    (maps, false)
}

fn capture_expected_bpf(
    map_identity: MapIdentitySnapshot,
    ring_bytes_override: Option<u32>,
) -> BpfSnapshot {
    let mut out = warden_scoped(&KernelBpfInspection.snapshot());
    let (shapes, failed) = expected_map_shapes(ring_bytes_override);
    out.maps = shapes
        .into_iter()
        .enumerate()
        .map(|(index, (name, shape))| ObservedMap {
            id: index as u32 + 1,
            name: Some(name),
            shape,
        })
        .collect();
    // The object manifest is authoritative for map shapes; the live kernel walk
    // belongs only to the observed side.
    out.maps_omitted_at_least = 0;
    out.map_iteration_failed = false;
    out.map_definition_failed = failed;
    out.map_identity = map_identity;
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfReconciliationVerdict {
    Matched,
    Drift,
    Unknown,
    Incomplete,
    Unavailable,
}

impl BpfReconciliationVerdict {
    pub fn word(self) -> &'static str {
        match self {
            Self::Matched => "MATCHED",
            Self::Drift => "DRIFT",
            Self::Unknown => "UNKNOWN",
            Self::Incomplete => "INCOMPLETE",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    /// Conservative ordering: a measured difference outranks an inability to
    /// see, and an inability to see outranks a truncated but readable sample.
    /// None of them can be reduced to `Matched`.
    fn worse(self, other: Self) -> Self {
        fn rank(v: BpfReconciliationVerdict) -> u8 {
            match v {
                BpfReconciliationVerdict::Matched => 0,
                BpfReconciliationVerdict::Unknown => 1,
                BpfReconciliationVerdict::Incomplete => 2,
                BpfReconciliationVerdict::Unavailable => 3,
                BpfReconciliationVerdict::Drift => 4,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkProgramDrift {
    pub link_id: u32,
    pub expected_prog_id: u32,
    pub observed_prog_id: u32,
}

/// One expected map id that is missing, or that now points at a different
/// name/shape. The id is the identity; a recycled name is not the same map and
/// a same-named map with a different id is not ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapIdentityDrift {
    pub id: u32,
    pub expected_name: String,
    pub observed_name: Option<String>,
    pub shape_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationReport {
    /// Worst of all dimensions. A measured drift outranks an unreadable
    /// dimension: a fact we have must not hide behind a fact we lack.
    pub verdict: BpfReconciliationVerdict,
    pub programs_verdict: BpfReconciliationVerdict,
    pub links_verdict: BpfReconciliationVerdict,
    pub link_identity_verdict: BpfReconciliationVerdict,
    pub maps_verdict: BpfReconciliationVerdict,
    /// Whether the ids of our own loaded maps were captured from their fds.
    /// This is separate from the name/shape inventory: `maps_verdict` can be
    /// MATCHED while identity is UNPROVEN, and the overall verdict may not.
    pub map_identity_verdict: BpfReconciliationVerdict,
    /// True when no complete fd-derived identity exists, so the report is not
    /// proof of map ownership even if names and shapes line up.
    pub map_ownership_limited: bool,
    pub map_identity_drifts: Vec<MapIdentityDrift>,
    pub expected_programs: usize,
    pub observed_programs: usize,
    /// Ids captured at attach that are no longer visible. Identity is the id,
    /// never the name, so a recycled name cannot be treated as the same hook.
    pub missing_programs: Vec<u32>,
    pub unexpected_programs: Vec<u32>,
    pub expected_links: usize,
    pub observed_links: usize,
    pub missing_links: Vec<u32>,
    pub unexpected_links: Vec<u32>,
    /// A link id that is still present but points at a different program.
    pub link_program_drifts: Vec<LinkProgramDrift>,
    /// Link ids observed with contradictory parent program ids.
    pub duplicate_link_ids: Vec<u32>,
    pub missing_maps: Vec<String>,
    /// Only WARDEN-shaped names are reported here; unrelated host maps are not
    /// claimed as WARDEN-owned.
    pub unexpected_maps: Vec<String>,
    pub map_shape_mismatches: Vec<String>,
    pub duplicate_map_ids: Vec<u32>,
    /// RASA-087: Cgroup links owned by Warden whose `cgroup_id == 0` (detached).
    pub detached_cgroup_links: Vec<u32>,
}

impl ReconciliationReport {
    /// Claims for all four independently measured dimensions. An unreadable or
    /// truncated inventory can never be a verified clean coverage claim.
    pub fn claims(&self) -> [crate::telemetry::CoverageClaim; 5] {
        use crate::telemetry::CoverageClaim;
        let claim = |name: &'static str, verdict: BpfReconciliationVerdict| match verdict {
            BpfReconciliationVerdict::Drift => CoverageClaim::required_verified(name, true),
            BpfReconciliationVerdict::Matched => CoverageClaim::required_verified(name, false),
            BpfReconciliationVerdict::Unknown
            | BpfReconciliationVerdict::Incomplete
            | BpfReconciliationVerdict::Unavailable => CoverageClaim::required_unknown(name),
        };
        [
            claim("bpf_program_inventory", self.programs_verdict),
            claim("bpf_link_inventory", self.links_verdict),
            claim("bpf_link_identity", self.link_identity_verdict),
            claim("bpf_map_inventory", self.maps_verdict),
            claim("bpf_map_identity", self.map_identity_verdict),
        ]
    }

    /// Bounded, secret-free journal sentence. Only ids, names from the embedded
    /// object and counts are printed: an unexpected program's name belongs to
    /// another process and is not ours to copy into the log.
    pub fn summary(&self) -> String {
        format!(
            "bpf inventory: programs {} ({} expected, {} observed, {} missing, {} unexpected); \
             links {} ({} expected, {} observed, {} missing, {} unexpected, {} reassigned, \
             {} inconsistent ids); maps {} ({} missing, {} unexpected, {} shape mismatches, \
             {} inconsistent ids); map identity {} ({} drift); ownership {}; \
             read-only, no automatic repair",
            self.programs_verdict.word(),
            self.expected_programs,
            self.observed_programs,
            self.missing_programs.len(),
            self.unexpected_programs.len(),
            self.links_verdict.word(),
            self.expected_links,
            self.observed_links,
            self.missing_links.len(),
            self.unexpected_links.len(),
            self.link_program_drifts.len(),
            self.duplicate_link_ids.len(),
            self.maps_verdict.word(),
            self.missing_maps.len(),
            self.unexpected_maps.len(),
            self.map_shape_mismatches.len(),
            self.duplicate_map_ids.len(),
            self.map_identity_verdict.word(),
            self.map_identity_drifts.len(),
            if self.map_ownership_limited {
                "LIMITED (no fd-derived identity)"
            } else {
                "fd-attributed"
            },
        )
    }
}

/// Pure reduction: no kernel access, no mutation, no repair. Both sides are
/// scoped snapshots so unrelated BPF activity on the host cannot manufacture a
/// false drift. Missing ids are only inferred when BOTH walks were complete;
/// an unexpected id we actually saw is still reported, but a truncated walk
/// can never produce a `Matched` verdict.
pub fn reconcile_bpf(expected: &BpfSnapshot, raw_observed: &BpfSnapshot) -> ReconciliationReport {
    let observed = warden_scoped(raw_observed);
    let expected_program_ids: BTreeSet<u32> = expected.programs.iter().map(|p| p.id).collect();
    let observed_program_ids: BTreeSet<u32> = observed.programs.iter().map(|p| p.id).collect();

    let both_program_walks_complete = expected.programs_complete() && observed.programs_complete();
    let unexpected_programs: Vec<u32> = if expected.programs_complete() {
        observed
            .programs
            .iter()
            .filter(|p| !expected_program_ids.contains(&p.id))
            .map(|p| p.id)
            .collect()
    } else {
        Vec::new()
    };
    let missing_programs: Vec<u32> = if both_program_walks_complete {
        expected_program_ids
            .difference(&observed_program_ids)
            .copied()
            .collect()
    } else {
        Vec::new()
    };
    let programs_verdict = if !missing_programs.is_empty() || !unexpected_programs.is_empty() {
        BpfReconciliationVerdict::Drift
    } else if expected.program_iteration_failed || observed.program_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !both_program_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };

    // ── Link identity: id AND parent program id ──────────────────────────────
    let mut expected_link_prog: BTreeMap<u32, u32> = BTreeMap::new();
    let mut expected_link_duplicates = BTreeSet::new();
    for link in &expected.links {
        if let Some(previous) = expected_link_prog.insert(link.id, link.prog_id) {
            if previous != link.prog_id {
                expected_link_duplicates.insert(link.id);
            }
        }
    }
    let mut observed_link_prog: BTreeMap<u32, u32> = BTreeMap::new();
    let mut observed_link_duplicates = BTreeSet::new();
    for link in &observed.links {
        if let Some(previous) = observed_link_prog.insert(link.id, link.prog_id) {
            if previous != link.prog_id {
                observed_link_duplicates.insert(link.id);
            }
        }
    }
    let duplicate_link_ids: Vec<u32> = expected_link_duplicates
        .iter()
        .chain(observed_link_duplicates.iter())
        .copied()
        .collect();

    let link_program_drifts: Vec<LinkProgramDrift> = expected_link_prog
        .iter()
        .filter_map(|(id, expected_prog_id)| {
            observed_link_prog.get(id).and_then(|observed_prog_id| {
                (observed_prog_id != expected_prog_id).then_some(LinkProgramDrift {
                    link_id: *id,
                    expected_prog_id: *expected_prog_id,
                    observed_prog_id: *observed_prog_id,
                })
            })
        })
        .collect();

    let expected_link_ids: BTreeSet<u32> = expected.links.iter().map(|l| l.id).collect();
    let observed_link_ids: BTreeSet<u32> = observed.links.iter().map(|l| l.id).collect();
    let in_scope_links: BTreeSet<u32> = expected_program_ids
        .iter()
        .chain(observed_program_ids.iter())
        .copied()
        .collect();
    let both_link_walks_complete = expected.links_complete() && observed.links_complete();
    let unexpected_links: Vec<u32> = if expected.links_complete() {
        observed
            .links
            .iter()
            .filter(|l| in_scope_links.contains(&l.prog_id))
            .filter(|l| !expected_link_ids.contains(&l.id))
            .map(|l| l.id)
            .collect()
    } else {
        Vec::new()
    };
    let missing_links: Vec<u32> = if both_link_walks_complete {
        expected_link_ids
            .difference(&observed_link_ids)
            .copied()
            .collect()
    } else {
        Vec::new()
    };
    let links_verdict = if !missing_links.is_empty()
        || !unexpected_links.is_empty()
        || !link_program_drifts.is_empty()
        || !observed_link_duplicates.is_empty()
        || !observed.detached_cgroup_links.is_empty()
    {
        BpfReconciliationVerdict::Drift
    } else if expected.link_iteration_failed || observed.link_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !both_link_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };
    // Identity has its own claim so a link that stayed present but was rebound
    // to another program cannot hide behind equal link-id sets.
    let link_identity_verdict =
        if !link_program_drifts.is_empty() || !observed_link_duplicates.is_empty() {
            BpfReconciliationVerdict::Drift
        } else if !expected_link_duplicates.is_empty() {
            BpfReconciliationVerdict::Unknown
        } else if expected.link_iteration_failed || observed.link_iteration_failed {
            BpfReconciliationVerdict::Unavailable
        } else if !both_link_walks_complete {
            BpfReconciliationVerdict::Incomplete
        } else {
            BpfReconciliationVerdict::Matched
        };

    // ── Map inventory: object manifest vs metadata-only kernel walk ──────────
    let expected_maps: BTreeMap<&str, &MapShape> = expected
        .maps
        .iter()
        .filter_map(|m| m.name.as_deref().map(|name| (name, &m.shape)))
        .collect();
    let observed_maps_by_name: BTreeMap<&str, Vec<&ObservedMap>> = {
        let mut grouped: BTreeMap<&str, Vec<&ObservedMap>> = BTreeMap::new();
        for map in &observed.maps {
            if let Some(name) = map.name.as_deref() {
                grouped.entry(name).or_default().push(map);
            }
        }
        grouped
    };
    let both_map_walks_complete = expected.maps_complete() && observed.maps_complete();
    let missing_maps: Vec<String> = if both_map_walks_complete {
        expected_maps
            .keys()
            .filter(|name| !observed_maps_by_name.contains_key(**name))
            .map(|name| name.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let mut map_shape_mismatches: Vec<String> = Vec::new();
    for (name, shape) in &expected_maps {
        if let Some(found) = observed_maps_by_name.get(*name) {
            if found.iter().any(|m| &m.shape != *shape) {
                map_shape_mismatches.push((*name).to_string());
            }
        }
    }
    // Only names that are either in our object manifest or explicitly marked
    // WARDEN-shaped are reported. An unrelated host map with a different name is
    // not claimed as ours merely because the kernel enumerated it.
    let mut unexpected_maps: Vec<String> = observed_maps_by_name
        .keys()
        .filter(|name| name.starts_with("warden_") && !expected_maps.contains_key(**name))
        .map(|name| name.to_string())
        .collect();
    for (name, found) in &observed_maps_by_name {
        if expected_maps.contains_key(*name) && found.len() > 1 {
            unexpected_maps.push((*name).to_string());
        }
    }
    unexpected_maps.sort();
    unexpected_maps.dedup();

    let mut seen_map_ids: BTreeSet<u32> = BTreeSet::new();
    let mut duplicate_map_id_set: BTreeSet<u32> = BTreeSet::new();
    for map in &observed.maps {
        if !seen_map_ids.insert(map.id) {
            duplicate_map_id_set.insert(map.id);
        }
    }
    let duplicate_map_ids: Vec<u32> = duplicate_map_id_set.into_iter().collect();

    let maps_verdict = if !missing_maps.is_empty()
        || !unexpected_maps.is_empty()
        || !map_shape_mismatches.is_empty()
        || !duplicate_map_ids.is_empty()
    {
        BpfReconciliationVerdict::Drift
    } else if expected.map_definition_failed
        || observed.map_definition_failed
        || expected.map_iteration_failed
        || observed.map_iteration_failed
    {
        BpfReconciliationVerdict::Unavailable
    } else if !both_map_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };

    // ── Map identity: ids captured from our own map fds vs the kernel ────────
    //
    // The inventory above is a name/shape compatibility check: it can be clean
    // while the map under a name belongs to someone else. Identity is stricter.
    // Every expected id came from a descriptor this agent created, so an id that
    // is gone, renamed, reshaped or ambiguous is measured drift; an identity
    // that was never captured is UNKNOWN, never silently MATCHED.
    let identity_manifest_names: BTreeSet<&str> = expected_maps.keys().copied().collect();
    let identity_captured_names: BTreeSet<&str> = expected
        .map_identity
        .maps
        .iter()
        .filter_map(|m| m.name.as_deref())
        .collect();
    let mut identity_ids = BTreeSet::new();
    let identity_ids_unique = expected
        .map_identity
        .maps
        .iter()
        .all(|m| identity_ids.insert(m.id));
    let identity_captured = expected.map_identity.complete
        && !expected.map_definition_failed
        && identity_ids_unique
        && identity_manifest_names == identity_captured_names;

    let observed_maps_by_id: BTreeMap<u32, Vec<&ObservedMap>> = {
        let mut grouped: BTreeMap<u32, Vec<&ObservedMap>> = BTreeMap::new();
        for map in &observed.maps {
            grouped.entry(map.id).or_default().push(map);
        }
        grouped
    };
    let observed_maps_complete = observed.maps_complete();
    let mut map_identity_drifts: Vec<MapIdentityDrift> = Vec::new();
    if identity_captured {
        for expected_map in &expected.map_identity.maps {
            let expected_name = expected_map
                .name
                .clone()
                .expect("identity_captured requires a name for every map"); // ALLOW-EXPECT: validated by identity_captured()
            match observed_maps_by_id.get(&expected_map.id) {
                Some(found) if found.len() == 1 => {
                    let actual = found[0];
                    let same_name = actual.name.as_deref() == Some(expected_name.as_str());
                    let same_shape = actual.shape == expected_map.shape;
                    if !same_name || !same_shape {
                        map_identity_drifts.push(MapIdentityDrift {
                            id: expected_map.id,
                            expected_name,
                            observed_name: actual.name.clone(),
                            shape_changed: !same_shape,
                        });
                    }
                }
                Some(found) => {
                    // Contradictory kernel answers for one id: identity is not
                    // provable, and the duplication is itself a measured fact.
                    map_identity_drifts.push(MapIdentityDrift {
                        id: expected_map.id,
                        expected_name,
                        observed_name: found.first().and_then(|m| m.name.clone()),
                        shape_changed: found.iter().any(|m| m.shape != expected_map.shape),
                    });
                }
                None if observed_maps_complete => {
                    map_identity_drifts.push(MapIdentityDrift {
                        id: expected_map.id,
                        expected_name,
                        observed_name: None,
                        shape_changed: false,
                    });
                }
                // A truncated/failed walk cannot prove absence.
                None => {}
            }
        }
    }
    let map_identity_verdict = if !identity_captured {
        BpfReconciliationVerdict::Unknown
    } else if !map_identity_drifts.is_empty() {
        BpfReconciliationVerdict::Drift
    } else if observed.map_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !observed_maps_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };
    let map_ownership_limited = !identity_captured;

    let verdict = programs_verdict
        .worse(links_verdict)
        .worse(link_identity_verdict)
        .worse(maps_verdict)
        .worse(map_identity_verdict);

    ReconciliationReport {
        verdict,
        programs_verdict,
        links_verdict,
        link_identity_verdict,
        maps_verdict,
        map_identity_verdict,
        map_ownership_limited,
        map_identity_drifts,
        expected_programs: expected_program_ids.len(),
        observed_programs: observed_program_ids.len(),
        missing_programs,
        unexpected_programs,
        expected_links: expected_link_ids.len(),
        observed_links: observed_link_ids.len(),
        missing_links,
        unexpected_links,
        link_program_drifts,
        duplicate_link_ids,
        missing_maps,
        unexpected_maps,
        map_shape_mismatches,
        duplicate_map_ids,
        detached_cgroup_links: observed.detached_cgroup_links,
    }
}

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
    /// Load the object, load+attach the sensor programs, and take ownership of
    /// the maps. Requires CAP_BPF+CAP_PERFMON for the BPF side, and — because
    /// the sensors are perf events, not only BPF programs — CAP_SYS_ADMIN unless
    /// `kernel.perf_event_paranoid` is 1 or lower: see [`PerfGate`], which is
    /// checked before anything is loaded so the refusal names itself instead of
    /// surfacing as `Permission denied (os error 13)` after the object is in the
    /// kernel. (`CAP_SYS_PTRACE` is used by the responder, not here.)
    ///
    /// `ring_bytes` is the capacity policy asked for (`[runtime].ring_size_kib`);
    /// it is applied at map *creation*, which is the only moment a ring's size is
    /// still a decision. Passing the default re-states the 4 MiB baked into
    /// `bpf/warden.bpf.c`; an operator who never edits the new key still gets a
    /// ring large enough for the attach-window burst measured on rc.3.
    #[allow(dead_code)]
    pub fn attach(ring_bytes: u32, egress: Option<(&Path, bool)>) -> anyhow::Result<Self> {
        Self::attach_v3(ring_bytes, egress.map(|(p, arm)| (p, &[][..], arm)), None)
    }

    #[allow(dead_code)]
    pub fn attach_multi(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
    ) -> anyhow::Result<Self> {
        Self::attach_v3(ring_bytes, egress, None)
    }

    pub fn attach_v3(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
        wire_tap_cgroups: Option<&[PathBuf]>,
    ) -> anyhow::Result<Self> {
        Self::attach_v4(ring_bytes, egress, wire_tap_cgroups, None)
    }

    pub fn attach_v4(
        ring_bytes: u32,
        egress: Option<(&Path, &[PathBuf], bool)>,
        wire_tap_cgroups: Option<&[PathBuf]>,
        xdp: Option<(&[String], XdpAttachModePref, bool)>,
    ) -> anyhow::Result<Self> {
        let gate = PerfGate::read();
        if gate.refuses_tracepoints() {
            return Err(anyhow::anyhow!(gate.explain()));
        }

        let mut ebpf = EbpfLoader::new()
            .set_max_entries("events", ring_bytes)
            .load(WARDEN_OBJ)?;

        // RASA-091: Keep event emit gates (`CFG_*_EMIT`), enforcement arm gates
        // (`CFG_ENFORCE_ARM`, `CFG_EGRESS_ARM`, `CFG_EGRESS_PKT_ARM`), and
        // `CFG_NET_VOLUME_EMIT` muted (`0`, kernel-default) during `attach_v4` so
        // telemetry never floods an undrained ring buffer while userspace resolves
        // policy maps, guarded inodes, and protected PIDs. Only `CFG_AGENT_TGID`
        // is published before program attach.
        {
            let cfg_map = ebpf
                .map_mut("runtime_cfg")
                .ok_or_else(|| anyhow::anyhow!("map runtime_cfg missing"))?;
            let mut runtime_cfg_seed: Array<&mut MapData, u32> = Array::try_from(cfg_map)?;
            // Publish Warden's own tgid ONLY when running in the kernel init PID
            // namespace (`PROC_PID_INIT_INO = 0xEFFFFFFC = 4026531836`). Inside a
            // non-init PID namespace, `std::process::id()` differs from the kernel's
            // global `bpf_get_current_pid_tgid() >> 32` and could collide with an
            // unrelated host process, so leave slot 0 (filter disabled, zero blind spot).
            const PROC_PID_INIT_NS: &str = "pid:[4026531836]";
            let in_init_pid_ns = std::fs::read_link("/proc/self/ns/pid")
                .ok()
                .and_then(|p| p.to_str().map(|s| s == PROC_PID_INIT_NS))
                .unwrap_or(false);
            if in_init_pid_ns {
                let _ = runtime_cfg_seed.set(CFG_AGENT_TGID, std::process::id(), 0);
            }
        }

        // Load kernel BTF once (best-effort) so hot hooks prefer zero-overhead fentry
        // trampolines on Linux 5.10+ and transparently fall back to kprobes otherwise.
        let kernel_btf = Btf::from_sys_fs().ok();

        // 1. exec tripwire — tracepoint sched:sched_process_exec.
        {
            let prog: &mut TracePoint = ebpf
                .program_mut("warden_on_exec")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_exec missing from object"))?
                .try_into()?;
            prog.load()?;
            prog.attach("sched", "sched_process_exec")?;
        }

        // 1b. real-time process lifecycle (fork & exit) + in-memory RWX guards (best-effort).
        let mut optional_hook_warnings: Vec<String> = Vec::new();
        if let Err(e) = Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_fork_fentry",
            "warden_on_fork",
            "wake_up_new_task",
            kernel_btf.as_ref(),
        ) {
            let msg = format!("optional hook wake_up_new_task unavailable: {e}");
            log::warn!("{msg}");
            optional_hook_warnings.push(msg);
        }
        let mut on_exit_attached = false;
        match ebpf.program_mut("warden_on_exit") {
            Some(raw_p) => match <&mut TracePoint>::try_from(raw_p) {
                Ok(prog) => match prog
                    .load()
                    .and_then(|_| prog.attach("sched", "sched_process_exit"))
                {
                    Ok(_) => on_exit_attached = true,
                    Err(e) => {
                        let msg = format!(
                            "optional hook tp/sched/sched_process_exit unavailable ({e}); userspace periodic stash reaper enabled (WRD-22)"
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                },
                Err(e) => {
                    let msg = format!("optional hook warden_on_exit type mismatch: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            },
            None => {
                let msg = "optional hook warden_on_exit missing from BPF object".to_string();
                log::warn!("{msg}");
                optional_hook_warnings.push(msg);
            }
        }
        if let Err(e) = Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_mprotect_fentry",
            "warden_on_mprotect",
            "security_file_mprotect",
            kernel_btf.as_ref(),
        ) {
            let msg = format!("optional hook security_file_mprotect unavailable: {e}");
            log::warn!("{msg}");
            optional_hook_warnings.push(msg);
        }
        match ebpf.program_mut("warden_on_mmap") {
            Some(raw_p) => match <&mut KProbe>::try_from(raw_p) {
                Ok(prog) => {
                    if let Err(e) = prog
                        .load()
                        .and_then(|_| prog.attach("security_mmap_file", 0))
                    {
                        let msg =
                            format!("optional hook kprobe/security_mmap_file unavailable: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                Err(e) => {
                    let msg = format!("optional hook warden_on_mmap type mismatch: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            },
            None => {
                let msg = "optional hook warden_on_mmap missing from BPF object".to_string();
                log::warn!("{msg}");
                optional_hook_warnings.push(msg);
            }
        }

        // 2. takedown tripwire — fentry (fallback kprobe) on security_task_kill.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_task_kill_fentry",
            "warden_on_task_kill",
            "security_task_kill",
            kernel_btf.as_ref(),
        )?;

        // 3. inspect/inject tripwire — fentry (fallback kprobe) on security_ptrace_access_check.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_ptrace_fentry",
            "warden_on_ptrace",
            "security_ptrace_access_check",
            kernel_btf.as_ref(),
        )?;

        // 4. egress tripwire — fentry (fallback kprobe) on security_socket_connect (C2 dial-out).
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_connect_fentry",
            "warden_on_connect",
            "security_socket_connect",
            kernel_btf.as_ref(),
        )?;

        // 4b/4c. Internal-function network probes. These are OPTIONAL
        // enrichment: `__inet_stream_connect` and `inet_accept` are not stable
        // LSM hooks, and a kernel that inlines or hides them must not take down
        // Process/Credential coverage. Each of the four program halves records
        // its own attachment state; a missing half invalidates only the pair it
        // belongs to, and the degraded claim is surfaced by `network_hooks`.
        let mut network_hooks = NetworkHookCoverage::default();
        for (prog_name, target, slot) in [
            (
                "warden_on_connect_start",
                "__inet_stream_connect",
                "connect_start",
            ),
            (
                "warden_on_connect_result",
                "__inet_stream_connect",
                "connect_result",
            ),
            ("warden_on_accept_start", "inet_accept", "accept_start"),
            ("warden_on_flow", "inet_accept", "accept_flow"),
        ] {
            network_hooks.set(slot, LsmHookState::Attaching);
            match Self::attach_one_kprobe(&mut ebpf, prog_name, target) {
                Ok(()) => network_hooks.set(slot, LsmHookState::Attached),
                Err(e) => {
                    network_hooks.set(slot, LsmHookState::Failed);
                    log::warn!(
                        "network: optional probe {prog_name} on {target} could not attach ({e}); \
                         network coverage is degraded, core sensors keep running"
                    );
                }
            }
        }
        if !network_hooks.connect_pair_complete() || !network_hooks.accept_pair_complete() {
            log::warn!(
                "network: attachment summary {}/4; connect_pair={}, accept_pair={}",
                network_hooks.attached_count(),
                network_hooks.connect_pair_complete(),
                network_hooks.accept_pair_complete()
            );
        }

        // ── network volume counters (N-05, roadmap stage 16b) ────────────────
        //
        // Three fexit programs that write a map instead of a ring record, so the
        // answer to "how many bytes did this cgroup move" does not depend on the
        // ring having survived the traffic that prompted the question. They are
        // attached here — at load time, gated per-event inside the kernel by
        // CFG_NET_VOLUME_EMIT — because a counter map only accumulates while the
        // agent runs, and a sensor that attached lazily on first read would report
        // zero for every interval before it.
        //
        // The degradation contract is N-14's, and it is the reason this block
        // looks different from the twelve above it: a fexit target that does not
        // resolve, or is not ftrace-able, fails `FExit::load`. Propagating that
        // would mean the whole guardian refusing to start because an *observational*
        // byte counter was unavailable on this kernel — the exact asymmetry the
        // report names as unacceptable for an 8-bit field, one notch larger. So
        // each of the six is attempted on its own, the outcome is recorded per
        // hook, and `main.rs` prints which halves are missing on every run. A host
        // where `tcp_cleanup_rbuf` was inlined gets egress totals and a loud note
        // saying the ingress half is absent, which is a different claim from a
        // host where nothing attached.
        // M15: check the kernel's own FUNC prototypes BEFORE asking aya to load
        // an fexit against them. An argument-count drift is not an attach failure
        // to be discovered in a generic warning: it is a deliberate skip with a
        // named cause, and the coverage line must carry that cause. UNKNOWN (an
        // unreadable BTF) does NOT block an attempt — only a measured mismatch
        // does, so a transient file-read problem cannot manufacture a gap.
        let mut volume_hooks = net_vol::VolumeHooks::default();
        let abi = crate::btf_compat::check_all(crate::btf_compat::BTF_PATH);
        for status in &abi {
            if status.status.blocks_attach() {
                volume_hooks.reject_abi(status.hook, status.reason());
                log::warn!(
                    "net_volume: BTF ABI preflight skipped fexit/{}: {}. The hook is not \
                     compatible with this kernel's prototype; its totals will be reported as \
                     absent with this reason, not as zero traffic.",
                    status.hook.func(),
                    status.reason()
                );
            }
        }
        if abi
            .iter()
            .all(|s| s.status == crate::btf_compat::Compatibility::Compatible)
        {
            log::info!(
                "net_volume: BTF ABI preflight matched all six fexit prototypes on this kernel"
            );
        }
        let cached_sys_btf = Btf::from_sys_fs();
        match &cached_sys_btf {
            Ok(btf) => {
                for hook in net_vol::VolumeHook::ALL {
                    if let Some(reason) = volume_hooks.abi_reason(hook) {
                        log::warn!(
                            "net_volume: fexit/{} was not loaded because BTF ABI preflight \
                             rejected it: {reason}",
                            hook.func()
                        );
                        continue;
                    }
                    let selected_prog = abi
                        .iter()
                        .find(|s| s.hook == hook)
                        .map(|s| s.prog_name())
                        .unwrap_or_else(|| hook.prog_name());
                    if selected_prog != hook.prog_name() {
                        log::info!(
                            "net_volume: BTF ABI selected cross-kernel variant {selected_prog} for fexit/{}",
                            hook.func()
                        );
                    }
                    match Self::attach_one_fexit(&mut ebpf, hook, selected_prog, btf) {
                        Ok(()) => volume_hooks.attach(hook),
                        Err(e) => log::warn!(
                            "net_volume: {} could not attach to fexit/{} ({e}); {} will stay \
                             empty on this kernel. Warden continues — the counter is \
                             observational, and a missing half is reported by the coverage \
                             line rather than being silently read as zero traffic. To check \
                             whether the target is attachable at all, look for it in \
                             /sys/kernel/tracing/available_filter_functions.",
                            hook.prog_name(),
                            hook.func(),
                            hook.measures()
                        ),
                    }
                }
            }
            Err(e) => {
                log::warn!(
                    "net_volume: kernel BTF unavailable ({e}); the fexit volume counters cannot \
                     load, so no byte or operation totals will be kept this run. Every other \
                     sensor is unaffected."
                );
            }
        }

        // 5. privilege-escalation tripwire — kprobe on commit_creds (privesc).
        // This one is mandatory: it carries both the legacy raise record and
        // the append-only verified state snapshot.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_commit_creds_fentry",
            "warden_on_commit_creds",
            "commit_creds",
            kernel_btf.as_ref(),
        )?;

        // 5b. set*id LSM ATTEMPT/RESULT probes. Unlike commit_creds these are
        // OPTIONAL: `security_task_fix_set*` are static kernel functions whose
        // symbols may be hidden or blacklisted on an otherwise healthy host.
        // A failed probe must never stop the mandatory sensors, but pretending
        // the attempt stream exists when one is absent would be a false claim —
        // so every failure is recorded and logged by name here, and surfaced
        // again on the startup coverage line in main.rs. All six programs return
        // 0 in-kernel: detection only, no LSM verdict can be changed by Warden.
        let mut cred_hooks = CredHookCoverage::default();
        for probe in CredProbe::ALL {
            let prog: &mut KProbe = match ebpf.program_mut(probe.program_name()) {
                Some(p) => match p.try_into() {
                    Ok(prog) => prog,
                    Err(e) => {
                        cred_hooks.fail(probe, format!("wrong program type: {e}"));
                        log::warn!(
                            "credential_detection: {} ({}/{}) is unavailable: wrong program type \
                             ({e}). Set*id attempt coverage is DEGRADED; verified commit_creds \
                             state remains available.",
                            probe.half(),
                            probe.target(),
                            probe.program_name()
                        );
                        continue;
                    }
                },
                None => {
                    cred_hooks.fail(probe, "program missing from embedded object".to_string());
                    log::warn!(
                        "credential_detection: {} ({}/{}) is unavailable: program missing from \
                         embedded object. Set*id attempt coverage is DEGRADED; verified \
                         commit_creds state remains available.",
                        probe.half(),
                        probe.target(),
                        probe.program_name()
                    );
                    continue;
                }
            };
            if let Err(e) = prog.load().and_then(|_| prog.attach(probe.target(), 0)) {
                cred_hooks.fail(probe, e.to_string());
                log::warn!(
                    "credential_detection: {} ({}/{}) could not load or attach: {e}. Set*id \
                     attempt coverage is DEGRADED on this kernel; no result will be fabricated \
                     from the return side. Verified commit_creds state remains available. Check \
                     /sys/kernel/tracing/available_filter_functions for {}.",
                    probe.half(),
                    probe.target(),
                    probe.program_name(),
                    probe.target()
                );
            } else {
                cred_hooks.attach(probe);
            }
        }
        if cred_hooks.all_attached() {
            log::info!(
                "credential_detection: all six set*id LSM entry/result probes attached \
                 (security_task_fix_setuid, security_task_fix_setgid, security_task_fix_setgroups)"
            );
        }

        // 6. rootkit tripwire — tracepoint module:module_load (LKM implant).
        {
            let prog: &mut TracePoint = ebpf
                .program_mut("warden_on_module_load")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_module_load missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("module", "module_load")?;
        }

        // 6b. Stage 4 APT sensor — tracepoint io_uring:io_uring_create (best-effort;
        // kernels built without CONFIG_IO_URING log a warning and continue normally).
        if let Some(raw_p) = ebpf.program_mut("handle_io_uring_create") {
            if let Ok(prog) = <&mut TracePoint>::try_from(raw_p) {
                if let Err(e) = prog
                    .load()
                    .and_then(|_| prog.attach("io_uring", "io_uring_create"))
                {
                    let msg = format!("optional hook tp/io_uring/io_uring_create unavailable: {e}");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                } else {
                    log::info!("attached optional APT sensor tp/io_uring/io_uring_create");
                }
            }
        }

        // 7. ransomware / tamper tripwires — kprobes on the two destructive-file
        // LSM chokepoints. Both feed one WARDEN_FILE kind, distinguished by op.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_rename_fentry",
            "warden_on_inode_rename",
            "security_inode_rename",
            kernel_btf.as_ref(),
        )?;
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_unlink_fentry",
            "warden_on_inode_unlink",
            "security_inode_unlink",
            kernel_btf.as_ref(),
        )?;

        // 8. persistence tripwire — kprobe on security_inode_create. A file
        // dropped into a boot/login-survival directory (systemd unit, cron,
        // autostart, authorized_keys, …); the kernel captures the path ladder and
        // userspace holds the persistence-dir allowlist.
        Self::attach_prefer_fentry(
            &mut ebpf,
            "warden_on_inode_create_fentry",
            "warden_on_inode_create",
            "security_inode_create",
            kernel_btf.as_ref(),
        )?;
        // W8-M05: Hardlink (O_TMPFILE materialization) & symlink persistence hooks.
        for (prog_name, sym) in [
            ("warden_on_inode_link", "security_inode_link"),
            ("warden_on_inode_symlink", "security_inode_symlink"),
        ] {
            if let Some(raw_p) = ebpf.program_mut(prog_name) {
                if let Ok(prog) = <&mut KProbe>::try_from(raw_p) {
                    if let Err(e) = prog.load().and_then(|_| prog.attach(sym, 0)) {
                        let msg =
                            format!("optional persistence hook kprobe/{sym} unavailable: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
            }
        }

        // 9. bind-shell / backdoor tripwire — kprobe on security_socket_listen. A
        // socket entering LISTEN is the inbound dual of egress: the box is now
        // waiting for the attacker to dial in. Userspace holds the port allowlist.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_listen")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_listen missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_socket_listen", 0)?;
        }

        // 10. eBPF-rootkit tripwire — kprobe on security_bpf. Emits only on
        // BPF_PROG_LOAD (map ops are far too hot and uninteresting). Warden loads
        // its own programs before this probe attaches, so it never trips itself.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_bpf")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_bpf missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_bpf", 0)?;
        }

        // 11. container-escape tripwire — kprobe on security_sb_mount. A mount
        // (especially a bind mount of the host root/device tree) is how a
        // contained attacker breaks containment; userspace holds the source
        // allowlist.
        {
            let prog: &mut KProbe = ebpf
                .program_mut("warden_on_sb_mount")
                .ok_or_else(|| anyhow::anyhow!("program warden_on_sb_mount missing"))?
                .try_into()?;
            prog.load()?;
            prog.attach("security_sb_mount", 0)?;
        }
        for (prog_name, sym, desc) in [
            (
                "warden_on_move_mount",
                "security_move_mount",
                "new mount API (open_tree/move_mount)",
            ),
            (
                "warden_on_sb_pivotroot",
                "security_sb_pivotroot",
                "pivot_root(2) container root swap",
            ),
            (
                "warden_on_sb_umount",
                "security_sb_umount",
                "umount2(2) tracefs/mount tamper",
            ),
        ] {
            match ebpf.program_mut(prog_name) {
                Some(raw_p) => match <&mut KProbe>::try_from(raw_p) {
                    Ok(prog) => {
                        if let Err(e) = prog.load().and_then(|_| prog.attach(sym, 0)) {
                            let msg = format!(
                                "mount: optional kprobe/{sym} attach failed ({e}); {desc} unmonitored"
                            );
                            log::warn!("{msg}");
                            optional_hook_warnings.push(msg);
                        }
                    }
                    Err(e) => {
                        let msg = format!("mount: {prog_name} type mismatch: {e}");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                },
                None => {
                    let msg = format!("mount: optional hook {prog_name} missing from BPF object");
                    log::warn!("{msg}");
                    optional_hook_warnings.push(msg);
                }
            }
        }

        // 12. the ENFORCING half — 7 BPF-LSM programs that can return -EPERM to
        // actually DENY a touch of a guarded inode (every other program only
        // observes or counts).
        // These attach ONLY when the "bpf" LSM is in the kernel's active list
        // (CONFIG_BPF_LSM=y AND `bpf` present in `lsm=` at boot). On a kernel
        // without it, `Btf::from_sys_fs` or `Lsm::attach` fails — and that must NOT
        // take the whole guardian down: the 11 sensors above are fully functional
        // and valuable on their own. So we treat an LSM failure as "enforcement
        // unavailable on this host", log it loudly ONCE, and continue detection-only.
        // `lsm_attached` records which world we're in; main.rs surfaces it and
        // `sync_guarded_inodes` refuses to pretend it's guarding when it isn't.
        // W8-HI-01: Populate `warden_owned_maps` with every map ID owned by this
        // Warden instance BEFORE attaching `warden_guard_bpf_map` so any foreign
        // process attempting `BPF_MAP_GET_FD_BY_ID` / `BPF_OBJ_GET` against our
        // maps is immediately blocked by the kernel LSM hook.
        Self::populate_owned_map_ids(&mut ebpf);

        let mut lsm_hooks = LsmCoverage::new();
        let lsm_attached = match &cached_sys_btf {
            Ok(btf) => {
                let mut attached_links: Vec<(&'static str, &'static str, LsmLinkId)> = Vec::new();
                let mut critical_links: Vec<(&'static str, LsmLinkId)> = Vec::new();
                let mut failure: Option<String> = None;
                for (prog_name, hook) in LSM_PROGRAMS {
                    lsm_hooks.set(prog_name, LsmHookState::Attaching);
                    let actual_prog: &'static str = if *hook == "inode_setattr" {
                        match crate::btf_compat::select_host_inode_setattr_variant(
                            crate::btf_compat::BTF_PATH,
                        ) {
                            Ok(variant) => {
                                log::info!(
                                    "enforce: BTF selected {} for lsm/inode_setattr ({})",
                                    variant.prog_name(),
                                    variant.describe()
                                );
                                variant.prog_name()
                            }
                            Err(e) => {
                                lsm_hooks.set(prog_name, LsmHookState::Failed);
                                failure = Some(format!(
                                    "lsm/inode_setattr BTF arity preflight failed: {e}"
                                ));
                                break;
                            }
                        }
                    } else {
                        prog_name
                    };
                    match Self::attach_one_lsm(&mut ebpf, actual_prog, hook, btf) {
                        Ok(link) => {
                            lsm_hooks.set(prog_name, LsmHookState::Attached);
                            attached_links.push((prog_name, actual_prog, link));
                        }
                        Err(e) => {
                            lsm_hooks.set(prog_name, LsmHookState::Failed);
                            failure = Some(format!("{actual_prog} on lsm/{hook}: {e}"));
                            break;
                        }
                    }
                }
                if failure.is_none() {
                    // W8-HI-11: Attach security-critical additive LSM interlocks; any failure
                    // (including a missing program in the shipped object) is logged as
                    // endpoint:self_degraded and recorded as a critical warning.
                    for (prog_name, hook) in CRITICAL_ADDITIVE_LSM_PROGRAMS {
                        // W7-03: BTF arity preflight for dual-arity xattr LSM hooks so
                        // Linux < 5.12 and Linux >= 5.12 both select their exact prototype.
                        let actual_prog: &'static str = if *hook == "inode_setxattr" {
                            match crate::btf_compat::select_host_inode_setxattr_variant(
                                crate::btf_compat::BTF_PATH,
                            ) {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/inode_setxattr ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/inode_setxattr BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else if *hook == "inode_removexattr" {
                            match crate::btf_compat::select_host_inode_removexattr_variant(
                                crate::btf_compat::BTF_PATH,
                            ) {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/inode_removexattr ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/inode_removexattr BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else if *hook == "bpf" {
                            match crate::btf_compat::select_host_bpf_variant(
                                crate::btf_compat::BTF_PATH,
                            ) {
                                Ok(variant) => {
                                    log::info!(
                                        "enforce: BTF selected {} for lsm/bpf ({})",
                                        variant.prog_name(),
                                        variant.describe()
                                    );
                                    variant.prog_name()
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "endpoint:self_degraded: lsm/bpf BTF arity preflight failed: {e}"
                                    );
                                    log::error!("{msg}");
                                    optional_hook_warnings.push(msg.clone());
                                    failure = Some(msg);
                                    break;
                                }
                            }
                        } else {
                            prog_name
                        };
                        if ebpf.program(actual_prog).is_none() {
                            let msg = format!(
                                "endpoint:self_degraded: critical LSM hook {actual_prog} on lsm/{hook} is MISSING from the object"
                            );
                            log::error!("{msg}");
                            optional_hook_warnings.push(msg.clone());
                            failure = Some(msg);
                            break;
                        }
                        match Self::attach_one_lsm(&mut ebpf, actual_prog, hook, btf) {
                            Ok(link) => {
                                log::info!(
                                    "enforce: attached critical additive {actual_prog} on lsm/{hook}"
                                );
                                critical_links.push((actual_prog, link));
                            }
                            Err(e) => {
                                let msg = format!(
                                    "endpoint:self_degraded: critical LSM hook {actual_prog} on lsm/{hook} FAILED to attach ({e})"
                                );
                                log::error!("{msg}");
                                optional_hook_warnings.push(msg.clone());
                                failure = Some(msg);
                                break;
                            }
                        }
                    }
                }
                if failure.is_none() {
                    for (prog_name, hook) in OPTIONAL_LSM_PROGRAMS {
                        if ebpf.program(prog_name).is_some() {
                            match Self::attach_one_lsm(&mut ebpf, prog_name, hook, btf) {
                                Ok(_link) => {
                                    log::info!(
                                        "enforce: attached optional {prog_name} on lsm/{hook}"
                                    );
                                }
                                Err(e) => {
                                    let msg = format!(
                                        "enforce: optional {prog_name} on lsm/{hook} unavailable ({e})"
                                    );
                                    log::warn!("{msg}");
                                    optional_hook_warnings.push(msg);
                                }
                            }
                        }
                    }
                }
                if let Some(reason) = failure {
                    // All mandatory hooks are required for enforcement. Roll back
                    // every link that did attach — including critical additive
                    // hooks — so no orphan enforcement link stays live while the
                    // endpoint is reported unusable.
                    for (prog_name, link) in critical_links {
                        match Self::detach_one_lsm(&mut ebpf, prog_name, link) {
                            Ok(()) => {}
                            Err(e) => {
                                log::error!(
                                    "endpoint:self_degraded: rollback of critical LSM hook \
                                     {prog_name} failed ({e}); its attachment state is UNKNOWN"
                                );
                            }
                        }
                    }
                    for (logical_name, actual_prog, link) in attached_links {
                        match Self::detach_one_lsm(&mut ebpf, actual_prog, link) {
                            Ok(()) => lsm_hooks.set(logical_name, LsmHookState::Detached),
                            Err(e) => {
                                // The link may still be live: UNKNOWN is the
                                // only honest state when cleanup cannot be
                                // confirmed.
                                lsm_hooks.set(logical_name, LsmHookState::Unknown);
                                log::error!(
                                    "enforce: rollback of {actual_prog} failed ({e}); treating its \
                                     attachment state as UNKNOWN"
                                );
                            }
                        }
                    }
                    lsm_hooks.fail_rest(LsmHookState::NotAttempted);
                    lsm_hooks.reason = Some(reason.clone());
                    log::warn!(
                        "enforce: incomplete BPF-LSM attachment ({}); enforcement is UNAVAILABLE \
                         and all confirmed links were rolled back. Warden continues in \
                         detection-only mode. To enable in-kernel denial, add `bpf` to the boot \
                         LSM list (e.g. lsm=landlock,lockdown,yama,integrity,apparmor,bpf) and \
                         reboot.",
                        lsm_hooks.summary()
                    );
                }
                lsm_hooks.complete()
            }
            Err(e) => {
                lsm_hooks.fail_rest(LsmHookState::NotAttempted);
                lsm_hooks.reason = Some(format!("kernel BTF unavailable: {e}"));
                log::warn!(
                    "enforce: kernel BTF unavailable ({e}); BPF-LSM enforcement cannot load. \
                     Warden continues in detection-only mode."
                );
                false
            }
        };
        // 13. Phase 7 cgroup egress (OPTIONAL, OFF BY DEFAULT). Unlike every
        // sensor above, these four programs are only loaded and attached when
        // the operator explicitly named an isolated cgroup. `None` means the
        // object still carries the programs and maps, but nothing is attached,
        // nothing is armed, and no rule can deny traffic. A config knob alone
        // cannot manufacture a deny primitive: the hook facts below come from
        // `bpf_link_create` succeeding, not from what was requested.
        let (
            egress_hooks,
            egress_pkt_attached,
            attached_cgroups,
            egress_enabled,
            egress_armed,
            wire_tap_attached,
            wire_tap_any_attached,
        ) = match (egress, wire_tap_cgroups) {
            (Some((cgroup_path, extras, arm)), wire_opt) => {
                // Validate and deduplicate primary + extra_cgroups + tap_cgroups from open fds
                // before any attach happens (TOCTOU-free via open_validated_cgroup).
                let primary = open_validated_cgroup(cgroup_path)?;
                let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
                let mut cgroups: Vec<File> = Vec::new();
                seen_ids.insert(file_identity(&primary)?);
                cgroups.push(primary);
                for extra in extras {
                    let cg = open_validated_cgroup(extra)?;
                    if seen_ids.insert(file_identity(&cg)?) {
                        cgroups.push(cg);
                    }
                }
                let mut wire_extra: Vec<File> = Vec::new();
                if let Some(wt_list) = wire_opt {
                    for wt in wt_list {
                        let cg = open_validated_cgroup(wt)?;
                        if seen_ids.insert(file_identity(&cg)?) {
                            wire_extra.push(cg);
                        }
                    }
                }

                // H-06: Keep enforcing egress cgroups strictly separated from
                // observation-only wire_tap cgroups (`wire_extra`) so attaching
                // wire_tap never silently extends egress enforcement to extra cgroups.
                let egress_targets: Vec<&File> = cgroups.iter().collect();
                let all_targets: Vec<&File> = cgroups.iter().chain(wire_extra.iter()).collect();
                let mut hooks = EgressHooks::default();
                for hook in EgressHook::ALL {
                    match Self::attach_one_cgroup_refs(&mut ebpf, hook, &egress_targets) {
                        Ok(()) => hooks.mark(hook),
                        Err(e) => log::warn!(
                            "egress: {} could not attach to {} cgroup(s) ({e}); this \
                             protocol's denies will NOT be enforced. Warden continues — a \
                             partial attach is reported as DEGRADED by the policy claim, \
                             never as full coverage.",
                            hook.program_name(),
                            egress_targets.len()
                        ),
                    }
                }
                let pkt_attached = match Self::attach_pkt_egress_refs(&mut ebpf, &egress_targets) {
                    Ok(()) => true,
                    Err(e) => {
                        log::warn!(
                            "egress: {EGRESS_PKT_PROGRAM_NAME} (cgroup_skb/egress) could \
                             not attach ({e}); already-established sockets will not be cut off"
                        );
                        false
                    }
                };
                let wire_in_ok = if wire_opt.is_some() {
                    match Self::attach_wire_ingress_refs(&mut ebpf, &all_targets) {
                        Ok(()) => true,
                        Err(e) => {
                            log::warn!(
                                "wire_tap: warden_wire_ingress (cgroup_skb/ingress) attach \
                                 failed ({e}); DNS answer pinning disabled"
                            );
                            false
                        }
                    }
                } else {
                    false
                };
                if wire_opt.is_some() && !wire_extra.is_empty() {
                    log::warn!(
                        "wire_tap: {} extra tap_cgroup(s) receive ingress DNS tap only (H-06                          prevents attaching warden_egress_pkt to non-egress cgroups); reporting                          wire_tap_attached=false for partial coverage",
                        wire_extra.len()
                    );
                }
                (
                    hooks,
                    pkt_attached,
                    cgroups.len(),
                    true,
                    arm,
                    wire_opt.is_some() && pkt_attached && wire_in_ok && wire_extra.is_empty(),
                    wire_opt.is_some() && (pkt_attached || wire_in_ok),
                )
            }
            (None, Some(wt_list)) => {
                // Wire-tap-only attach (egress enforcement remains completely disabled).
                let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
                let mut cgroups: Vec<File> = Vec::new();
                for wt in wt_list {
                    let cg = open_validated_cgroup(wt)?;
                    if seen_ids.insert(file_identity(&cg)?) {
                        cgroups.push(cg);
                    }
                }
                let refs: Vec<&File> = cgroups.iter().collect();
                for hook in EgressHook::ALL {
                    if let Err(e) = Self::attach_one_cgroup_refs(&mut ebpf, hook, &refs) {
                        let msg = format!(
                            "wire_tap: {} attach failed ({e}); socket_cookie attribution partial",
                            hook.program_name()
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                let out_ok = match Self::attach_pkt_egress_refs(&mut ebpf, &refs) {
                    Ok(()) => true,
                    Err(e) => {
                        let msg = format!("wire_tap: cgroup_skb/egress attach failed ({e})");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                        false
                    }
                };
                let in_ok = match Self::attach_wire_ingress_refs(&mut ebpf, &refs) {
                    Ok(()) => true,
                    Err(e) => {
                        let msg = format!("wire_tap: cgroup_skb/ingress attach failed ({e})");
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                        false
                    }
                };
                (
                    EgressHooks::default(),
                    false,
                    0,
                    false,
                    false,
                    !refs.is_empty() && out_ok && in_ok,
                    !refs.is_empty() && (out_ok || in_ok),
                )
            }
            (None, None) => {
                // W8-HI-15: Even when neither [egress] nor [wire_tap] is configured,
                // best-effort attach cgroup/sendmsg4+6 on the default cgroup v2 root
                // so unconnected UDP sendto()/sendmsg() traffic is still observed.
                let mut hooks = EgressHooks::default();
                match open_validated_cgroup(Path::new("/sys/fs/cgroup")) {
                    Ok(cg) => {
                        let refs = [&cg];
                        for hook in [EgressHook::Sendmsg4, EgressHook::Sendmsg6] {
                            match Self::attach_one_cgroup_refs(&mut ebpf, hook, &refs) {
                                Ok(()) => hooks.mark(hook),
                                Err(e) => {
                                    let msg = format!(
                                        "default egress telemetry: {} ({}) attach failed ({e})",
                                        hook.program_name(),
                                        hook.section()
                                    );
                                    log::warn!("{msg}");
                                    optional_hook_warnings.push(msg);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!(
                            "default egress telemetry: /sys/fs/cgroup unavailable ({e}); \
                             unconnected UDP sendmsg()/sendto() telemetry unmonitored"
                        );
                        log::warn!("{msg}");
                        optional_hook_warnings.push(msg);
                    }
                }
                (hooks, false, 0, false, false, false, false)
            }
        };

        // 14. Phase 3 (V3) XDP wire shield (OPTIONAL, OFF BY DEFAULT).
        // When `xdp` is None, `warden_xdp_shield` stays unattached and
        // `CFG_XDP_MODE` remains 0 (`Disabled`), incurring zero NIC hook cost.
        let mut xdp_attached: Vec<(String, XdpAttachKind)> = Vec::new();
        if let Some((ifaces, pref, allow_generic_fallback)) = xdp {
            let prog: &mut Xdp = ebpf
                .program_mut("warden_xdp_shield")
                .ok_or_else(|| anyhow::anyhow!("program warden_xdp_shield missing from object"))?
                .try_into()?;
            prog.load()
                .map_err(|e| anyhow::anyhow!("loading warden_xdp_shield: {e}"))?;
            for iface in ifaces {
                let (_link_id, kind) =
                    attach_xdp_interface(prog, iface, pref, allow_generic_fallback)?;
                xdp_attached.push((iface.clone(), kind));
            }
        }

        // Capture our own map ids while `ebpf` still owns every map. This is
        // attribution evidence: each id came from a descriptor this process
        // created, and it is never derived from a kernel-wide name match or a
        // synthetic ordinal. A failure here is recorded as an incomplete
        // identity snapshot, which reconciliation can only report as UNPROVEN.
        let map_identity = capture_map_identity(&ebpf);

        // borrow; `ebpf` itself is retained to hold the program links alive.
        let events_map = ebpf
            .take_map("events")
            .ok_or_else(|| anyhow::anyhow!("map events missing"))?;
        // W2K-13: ask the kernel what it built rather than quoting what was
        // requested. A ring buffer is allocated as a power-of-two number of pages,
        // so the two can differ for any size the config did not validate — and the
        // drop counters below are measured against this number, not the config.
        let ring_capacity_bytes = match &events_map {
            // The `RingBuf` variant is what `RingBuf::try_from` below requires, so
            // this arm is the only one a working Warden can reach; anything else
            // says "unknown", not "zero", because the warning that quotes this
            // number is the same warning that must never round a loss down to 0.
            Map::RingBuf(data) => match data.info() {
                Ok(info) => Some(info.max_entries()),
                Err(e) => {
                    log::debug!(
                        "loader: could not read back the events map capacity ({e}); the \
                         drop-rate warning will quote the requested size instead"
                    );
                    None
                }
            },
            _ => None,
        };
        let events = RingBuf::try_from(events_map)?;
        let protected_pids = HashMap::try_from(
            ebpf.take_map("protected_pids")
                .ok_or_else(|| anyhow::anyhow!("map protected_pids missing"))?,
        )?;
        let runtime_cfg = Array::try_from(
            ebpf.take_map("runtime_cfg")
                .ok_or_else(|| anyhow::anyhow!("map runtime_cfg missing"))?,
        )?;
        // W-02: the drop counter. A hard error rather than an `Option`, unlike
        // `guarded_inodes`: that map is legitimately inert when no LSM attached,
        // whereas this one has no harmless missing state. The object is embedded
        // in this same binary, so an absent map means `bpf/warden.bpf.o` and this
        // source have diverged — and continuing with an uncounted ring would
        // reinstate exactly the invisible loss the audit reported. Refusing to
        // start is the loud failure; a warn-and-continue would be the quiet one.
        let ringbuf_drops = PerCpuArray::try_from(
            ebpf.take_map("ringbuf_drops")
                .ok_or_else(|| anyhow::anyhow!("map ringbuf_drops missing"))?,
        )?;
        // W2K-14: same contract as the drop counter — a missing map here means the
        // object and this source have diverged, and continuing would restore the
        // ambiguity this counter exists to remove (no per-sensor denominator).
        let ringbuf_events = PerCpuArray::try_from(
            ebpf.take_map("ringbuf_events")
                .ok_or_else(|| anyhow::anyhow!("map ringbuf_events missing"))?,
        )?;

        // N-05: the volume totals and their health slots. Required maps, on the
        // same reasoning as the two ring counters above: a missing one is an
        // object/source divergence, not a harmless absence, and reading a map that
        // does not exist would print a confident "0 cgroup(s) tracked".
        let net_volume = HashMap::try_from(
            ebpf.take_map("net_volume")
                .ok_or_else(|| anyhow::anyhow!("map net_volume missing"))?,
        )?;
        let net_volume_stats = PerCpuArray::try_from(
            ebpf.take_map("net_volume_stats")
                .ok_or_else(|| anyhow::anyhow!("map net_volume_stats missing"))?,
        )?;

        // Phase 7: the two egress maps. Hard requirements like the two ring
        // counters above — the object is embedded in this binary, so an absent
        // map means the BPF source and this reader diverged. Taking them even
        // when egress is disabled is intentional: `--doctor` can then say the
        // policy map is at generation 0 and ready rather than guessing.
        let egress_policy = HashMap::try_from(
            ebpf.take_map("egress_policy")
                .ok_or_else(|| anyhow::anyhow!("map egress_policy missing"))?,
        )?;
        let egress_lpm_v4 = LpmTrie::try_from(
            ebpf.take_map("egress_lpm_v4")
                .ok_or_else(|| anyhow::anyhow!("map egress_lpm_v4 missing"))?,
        )?;
        let egress_lpm_v6 = LpmTrie::try_from(
            ebpf.take_map("egress_lpm_v6")
                .ok_or_else(|| anyhow::anyhow!("map egress_lpm_v6 missing"))?,
        )?;
        let egress_stats = Array::try_from(
            ebpf.take_map("egress_stats")
                .ok_or_else(|| anyhow::anyhow!("map egress_stats missing"))?,
        )?;
        let wire_meta_ring = RingBuf::try_from(
            ebpf.take_map("wire_meta_ring")
                .ok_or_else(|| anyhow::anyhow!("map wire_meta_ring missing"))?,
        )?;
        let wire_meta_stats = PerCpuArray::try_from(
            ebpf.take_map("wire_meta_stats")
                .ok_or_else(|| anyhow::anyhow!("map wire_meta_stats missing"))?,
        )?;
        let xdp_policy_cfg = Array::try_from(
            ebpf.take_map("xdp_policy_cfg")
                .ok_or_else(|| anyhow::anyhow!("map xdp_policy_cfg missing"))?,
        )?;
        let xdp_allow_v4 = LpmTrie::try_from(
            ebpf.take_map("xdp_allow_v4")
                .ok_or_else(|| anyhow::anyhow!("map xdp_allow_v4 missing"))?,
        )?;
        let xdp_allow_v6 = LpmTrie::try_from(
            ebpf.take_map("xdp_allow_v6")
                .ok_or_else(|| anyhow::anyhow!("map xdp_allow_v6 missing"))?,
        )?;
        let xdp_shun_v4 = LpmTrie::try_from(
            ebpf.take_map("xdp_shun_v4")
                .ok_or_else(|| anyhow::anyhow!("map xdp_shun_v4 missing"))?,
        )?;
        let xdp_shun_v6 = LpmTrie::try_from(
            ebpf.take_map("xdp_shun_v6")
                .ok_or_else(|| anyhow::anyhow!("map xdp_shun_v6 missing"))?,
        )?;
        let xdp_stats = PerCpuArray::try_from(
            ebpf.take_map("xdp_stats")
                .ok_or_else(|| anyhow::anyhow!("map xdp_stats missing"))?,
        )?;
        let mut egress_runtime = EgressRuntime::new(egress_enabled, egress_armed);
        egress_runtime.hooks = egress_hooks;
        egress_runtime.pkt_attached = egress_pkt_attached;
        egress_runtime.attached_cgroups = attached_cgroups;

        // The guard map exists in the object whether or not the LSM programs
        // attached (it's a plain hash map). Only keep a handle to it when the
        // programs that READ it are live — otherwise policy written here enforces
        // nothing, and holding the handle would invite exactly that illusion.
        let (guarded_inodes, guarded_inode_storage, authorized_exe_storage) = if lsm_attached {
            let hash = match ebpf.take_map("guarded_inodes") {
                Some(m) => Some(HashMap::try_from(m)?),
                None => {
                    log::warn!(
                        "enforce: LSM programs attached but map guarded_inodes is missing; \
                         no files can be guarded this run"
                    );
                    None
                }
            };
            let storage = ebpf.take_map("guarded_inode_storage");
            let exe_storage = ebpf.take_map("authorized_exe_storage");
            (hash, storage, exe_storage)
        } else {
            (None, None, None)
        };

        Ok(Self {
            events,
            protected_pids,
            runtime_cfg,
            ringbuf_drops,
            ringbuf_events,
            net_volume,
            net_volume_stats,
            volume_hooks,
            cred_hooks,
            guarded_inodes,
            guarded_inode_storage,
            authorized_exe_storage,
            synced_guarded_storage_paths: std::collections::BTreeSet::new(),
            synced_authorized_storage_paths: std::collections::BTreeSet::new(),
            guarded_path_identities: BTreeMap::new(),
            overmount_retained_keys: BTreeSet::new(),
            net_volume_emit_applied: false,
            cred_state_emit_applied: false,
            cred_attempt_emit_applied: false,
            wire_tap_emit_applied: false,
            containment_arm_applied: false,
            xdp_mode_applied: XdpMode::Disabled,
            xdp_synproxy_arm_applied: false,
            optional_hook_warnings,
            lsm_attached,
            lsm_hooks,
            network_hooks,
            egress_runtime,
            egress_policy,
            egress_lpm_v4,
            egress_lpm_v6,
            egress_stats,
            wire_meta_ring,
            wire_meta_stats,
            wire_tap_attached,
            wire_tap_any_attached,
            xdp_attached,
            xdp_policy_cfg,
            xdp_allow_v4,
            xdp_allow_v6,
            xdp_shun_v4,
            xdp_shun_v6,
            xdp_stats,
            xdp_allow_state: XdpAllowState::default(),
            xdp_shun_state: XdpShunState::default(),
            ring_capacity_bytes,
            expected_bpf: capture_expected_bpf(
                map_identity,
                Some(ring_capacity_bytes.unwrap_or(ring_bytes)),
            ),
            on_exit_attached,
            _ebpf: ebpf,
        })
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

    /// WRD-22: Userspace fallback reaper for `connect_pending`, `accept_pending`, and
    /// `cred_pending` when `warden_on_exit` is unavailable. Removes entries whose thread-group
    /// leader (`/proc/<tgid>`) no longer exists so the 4096-entry stash maps cannot fill up.
    /// DEFECT-02: Drain one per-thread BPF stash map using its exact kernel Pod value size.
    fn drain_one_stash_map<V: aya::Pod>(ebpf: &mut Ebpf, map_name: &str) -> usize {
        let Some(raw) = ebpf.map_mut(map_name) else {
            return 0;
        };
        let mut map = match aya::maps::HashMap::<_, u64, V>::try_from(raw) {
            Ok(m) => m,
            Err(e) => {
                log::warn!("wrd-22: could not open stash map {map_name} for reaping: {e}");
                return 0;
            }
        };
        let stale: Vec<u64> = map
            .keys()
            .filter_map(|k| k.ok())
            .filter(|&pid_tgid| {
                // W8-L02: Check `/proc/<tgid>/task/<tid>` using both halves of `pid_tgid`
                // so exited non-leader threads are reaped even while the leader TGID lives.
                let tgid = (pid_tgid >> 32) as u32;
                let tid = (pid_tgid & 0xffff_ffff) as u32;
                tgid == 0
                    || tid == 0
                    || !std::path::Path::new(&format!("/proc/{tgid}/task/{tid}")).exists()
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
        reaped += Self::drain_one_stash_map::<[u8; 28]>(&mut self._ebpf, "connect_pending");
        reaped += Self::drain_one_stash_map::<[u8; 8]>(&mut self._ebpf, "accept_pending");
        reaped += Self::drain_one_stash_map::<[u8; 64]>(&mut self._ebpf, "cred_pending");
        reaped
    }

    pub fn reconcile_bpf(&self) -> ReconciliationReport {
        reconcile_bpf(&self.expected_bpf, &KernelBpfInspection.snapshot())
    }

    /// Load once and attach a cgroup socket-address program across all validated cgroups.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    ///
    /// Attach mode: aya forwards `CgroupAttachMode` as `bpf_link_create.flags`.
    /// The kernel's cgroup link path rejects any non-zero flags with `EINVAL`
    /// (`cgroup_bpf_link_attach`) and always installs the link with
    /// `BPF_F_ALLOW_MULTI` internally, so `Single` (flags 0) is the only valid
    /// mode for the link path used on Linux >= 5.7. The legacy
    /// `BPF_PROG_ATTACH` path (pre-5.7) is below this project's minimum
    /// supported kernel, so no multi-attach flag is needed there either.
    fn attach_one_cgroup_refs(
        ebpf: &mut Ebpf,
        hook: EgressHook,
        cgroups: &[&File],
    ) -> anyhow::Result<()> {
        let prog: &mut CgroupSockAddr = ebpf
            .program_mut(hook.program_name())
            .ok_or_else(|| anyhow::anyhow!("program {} missing from object", hook.program_name()))?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(cg.as_fd(), CgroupAttachMode::Single) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load once and attach `cgroup_skb/egress` across all validated cgroups.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    fn attach_pkt_egress_refs(ebpf: &mut Ebpf, cgroups: &[&File]) -> anyhow::Result<()> {
        let prog: &mut CgroupSkb = ebpf
            .program_mut(EGRESS_PKT_PROGRAM_NAME)
            .ok_or_else(|| {
                anyhow::anyhow!("program {EGRESS_PKT_PROGRAM_NAME} missing from object")
            })?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(
                cg.as_fd(),
                CgroupSkbAttachType::Egress,
                CgroupAttachMode::Single,
            ) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load once and attach `cgroup_skb/ingress` (`warden_wire_ingress`) for DNS responses.
    /// WRD-19: Rolls back all already-attached links if any later cgroup attach fails.
    fn attach_wire_ingress_refs(ebpf: &mut Ebpf, cgroups: &[&File]) -> anyhow::Result<()> {
        let prog: &mut CgroupSkb = ebpf
            .program_mut("warden_wire_ingress")
            .ok_or_else(|| anyhow::anyhow!("program warden_wire_ingress missing from object"))?
            .try_into()?;
        prog.load()?;
        let mut attached = Vec::with_capacity(cgroups.len());
        for cg in cgroups {
            match prog.attach(
                cg.as_fd(),
                CgroupSkbAttachType::Ingress,
                CgroupAttachMode::Single,
            ) {
                Ok(link_id) => attached.push(link_id),
                Err(e) => {
                    for id in attached {
                        let _ = prog.detach(id);
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    /// Load and attach one optional kprobe. Kept separate from the mandatory
    /// attach sites so a kernel-specific symbol failure can be recorded rather
    /// than aborting startup.
    fn attach_one_kprobe(ebpf: &mut Ebpf, prog_name: &str, target: &str) -> anyhow::Result<()> {
        let prog: &mut KProbe = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load()?;
        prog.attach(target, 0)?;
        Ok(())
    }

    /// Prefer a BTF-backed `fentry` trampoline (5–10x lower per-call kernel overhead
    /// than `kprobe` on Linux 5.10+) and transparently fall back to the identical
    /// `kprobe` program whenever kernel BTF or trampoline attachment is unavailable.
    fn attach_prefer_fentry(
        ebpf: &mut Ebpf,
        fentry_prog: &str,
        kprobe_prog: &str,
        target: &str,
        btf: Option<&Btf>,
    ) -> anyhow::Result<&'static str> {
        if let Some(btf) = btf {
            if let Some(raw_p) = ebpf.program_mut(fentry_prog) {
                if let Ok(prog) = <&mut FEntry>::try_from(raw_p) {
                    match prog.load(target, btf) {
                        Ok(()) => match prog.attach() {
                            Ok(_) => {
                                log::info!("attached fast-path fentry/{target} ({fentry_prog})");
                                return Ok("fentry");
                            }
                            Err(e) => {
                                log::debug!(
                                    "fentry/{target} ({fentry_prog}) attach failed, falling back to kprobe: {e}"
                                );
                                let _ = prog.unload();
                            }
                        },
                        Err(e) => {
                            log::debug!(
                                "fentry/{target} ({fentry_prog}) load failed, falling back to kprobe: {e}"
                            );
                        }
                    }
                }
            }
        }
        Self::attach_one_kprobe(ebpf, kprobe_prog, target)?;
        log::info!("attached fallback kprobe/{target} ({kprobe_prog})");
        Ok("kprobe")
    }

    /// Load one BPF-LSM program and attach it to its hook. Split out so the attach
    /// loop stays readable and every LSM program is loaded identically: `Lsm::load`
    /// sets expected_attach_type = BPF_LSM_MAC and resolves `bpf_lsm_<hook>` through
    /// the kernel BTF, then `attach` installs it into the LSM callback chain.
    fn attach_one_lsm(
        ebpf: &mut Ebpf,
        prog_name: &str,
        hook: &str,
        btf: &Btf,
    ) -> anyhow::Result<LsmLinkId> {
        let prog: &mut Lsm = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load(hook, btf)?;
        let link = prog.attach()?;
        Ok(link)
    }

    /// Detach one previously attached LSM link. Used only during startup
    /// rollback, never against a production attachment after startup.
    fn detach_one_lsm(ebpf: &mut Ebpf, prog_name: &str, link: LsmLinkId) -> anyhow::Result<()> {
        let prog: &mut Lsm = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.detach(link)?;
        Ok(())
    }

    /// Load and attach one of the six volume `fexit` programs to its kernel
    /// function. Split out for the same reason as `attach_one_lsm`: every program
    /// of a kind is loaded identically, so the only thing that varies per hook is
    /// which function it names.
    ///
    /// `FExit::load` resolves the function through the running kernel's BTF and
    /// `attach` installs a trampoline at its ftrace location — which is why the
    /// failure this returns is a fact about the kernel, not about the object: a
    /// function that was inlined into its callers has no location to attach to.
    fn attach_one_fexit(
        ebpf: &mut Ebpf,
        hook: net_vol::VolumeHook,
        prog_name: &str,
        btf: &Btf,
    ) -> anyhow::Result<()> {
        let prog: &mut FExit = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("program {prog_name} missing from object"))?
            .try_into()?;
        prog.load(hook.func(), btf)?;
        prog.attach()?;
        Ok(())
    }

    /// Flip the volume counter's gate: 1 = the six fexit programs add to the map,
    /// 0 = they return immediately. Separate from every `set_*_emit` above because
    /// it mutes a counter rather than a record — nothing here ever reaches the ring,
    /// so this is the only knob an operator has once the totals are being kept.
    pub fn set_net_volume_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_NET_VOLUME_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        self.net_volume_emit_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_NET_VOLUME_EMIT` value.
    pub fn net_volume_emit_applied(&self) -> bool {
        self.net_volume_emit_applied
    }

    /// Flip the Phase 7 egress arm gate. `true` lets a matched DENY rule return
    /// -EPERM; `false` (the default and every unseeded value) keeps SHADOW. This
    /// is the second independent switch — attaching the hooks without this is
    /// an audit position, not enforcement.
    pub fn set_egress_arm(&mut self, on: bool) -> anyhow::Result<()> {
        // W8-H11: Fail closed if arming egress when zero cgroup egress hooks are
        // attached (e.g. CAP_NET_ADMIN missing), matching set_enforce_arm().
        let any_hook = self.egress_runtime.hooks.connect4
            || self.egress_runtime.hooks.connect6
            || self.egress_runtime.hooks.sendmsg4
            || self.egress_runtime.hooks.sendmsg6
            || self.egress_runtime.pkt_attached;
        if on && (!any_hook || self.egress_runtime.cgroup_orphaned) {
            anyhow::bail!(
                "egress: arm=true refused ({})",
                if self.egress_runtime.cgroup_orphaned {
                    "startup cgroup hooks orphaned after cgroup_path change; restart required"
                } else {
                    "zero cgroup egress hooks are attached"
                }
            );
        }
        self.runtime_cfg
            .set(CFG_EGRESS_ARM, if on { 1u32 } else { 0u32 }, 0)?;
        self.egress_runtime.armed = on;
        Ok(())
    }

    /// Read the arm slot back from the kernel. The kernel is the authority on
    /// whether denial is active; a config field that says `arm=true` while the
    /// write failed must not be reported as armed.
    pub fn egress_armed(&self) -> anyhow::Result<bool> {
        Ok(self.runtime_cfg.get(&CFG_EGRESS_ARM, 0)? == 1)
    }

    /// Flip `CFG_EGRESS_PKT_ARM` (cgroup_skb/egress packet cutoff on established connections).
    ///
    /// Mirrors [`set_egress_arm`]: arming a cutoff whose program was never
    /// attached (the `cgroup_skb/egress` attach failed, or egress is disabled)
    /// would write "armed" into a map nothing consults, and every report would
    /// claim established connections are cut off while they keep flowing. Fail
    /// closed at the write instead, so the claim can only be made when the
    /// sensor that backs it is live. Disarming (`on == false`) is always allowed.
    pub fn set_egress_pkt_arm(&mut self, on: bool) -> anyhow::Result<()> {
        if on && (!self.egress_runtime.pkt_attached || self.egress_runtime.cgroup_orphaned) {
            anyhow::bail!(
                "egress: pkt_arm=true refused (warden_egress_pkt detached or cgroup orphaned)"
            );
        }
        self.runtime_cfg.set(CFG_EGRESS_PKT_ARM, u32::from(on), 0)?;
        self.egress_runtime.pkt_armed = on;
        Ok(())
    }

    /// Enable or mute `CFG_WIRE_TAP_EMIT` (Phase 2 native DNS/TLS/QUIC kernel metadata tap).
    pub fn set_wire_tap_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg.set(CFG_WIRE_TAP_EMIT, u32::from(on), 0)?;
        self.wire_tap_emit_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_WIRE_TAP_EMIT` value.
    pub fn wire_tap_emit_applied(&self) -> bool {
        self.wire_tap_emit_applied
    }

    /// Flip `CFG_CONTAINMENT_ARM` (nuclear drop/allow bypass gate for host containment).
    pub fn set_containment_arm(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_CONTAINMENT_ARM, u32::from(on), 0)?;
        self.containment_arm_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_CONTAINMENT_ARM` value.
    pub fn containment_arm_applied(&self) -> bool {
        self.containment_arm_applied
    }

    /// Read back `CFG_CONTAINMENT_ARM` from kernel `runtime_cfg`.
    pub fn containment_armed(&self) -> anyhow::Result<bool> {
        Ok(self.runtime_cfg.get(&CFG_CONTAINMENT_ARM, 0)? == 1)
    }

    /// Sample Phase 2 kernel Wire Metadata Tap statistics summed across CPUs.
    #[allow(dead_code)]
    pub fn wire_tap_stats(&self) -> anyhow::Result<WireTapStats> {
        let mut s = [0u64; WIRE_STAT_SLOTS];
        for (idx, dst) in s.iter_mut().enumerate() {
            *dst = per_cpu_total(&self.wire_meta_stats, idx as u32)?;
        }
        Ok(WireTapStats {
            submitted: s[0],
            dropped: s[1],
            dns_packets: s[2],
            tls_hellos: s[3],
            quic_initials: s[4],
            sock_updates: s[5],
        })
    }

    /// Set `CFG_XDP_MODE` (`Disabled = 0`, `Shadow = 1`, `Armed = 2`).
    pub fn set_xdp_mode(&mut self, mode: XdpMode) -> anyhow::Result<()> {
        self.runtime_cfg.set(CFG_XDP_MODE, mode.as_u32(), 0)?;
        self.xdp_mode_applied = mode;
        Ok(())
    }

    /// Last successfully applied `CFG_XDP_MODE` value.
    pub fn xdp_mode_applied(&self) -> XdpMode {
        self.xdp_mode_applied
    }

    /// Read back `CFG_XDP_MODE` directly from kernel `runtime_cfg`.
    #[allow(dead_code)]
    pub fn xdp_mode(&self) -> anyhow::Result<XdpMode> {
        Ok(XdpMode::from_u32(self.runtime_cfg.get(&CFG_XDP_MODE, 0)?))
    }

    /// Enable or disarm `CFG_XDP_SYNPROXY_ARM` (`XDP_TX` stateless TCP SYNPROXY).
    pub fn set_xdp_synproxy_arm(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_XDP_SYNPROXY_ARM, u32::from(on), 0)?;
        self.xdp_synproxy_arm_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_XDP_SYNPROXY_ARM` value.
    pub fn xdp_synproxy_arm_applied(&self) -> bool {
        self.xdp_synproxy_arm_applied
    }

    /// Read back `CFG_XDP_SYNPROXY_ARM` directly from kernel `runtime_cfg`.
    pub fn xdp_synproxy_armed(&self) -> anyhow::Result<bool> {
        Ok(self.runtime_cfg.get(&CFG_XDP_SYNPROXY_ARM, 0)? == 1)
    }

    /// Read back `CFG_ENFORCE_ARM` directly from kernel `runtime_cfg`.
    pub fn enforce_armed(&self) -> anyhow::Result<bool> {
        Ok(self.runtime_cfg.get(&CFG_ENFORCE_ARM, 0)? == 1)
    }

    /// Atomically disarm EVERY independent in-kernel enforcement gate and verify
    /// each slot by reading it back from the kernel `runtime_cfg` map.
    ///
    /// Returns `(all_disarmed, detail_summary)`. `all_disarmed` is `true` ONLY
    /// when every single write succeeded AND every single kernel read-back
    /// confirmed the inactive state (BUG-01).
    pub fn disarm_all_enforcement(&mut self) -> (bool, String) {
        let mut failures: Vec<String> = Vec::new();

        if let Err(e) = self.set_enforce_arm(false) {
            failures.push(format!("enforce_arm write failed: {e}"));
        } else {
            match self.enforce_armed() {
                Ok(false) => {}
                Ok(true) => failures.push("enforce_arm read-back still true".into()),
                Err(e) => failures.push(format!("enforce_arm read-back failed: {e}")),
            }
        }

        if let Err(e) = self.set_egress_arm(false) {
            failures.push(format!("egress_arm write failed: {e}"));
        } else {
            match self.egress_armed() {
                Ok(false) => {}
                Ok(true) => failures.push("egress_arm read-back still true".into()),
                Err(e) => failures.push(format!("egress_arm read-back failed: {e}")),
            }
        }

        if let Err(e) = self.set_egress_pkt_arm(false) {
            failures.push(format!("egress_pkt_arm write failed: {e}"));
        } else {
            match self.egress_pkt_armed() {
                Ok(false) => {}
                Ok(true) => failures.push("egress_pkt_arm read-back still true".into()),
                Err(e) => failures.push(format!("egress_pkt_arm read-back failed: {e}")),
            }
        }

        if let Err(e) = self.set_xdp_synproxy_arm(false) {
            failures.push(format!("xdp_synproxy_arm write failed: {e}"));
        } else {
            match self.xdp_synproxy_armed() {
                Ok(false) => {}
                Ok(true) => failures.push("xdp_synproxy_arm read-back still true".into()),
                Err(e) => failures.push(format!("xdp_synproxy_arm read-back failed: {e}")),
            }
        }

        if let Err(e) = self.set_xdp_mode(XdpMode::Disabled) {
            failures.push(format!("xdp_mode write failed: {e}"));
        } else {
            match self.xdp_mode() {
                Ok(XdpMode::Disabled) => {}
                Ok(other) => failures.push(format!("xdp_mode read-back still {other:?}")),
                Err(e) => failures.push(format!("xdp_mode read-back failed: {e}")),
            }
        }

        if let Err(e) = self.set_containment_arm(false) {
            failures.push(format!("containment_arm write failed: {e}"));
        } else {
            match self.containment_armed() {
                Ok(false) => {}
                Ok(true) => failures.push("containment_arm read-back still true".into()),
                Err(e) => failures.push(format!("containment_arm read-back failed: {e}")),
            }
        }

        if failures.is_empty() {
            (
                true,
                "all 6 kernel gates verified disarmed (enforce_arm=false, egress_arm=false, \
                 egress_pkt_arm=false, xdp_synproxy_arm=false, xdp_mode=Disabled, containment_arm=false)"
                    .to_string(),
            )
        } else {
            (
                false,
                format!(
                    "INCOMPLETE disarm ({} failure(s)): {}",
                    failures.len(),
                    failures.join("; ")
                ),
            )
        }
    }

    /// Push global XDP configuration (rotating SYN-cookie secrets + per-IP RL).
    /// WRD-15: Scale per-CPU token-bucket `rate_pps` and `burst_pkts` by online
    /// CPU count (with a safe floor of 1 when non-zero) so multi-queue RSS hosts
    /// cannot amplify the configured rate limit by N CPUs.
    pub fn push_xdp_policy_cfg(&mut self, mut cfg: XdpPolicyCfg) -> anyhow::Result<()> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
            .max(1);
        if cfg.rate_pps > 0 {
            cfg.rate_pps = (cfg.rate_pps / cpus).max(1);
        }
        if cfg.burst_pkts > 0 {
            cfg.burst_pkts = (cfg.burst_pkts / cpus).max(1);
        }
        self.xdp_policy_cfg.set(0, cfg, 0)?;
        Ok(())
    }

    /// Sync anti-lockout LPM allowlist (`xdp_allow_v4` / `xdp_allow_v6`).
    pub fn sync_xdp_allow(
        &mut self,
        allow_cidrs: &[String],
        infra_ips: &[std::net::IpAddr],
    ) -> anyhow::Result<(usize, usize)> {
        let (v4, v6) = build_allow_sets(allow_cidrs, infra_ips)?;
        self.xdp_allow_state
            .sync(&mut self.xdp_allow_v4, &mut self.xdp_allow_v6, &v4, &v6)?;
        Ok(self.xdp_allow_state.counts())
    }

    /// Sync static `[xdp].shun_cidrs` transactionally without disturbing dynamic shuns.
    pub fn sync_xdp_shun_static(&mut self, shun_cidrs: &[String]) -> anyhow::Result<()> {
        self.xdp_shun_state.sync_static_cidrs(
            &mut self.xdp_shun_v4,
            &mut self.xdp_shun_v6,
            shun_cidrs,
        )
    }

    /// Insert or refresh a single IP in XDP shun LPM (e.g., Quarantine / Auto-shun).
    pub fn xdp_upsert_shun_ip(
        &mut self,
        ip: std::net::IpAddr,
        expires_ns: u64,
        reason: u32,
    ) -> anyhow::Result<()> {
        self.xdp_shun_state.upsert_ip(
            &mut self.xdp_shun_v4,
            &mut self.xdp_shun_v6,
            ip,
            expires_ns,
            reason,
        )
    }

    /// Insert or refresh a normalized CIDR prefix in XDP shun LPM (Fleet Micro-Shunning).
    pub fn xdp_upsert_shun_cidr(
        &mut self,
        cidr: CidrNet,
        expires_ns: u64,
        reason: u32,
    ) -> anyhow::Result<()> {
        self.xdp_shun_state.upsert_cidr(
            &mut self.xdp_shun_v4,
            &mut self.xdp_shun_v6,
            cidr,
            expires_ns,
            reason,
        )
    }

    /// Remove an IP from XDP shun LPM (on Unquarantine).
    pub fn xdp_remove_shun_ip(&mut self, ip: std::net::IpAddr) {
        self.xdp_shun_state
            .remove_ip(&mut self.xdp_shun_v4, &mut self.xdp_shun_v6, ip);
    }

    /// Purge expired monotonic-TTL shuns from XDP maps.
    pub fn xdp_purge_expired_shuns(&mut self, now_ns: u64) -> usize {
        self.xdp_shun_state
            .purge_expired(&mut self.xdp_shun_v4, &mut self.xdp_shun_v6, now_ns)
    }

    /// Clear all dynamic quarantine/auto shuns (preserving static config shuns).
    pub fn xdp_clear_dynamic_shuns(&mut self) -> usize {
        self.xdp_shun_state
            .clear_dynamic(&mut self.xdp_shun_v4, &mut self.xdp_shun_v6)
    }

    /// RASA-104: Clear ONLY operator/auto quarantine shuns (`SHUN_REASON_QUARANTINE`),
    /// preserving host containment catch-all rules (`SHUN_REASON_CONTAINMENT`) and
    /// static config shuns (`SHUN_REASON_CONFIG`).
    pub fn xdp_clear_quarantine_shuns(&mut self) -> usize {
        self.xdp_shun_state
            .clear_quarantine_only(&mut self.xdp_shun_v4, &mut self.xdp_shun_v6)
    }

    /// True if at least one cgroup egress hook is attached in the kernel.
    pub fn egress_hooks_attached(&self) -> bool {
        self.egress_runtime.hooks.connect4
            || self.egress_runtime.hooks.connect6
            || self.egress_runtime.hooks.sendmsg4
            || self.egress_runtime.hooks.sendmsg6
            || self.egress_runtime.pkt_attached
    }

    /// RC7-070: True only when cgroup egress hooks are attached AND still point
    /// at the configured cgroup (not orphaned by a `CgroupPathChanged` SIGHUP).
    pub fn egress_containment_usable(&self) -> bool {
        !self.egress_runtime.cgroup_orphaned && self.egress_hooks_attached()
    }

    /// Read back `CFG_EGRESS_PKT_ARM` directly from kernel `runtime_cfg`.
    pub fn egress_pkt_armed(&self) -> anyhow::Result<bool> {
        Ok(self.runtime_cfg.get(&CFG_EGRESS_PKT_ARM, 0)? == 1)
    }

    /// RC7-070 / WS-02: Mark cgroup egress hooks detached when `reconcile_bpf()` detects
    /// orphaned cgroup BPF links (`detached_cgroup_links`).
    pub fn mark_egress_cgroups_detached(&mut self) {
        self.egress_runtime.cgroup_orphaned = true;
    }

    /// Borrow egress policy & LPM maps without gating on current armed state (for
    /// transactional host-containment engage/lift and cleanup).
    pub fn egress_policy_map_ungated(&mut self) -> &mut dyn crate::egress::EgressPolicyMap {
        &mut self.egress_policy
    }

    /// Borrow egress policy & LPM maps without gating on current armed state (for
    /// transactional host-containment engage/lift).
    pub fn egress_policy_and_lpm_ungated(
        &mut self,
    ) -> (
        &mut dyn crate::egress::EgressPolicyMap,
        &mut dyn EgressLpmV4Map,
        &mut dyn EgressLpmV6Map,
    ) {
        (
            &mut self.egress_policy,
            &mut self.egress_lpm_v4,
            &mut self.egress_lpm_v6,
        )
    }

    pub fn xdp_set_containment_allow(
        &mut self,
        extra_v4: std::collections::HashSet<([u8; 4], u32)>,
        extra_v6: std::collections::HashSet<([u8; 16], u32)>,
    ) -> anyhow::Result<()> {
        self.xdp_allow_state.set_containment_allow(
            &mut self.xdp_allow_v4,
            &mut self.xdp_allow_v6,
            extra_v4,
            extra_v6,
        )
    }

    pub fn xdp_clear_containment_allow(&mut self) -> anyhow::Result<()> {
        self.xdp_allow_state
            .clear_containment_allow(&mut self.xdp_allow_v4, &mut self.xdp_allow_v6)
    }

    pub fn xdp_engage_containment(&mut self, expires_ns: u64) -> anyhow::Result<()> {
        self.xdp_shun_state.engage_containment(
            &mut self.xdp_shun_v4,
            &mut self.xdp_shun_v6,
            expires_ns,
        )
    }

    pub fn xdp_clear_containment(&mut self) -> usize {
        self.xdp_shun_state
            .clear_containment(&mut self.xdp_shun_v4, &mut self.xdp_shun_v6)
    }

    /// Sample Phase 3 per-CPU XDP counters summed across CPUs.
    pub fn xdp_stats(&self) -> anyhow::Result<XdpStats> {
        Ok(XdpStats {
            rx_total: per_cpu_total(&self.xdp_stats, 0)?,
            pass_allowlist: per_cpu_total(&self.xdp_stats, 1)?,
            pass_normal: per_cpu_total(&self.xdp_stats, 2)?,
            shadow_would_drop: per_cpu_total(&self.xdp_stats, 3)?,
            drop_shun: per_cpu_total(&self.xdp_stats, 4)?,
            drop_ratelimit: per_cpu_total(&self.xdp_stats, 5)?,
            drop_malformed: per_cpu_total(&self.xdp_stats, 6)?,
            tx_synack: per_cpu_total(&self.xdp_stats, 7)?,
            syn_cookie_ok: per_cpu_total(&self.xdp_stats, 8)?,
            drop_bad_cookie: per_cpu_total(&self.xdp_stats, 9)?,
        })
    }

    /// The verified egress state (hooks, arm, policy generation/readiness).
    pub fn egress_runtime(&self) -> &EgressRuntime {
        &self.egress_runtime
    }

    /// Borrow the live kernel `egress_policy` BPF map for closed-loop TTL
    /// quarantine enforcement ONLY when egress is both enabled and armed.
    pub fn armed_egress_policy_map(&mut self) -> Option<&mut dyn crate::egress::EgressPolicyMap> {
        if self.egress_runtime.enabled && self.egress_runtime.armed {
            Some(&mut self.egress_policy)
        } else {
            None
        }
    }

    /// Borrow the live kernel `egress_policy` BPF map whenever egress is enabled,
    /// even when disarmed, so expired quarantine TTL entries can always be cleaned.
    #[allow(dead_code)]
    pub fn egress_policy_map(&mut self) -> Option<&mut dyn crate::egress::EgressPolicyMap> {
        if self.egress_runtime.enabled {
            Some(&mut self.egress_policy)
        } else {
            None
        }
    }

    /// Borrow live LPM v4/v6 maps when egress is enabled & armed (for dynamic quarantine).
    pub fn armed_lpm_maps(&mut self) -> Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)> {
        if self.egress_runtime.enabled && self.egress_runtime.armed {
            Some((&mut self.egress_lpm_v4, &mut self.egress_lpm_v6))
        } else {
            None
        }
    }

    /// Borrow live LPM v4/v6 maps whenever egress is enabled (for TTL cleanup & disarm).
    #[allow(dead_code)]
    pub fn lpm_maps(&mut self) -> Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)> {
        if self.egress_runtime.enabled {
            Some((&mut self.egress_lpm_v4, &mut self.egress_lpm_v6))
        } else {
            None
        }
    }

    /// W8-M11: Ungated LPM map handles for cleanup on `EnabledToDisabled`,
    /// `CgroupPathChanged`, `Armed -> Shadow`, and `EmergencyDisarm` so dynamic
    /// TTL entries can never be orphaned when `egress_runtime.enabled` turns false.
    pub fn lpm_maps_ungated(&mut self) -> (&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map) {
        (&mut self.egress_lpm_v4, &mut self.egress_lpm_v6)
    }

    /// W8-M12: True only when at least one XDP program is actually attached to a
    /// network interface (prevents acking ShunDelta into unattached maps after SIGHUP).
    pub fn xdp_effective(&self) -> bool {
        !self.xdp_attached.is_empty()
    }

    /// Install LPM CIDR egress rules transactionally (preserving runtime `expires_ns > 0`).
    pub fn sync_egress_lpm_policy(
        &mut self,
        rules: &[EgressCidrRule],
    ) -> anyhow::Result<(usize, usize)> {
        if !self.egress_runtime.enabled {
            return Ok((0, 0));
        }
        let resolve_cg = |p: &Path| -> anyhow::Result<u64> {
            let f = open_validated_cgroup(p)?;
            Ok(file_identity(&f)?.1)
        };
        let (v4_n, v6_n) = self.egress_runtime.lpm_policy_mut().sync_with_stats(
            &mut self.egress_lpm_v4,
            &mut self.egress_lpm_v6,
            rules,
            &resolve_cg,
            &mut self.egress_stats,
        )?;
        self.egress_runtime.lpm_v4_rules = v4_n;
        self.egress_runtime.lpm_v6_rules = v6_n;
        Ok((v4_n, v6_n))
    }

    /// Install an exact deny policy with transactional rollback. No-op that
    /// reports zero when egress is disabled — a disabled build must never write
    /// rules into a map that no program reads.
    pub fn sync_egress_policy(&mut self, denies: &[EgressDeny]) -> anyhow::Result<usize> {
        if !self.egress_runtime.enabled {
            return Ok(0);
        }
        if denies.len() > EGRESS_POLICY_MAX {
            anyhow::bail!(
                "{} egress deny rule(s) exceed the kernel map capacity of {EGRESS_POLICY_MAX}",
                denies.len()
            );
        }
        let written = self.egress_runtime.policy_mut().sync_with_stats(
            &mut self.egress_policy,
            denies,
            &mut self.egress_stats,
        )?;
        Ok(written)
    }

    /// Apply one classified SIGHUP reload against the real kernel maps. The
    /// arm slot and policy map are passed as the verified traits from
    /// `egress.rs`; tests exercise the same state machine with injectable
    /// doubles, but production always uses these aya map handles.
    pub fn apply_egress_reload(
        &mut self,
        transition: EgressReloadTransition,
        desired_arm: bool,
        denies: &[EgressDeny],
    ) -> anyhow::Result<EgressReloadReport> {
        let report = apply_egress_reload_facts(
            &mut self.egress_runtime,
            &mut self.runtime_cfg,
            &mut self.egress_policy,
            transition,
            desired_arm,
            denies,
            &mut self.egress_stats,
        )?;
        if matches!(
            transition,
            EgressReloadTransition::EnabledToDisabled | EgressReloadTransition::CgroupPathChanged
        ) {
            self.set_egress_pkt_arm(false)?;
            if transition == EgressReloadTransition::CgroupPathChanged {
                self.egress_runtime.pkt_attached = false;
            }
            self.egress_runtime.pkt_armed = false;
            let resolve_cg = |p: &Path| -> anyhow::Result<u64> {
                let f = open_validated_cgroup(p)?;
                Ok(file_identity(&f)?.1)
            };
            let _ = self.egress_runtime.lpm_policy_mut().sync_with_stats(
                &mut self.egress_lpm_v4,
                &mut self.egress_lpm_v6,
                &[],
                &resolve_cg,
                &mut self.egress_stats,
            );
            self.egress_runtime.lpm_v4_rules = 0;
            self.egress_runtime.lpm_v6_rules = 0;
        }
        Ok(report)
    }

    /// Sample the kernel's egress counters. Monotonic since load; difference two
    /// samples for a rate. A read failure is an error, not a zero — zero loss is
    /// the reassuring answer and must never come from a failed read.
    pub fn egress_stats(&self) -> anyhow::Result<EgressStats> {
        EgressStats::read(&self.egress_stats)
    }

    /// Read every cgroup's absolute totals, resolved to paths where the caller's
    /// walk found them.
    ///
    /// The path map is a parameter, not looked up here, for two reasons: the walk
    /// of `/sys/fs/cgroup` is policy-bounded (`cgroup_walk_max`) and the loader has
    /// no business knowing policy, and making the caller do it puts the cost of the
    /// tick in one visible place instead of hiding a filesystem walk inside a map
    /// read.
    ///
    /// `paths` missing an id is not an error and not a zero: the row is returned
    /// with `cgroup: None`, which the report prints as "cgroup gone or beyond the
    /// walk bound". A counter for a tenant we could not name is still a counter.
    pub fn net_volume_totals(&self, paths: &BTreeMap<u64, String>) -> anyhow::Result<VolumeTotals> {
        let mut rows: Vec<CgroupVolume> = Vec::new();
        // A row we could not read is a coverage hole, so it is counted rather
        // than skipped in silence — the same discipline that made the drop
        // counters a hard requirement instead of an `Option`.
        let mut unreadable = 0u64;
        for entry in self.net_volume.iter() {
            match entry {
                Ok((cgroup_id, totals)) => rows.push(CgroupVolume {
                    cgroup_id,
                    cgroup: paths.get(&cgroup_id).cloned(),
                    totals,
                }),
                Err(_) => unreadable += 1,
            }
        }
        if unreadable > 0 {
            log::warn!(
                "net_volume: {unreadable} map entry(s) could not be read; the totals below are \
                 missing that many cgroups and are NOT a complete view of this host"
            );
        }
        rows.sort_by_key(|r| r.cgroup_id);
        Ok(VolumeTotals {
            rows,
            refused: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_FULL)?,
            bumps: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_BUMP)?,
            invocations: VolumeInvocations {
                tcp_sendmsg: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_TCP_OUT)?,
                tcp_cleanup_rbuf: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_TCP_IN)?,
                udp_sendmsg: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_UDP_OUT)?,
                udp_recvmsg: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_UDP_IN)?,
                udpv6_sendmsg: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_UDP6_OUT)?,
                udpv6_recvmsg: per_cpu_total(&self.net_volume_stats, NET_VOLUME_STAT_UDP6_IN)?,
            },
            hooks: self.volume_hooks.clone(),
        })
    }

    /// Total events the kernel dropped because the ring buffer was full, summed
    /// across every CPU, since load. W-02.
    ///
    /// Monotonic — it only ever grows — so a caller that wants "how much was lost
    /// just now" must difference two samples. A bare reading says nothing about
    /// the present, and reporting the lifetime total as though it were the current
    /// rate would make one burst an hour ago look like a flood happening now.
    ///
    /// A failed read is returned as an error rather than flattened to zero.
    /// "Nothing was dropped" and "the counter could not be read" are different
    /// facts, and conflating them is the fail-open direction: zero loss is the
    /// reassuring answer, so it is the one an unreadable counter must never be
    /// allowed to give. This is the same trap the balance path had.
    pub fn dropped(&self) -> anyhow::Result<u64> {
        Ok(self.sensor_counters()?.drops.iter().sum::<u64>())
    }

    /// W2K-14: per-sensor loss and throughput, each summed across CPUs.
    ///
    /// The kernel indexes both maps by `enum warden_event_kind`, so the arrays
    /// here are indexable the same way and slot 0 is always zero. A failed read is
    /// returned as an error rather than a partial picture, for the reason
    /// [`Loaded::dropped`] gives: a counter that reads zero because it could not be
    /// read is the invisible-loss bug wearing a different hat.
    pub fn sensor_counters(&self) -> anyhow::Result<SensorCounters> {
        let mut out = SensorCounters::default();
        for slot in 0..KIND_SLOTS as u32 {
            out.drops[slot as usize] = per_cpu_total(&self.ringbuf_drops, slot)?;
            out.submitted[slot as usize] = per_cpu_total(&self.ringbuf_events, slot)?;
        }
        Ok(out)
    }

    /// Flip the exec sensor's emit gate: 1 = emit exec events, 0 = mute the exec
    /// sensor (the allowlist-learning window) without detaching the program.
    pub fn set_exec_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_EXEC_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the connect sensor's emit gate, same semantics as `set_exec_emit`.
    /// Muting egress detection during a noisy deploy without a full reload.
    pub fn set_connect_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_CONNECT_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the connect-OUTCOME sensor's emit gate, same semantics as the others.
    /// This one is a separate gate from `set_connect_emit` on purpose: the dial
    /// (where) and the verdict (what happened) are different evidence, and a
    /// mute-everything-on-egress window would otherwise be written as two calls
    /// that can drift apart. Muting stops the entry probe from stashing, and the
    /// return probe drains any stash regardless, so no stale entry survives a flip.
    pub fn set_connect_result_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_CONNECT_RESULT_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the accepted-FLOW sensor's emit gate, same semantics as the others.
    /// This is the sensor most likely to need muting: the deployment host measured
    /// ≈3.9 accepts per second in a quiet window, and a load balancer or a busy
    /// listener can multiply that, so an operator running an allowlist-learning
    /// pass — or simply trying to read the journal during a deploy — has a knob
    /// that costs one map write. The stash contract is the dial's: muting stops the
    /// entry probe storing, and the return probe drains whatever is there, so a
    /// flip mid-flight cannot leave a stale socket pointer for a recycled tid.
    pub fn set_flow_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_FLOW_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the module-load sensor's emit gate, same semantics as the others.
    /// Muting during a maintenance window that legitimately loads modules,
    /// without detaching the tracepoint.
    pub fn set_module_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_MODULE_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the file rename/unlink sensor's emit gate, same semantics as the
    /// others. Muting during a bulk migration or restore that legitimately churns
    /// files, without detaching the two kprobes.
    pub fn set_file_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_FILE_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the persistence-create sensor's emit gate, same semantics as the
    /// others. Muting during a provisioning/package run that legitimately writes
    /// units and cron entries, without detaching the kprobe.
    pub fn set_service_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_SERVICE_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the listen-socket sensor's emit gate, same semantics as the others.
    /// Muting during a deploy that legitimately opens new listeners, without
    /// detaching the kprobe.
    pub fn set_listen_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_LISTEN_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the bpf-prog-load sensor's emit gate, same semantics as the others.
    /// Muting during a window that legitimately loads tracing programs, without
    /// detaching the kprobe.
    pub fn set_bpf_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_BPF_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the mount sensor's emit gate, same semantics as the others. Muting
    /// during a maintenance window that legitimately mounts volumes, without
    /// detaching the kprobe.
    pub fn set_mount_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_MOUNT_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Flip the guarded-inode ACCESS sensor's emit gate. This mutes the RECORDS the
    /// 7 LSM programs emit, NOT whether they deny — muting during an allowlist-
    /// learning window still lets `set_enforce_arm(true)` block, it just stops the
    /// shadow/deny event stream. Independent of `set_enforce_arm` on purpose.
    pub fn set_access_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_ACCESS_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Gate the append-only verified credential-state kind (15). Off leaves
    /// the mandatory `commit_creds` probe attached but suppresses records; the
    /// legacy `WARDEN_CREDS` tripwire is unaffected either way.
    pub fn set_cred_state_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_CRED_STATE_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        self.cred_state_emit_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_CRED_STATE_EMIT` value.
    pub fn cred_state_emit_applied(&self) -> bool {
        self.cred_state_emit_applied
    }

    /// Gate the optional set*id LSM attempt/result kind (16). This never
    /// changes an LSM verdict: every probe returns 0 in-kernel. It only decides
    /// whether the attempt stream is copied to the ring.
    pub fn set_cred_attempt_emit(&mut self, on: bool) -> anyhow::Result<()> {
        self.runtime_cfg
            .set(CFG_CRED_ATTEMPT_EMIT, if on { 1u32 } else { 0u32 }, 0)?;
        self.cred_attempt_emit_applied = on;
        Ok(())
    }

    /// Last successfully applied `CFG_CRED_ATTEMPT_EMIT` value.
    pub fn cred_attempt_emit_applied(&self) -> bool {
        self.cred_attempt_emit_applied
    }

    /// Flip the ENFORCE arm gate — the one switch that turns a would-deny into an
    /// actual -EPERM. 0 = SHADOW (log the would-deny, allow the operation through);
    /// 1 = ARMED (return -EPERM, deny in-kernel). The kernel side fails CLOSED to
    /// shadow, so an unset slot never denies; arming is always this deliberate flip.
    ///
    /// PRQ-01: arming with no attached BPF-LSM program used to warn but still write
    /// the slot and return `Ok(())`, so startup/reload telemetry could report
    /// `arm=true` when nothing would deny — a misleading success. We now FAIL
    /// CLOSED: an arm request that cannot be honored is an error, and the arm slot
    /// is left at shadow. Disarming is always allowed so recovery stays possible.
    pub fn set_enforce_arm(&mut self, armed: bool) -> anyhow::Result<()> {
        if armed && !self.enforce_arm_effective() {
            anyhow::bail!(
                "enforce: arm=true requested but file enforcement is not effective \
                 (no BPF-LSM program attached or guarded-inode map unavailable); \
                 refusing to write the arm slot because nothing would deny. \
                 Check the active `bpf` LSM and kernel CAP_BPF, then restart WARDEN."
            );
        }
        self.runtime_cfg
            .set(CFG_ENFORCE_ARM, if armed { 1u32 } else { 0u32 }, 0)?;
        Ok(())
    }

    /// Effective file-enforcement posture: true only when a BPF-LSM program is
    /// attached AND this process still holds the live guarded-inode map handle.
    /// Telemetry and logs must derive "arm=true" claims from this, not from raw
    /// configuration, so a missing sensor cannot be reported as enforcement.
    pub fn enforce_arm_effective(&self) -> bool {
        self.lsm_attached && self.guarded_inodes.is_some()
    }

    /// Reconcile the kernel's guarded-inode map with `want` (the resolved output of
    /// `guard::resolve`): insert/overwrite every desired (dev, ino) → policy, and
    /// drop keys no longer wanted. Overwriting unconditionally means a policy edit
    /// (a changed deny mask or authorized_uid for the same inode) takes effect on
    /// the next tick, and a file rewritten in place — new inode — is added under
    /// its new key while the stale old key is reaped here. Returns the live guarded
    /// count after reconciliation.
    ///
    /// A no-op returning 0 when enforcement is unavailable (no LSM attached): with
    /// nothing reading the map, writing it would misrepresent the box as guarded.
    pub fn sync_guarded_inodes(
        &mut self,
        want: &BTreeMap<(u64, u64), GuardPolicy>,
        tracked_paths: &[String],
    ) -> anyhow::Result<usize> {
        let map = match self.guarded_inodes.as_mut() {
            Some(m) => m,
            None => return Ok(0),
        };

        // What the kernel currently holds. A key we can't decode is unexpected;
        // skip it rather than abort the whole reconcile.
        let have: BTreeSet<(u64, u64)> = map
            .keys()
            .filter_map(|k| k.ok())
            .map(|k| (k.dev, k.ino))
            .collect();

        // Drop stale — a guarded file that was removed from policy, or whose inode
        // changed (its old inode lingers here until we reap it). PRQ-01: removals
        // are no longer silently ignored; a stale policy that fails to be removed
        // RASA-001: Record stale-key removal failures without aborting before
        // installing active wanted inodes, so a single ENOENT/EPERM removal cannot
        // leave all replacement/new guarded files unprotected after SIGHUP.
        let want_keys: BTreeSet<(u64, u64)> = want.keys().copied().collect();
        let stale_keys: BTreeSet<(u64, u64)> = have.difference(&want_keys).copied().collect();
        let current_paths: BTreeMap<String, Option<(u64, u64)>> = tracked_paths
            .iter()
            .map(|path| (path.clone(), crate::guard::path_identity(path)))
            .collect();
        // W8-HI-04: Retain a stale key only when a tracked path that previously
        // resolved to it NOW resolves to a wanted key on a different device —
        // concrete overmount evidence. A policy removal, or an in-place rewrite
        // on the same device, must reap the old key cleanly without a tamper log.
        let retained = stale_guard_keys_to_retain(
            &have,
            &want_keys,
            &self.guarded_path_identities,
            &current_paths,
        );
        let mut removal_errors = Vec::new();
        for (dev, ino) in &stale_keys {
            let key = (*dev, *ino);
            if retained.contains(&key) {
                if self.overmount_retained_keys.insert(key) {
                    log::error!(
                        "endpoint:self_tamper: guarded inode ({dev}, {ino}) disappeared across device change (possible overmount); retaining underlying inode guard"
                    );
                }
                continue;
            }
            if let Err(e) = map.remove(&InodeKey {
                dev: *dev,
                ino: *ino,
            }) {
                removal_errors.push(format!("({dev}, {ino}): {e}"));
            }
        }
        self.overmount_retained_keys
            .retain(|key| retained.contains(key));
        // Update per-path identities. For an overmount path we keep the prior
        // identity pinned so retention stays sticky on later ticks and logs once;
        // ordinary inode changes advance to the new identity; removed paths drop.
        let mut next_identities = self.guarded_path_identities.clone();
        for (path, current) in &current_paths {
            let previous = self.guarded_path_identities.get(path).copied();
            let keep_overmount = matches!(
                (previous, current),
                (Some(prev), Some(cur))
                    if prev != *cur
                        && prev.0 != cur.0
                        && want_keys.contains(cur)
                        && retained.contains(&prev)
            );
            match (keep_overmount, current) {
                (true, _) => {
                    // Keep the original (underlying) mapping pinned.
                    if let Some(prev) = previous {
                        next_identities.insert(path.clone(), prev);
                    }
                }
                (false, Some(cur)) => {
                    next_identities.insert(path.clone(), *cur);
                }
                (false, None) => {
                    next_identities.remove(path);
                }
            }
        }
        next_identities.retain(|path, _| current_paths.contains_key(path));
        self.guarded_path_identities = next_identities;

        // W8-L04: Insert enforcing guarded_files (`deny_intents != 0`) BEFORE
        // observe-only sensitive_files (`deny_intents == 0`) so observe-only
        // entries can never displace armed enforcement at the 4096-slot ceiling.
        //
        // Capacity is accounted deterministically from the live key count rather
        // than inferred from an insert error's message. The old shape matched
        // `format!("{e}").contains("E2BIG")`, which is both brittle (an aya
        // message change silently turns a full map into a fatal reconcile error
        // and a restart loop) and wrong at the boundary (`want.len() >
        // GUARDED_INODES_MAX` only recognises overflow when the *desired* set is
        // oversize, not when the kernel map is already full). Below capacity any
        // insert error is a real failure and stays fatal.
        const GUARDED_INODES_MAX: usize = 4096;
        // Count every key the kernel map still holds, decodable or not: an
        // undecodable key is skipped by `have` yet still occupies a slot, and the
        // kernel enforces the cap over real slots. Keys already present AND still
        // wanted will be overwritten in place and consume no new slot, so only
        // genuinely new keys grow this count.
        let mut live_at_start = map.keys().count();
        let mut capacity_overflow = 0usize;
        let prioritized = want
            .iter()
            .filter(|(_, p)| p.deny_intents != 0)
            .chain(want.iter().filter(|(_, p)| p.deny_intents == 0));
        for ((dev, ino), policy) in prioritized {
            let key = InodeKey {
                dev: *dev,
                ino: *ino,
            };
            let already_present = have.contains(&(*dev, *ino));
            if !already_present && live_at_start >= GUARDED_INODES_MAX {
                capacity_overflow += 1;
                continue;
            }
            map.insert(key, *policy, 0)?;
            if !already_present {
                live_at_start += 1;
            }
        }
        if capacity_overflow > 0 {
            log::error!(
                "enforce: guarded_inodes map (capacity {GUARDED_INODES_MAX}) could not admit \
                 {capacity_overflow} inode(s); coverage is INCOMPLETE"
            );
        }
        if !removal_errors.is_empty() {
            anyhow::bail!(
                "guarded-inode reconcile failed to remove {} stale key(s): {}",
                removal_errors.len(),
                removal_errors.join("; ")
            );
        }
        // PRQ-01: report what the kernel actually holds, not `want.len()`, so a
        // failed insert/remove can never be described as a successful reconcile.
        let live = map.keys().filter_map(|k| k.ok()).count();
        Ok(live)
    }

    /// RC7-091: Populate `BPF_MAP_TYPE_INODE_STORAGE` maps (`guarded_inode_storage` &
    /// `authorized_exe_storage`) using opened file descriptors + OverlayFS backing paths
    /// so Btrfs subvolumes and OverlayFS containers never suffer `st_dev` vs `s_dev` misses,
    /// and remove stale inode-storage entries when guarded rules are dropped.
    pub fn sync_guarded_storage_paths(
        &mut self,
        files: &[crate::config::GuardedFile],
        sensitive: &[crate::config::SensitiveFile],
        resolved: &BTreeMap<(u64, u64), GuardPolicy>,
    ) {
        if !self.lsm_attached {
            return;
        }
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        if let Some(ref storage_map) = self.guarded_inode_storage {
            let map_fd = raw_fd_of_map(storage_map);
            if map_fd >= 0 {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::MetadataExt;
                let mut current_paths = std::collections::BTreeSet::new();
                for g in files {
                    current_paths.insert(g.path.clone());
                    let fallback_pol = GuardPolicy {
                        authorized_uid: g.authorized_uid,
                        deny_intents: g.deny_mask(),
                        flags: g.flags()
                            | if g.authorized_exe.is_some() {
                                crate::guard::WARDEN_GUARD_REQUIRE_EXE
                            } else {
                                0
                            },
                        observe_intents: 0,
                        authorized_exe_dev: 0,
                        authorized_exe_ino: 0,
                    };
                    if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(&g.path) {
                        let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                        let pol = resolved.get(&key).copied().unwrap_or(fallback_pol);
                        let _ = bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &pol);
                        if crate::guard::fd_is_overlayfs(&fd) {
                            for back in crate::guard::overlay_backing_paths(&g.path, &mountinfo) {
                                current_paths.insert(back.clone());
                                if let Ok((bfd, _)) = crate::guard::open_regular_nofollow_fd(&back)
                                {
                                    let _ =
                                        bpf_inode_storage_update_pod(map_fd, bfd.as_raw_fd(), &pol);
                                }
                            }
                        }
                    }
                    for (anc_key, anc_fd) in crate::guard::open_ancestor_dirs_nofollow(&g.path) {
                        if let Some(pol) = resolved.get(&anc_key) {
                            let _ = bpf_inode_storage_update_pod(map_fd, anc_fd.as_raw_fd(), pol);
                            if crate::guard::fd_is_overlayfs(&anc_fd) {
                                let mut anc_path = std::path::Path::new(&g.path);
                                while let Some(parent) = anc_path.parent() {
                                    let p_str = parent.to_string_lossy();
                                    if p_str == "/" || p_str.is_empty() {
                                        break;
                                    }
                                    for back in
                                        crate::guard::overlay_backing_paths(&p_str, &mountinfo)
                                    {
                                        if let Ok(bfd) = crate::guard::open_dir_nofollow_fd(&back) {
                                            let _ = bpf_inode_storage_update_pod(
                                                map_fd,
                                                bfd.as_raw_fd(),
                                                pol,
                                            );
                                        }
                                    }
                                    anc_path = parent;
                                }
                            }
                        }
                    }
                }
                for s in sensitive {
                    current_paths.insert(s.path.clone());
                    if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(&s.path) {
                        let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                        if let Some(pol) = resolved.get(&key) {
                            let _ = bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), pol);
                            if crate::guard::fd_is_overlayfs(&fd) {
                                for back in crate::guard::overlay_backing_paths(&s.path, &mountinfo)
                                {
                                    current_paths.insert(back.clone());
                                    if let Ok((bfd, _)) =
                                        crate::guard::open_regular_nofollow_fd(&back)
                                    {
                                        let _ = bpf_inode_storage_update_pod(
                                            map_fd,
                                            bfd.as_raw_fd(),
                                            pol,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                // W8-04: Pin Warden's own cgroup v2 control files (`cgroup.kill`,
                // `cgroup.freeze`, `cgroup.procs`) into `guarded_inode_storage` so
                // self-defense remains active independent of `guarded_inodes` hash capacity.
                let fallback_cg_pol = GuardPolicy {
                    authorized_uid: u32::MAX,
                    deny_intents: crate::config::WARDEN_INTENT_WRITE,
                    flags: crate::guard::WARDEN_GUARD_ALLOW_INIT,
                    observe_intents: 0,
                    authorized_exe_dev: 0,
                    authorized_exe_ino: 0,
                };
                for cg_path in crate::guard::self_cgroup_control_paths() {
                    current_paths.insert(cg_path.clone());
                    if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(&cg_path) {
                        let key = (crate::guard::to_kernel_dev(meta.dev()), meta.ino());
                        let pol = resolved.get(&key).copied().unwrap_or(fallback_cg_pol);
                        let _ = bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &pol);
                    }
                }
                for stale in self.synced_guarded_storage_paths.difference(&current_paths) {
                    if let Ok((fd, _)) = crate::guard::open_regular_nofollow_fd(stale) {
                        let _ = bpf_inode_storage_delete_fd(map_fd, fd.as_raw_fd());
                    }
                }
                self.synced_guarded_storage_paths = current_paths;
            }
        }
        if let Some(ref exe_map) = self.authorized_exe_storage {
            let map_fd = raw_fd_of_map(exe_map);
            if map_fd >= 0 {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::MetadataExt;
                let mut current_exes = std::collections::BTreeSet::new();
                for g in files {
                    if let Some(ref exe_path) = g.authorized_exe {
                        current_exes.insert(exe_path.clone());
                        if let Ok((fd, meta)) = crate::guard::open_regular_nofollow_fd(exe_path) {
                            let tag = InodeKey {
                                dev: crate::guard::to_kernel_dev(meta.dev()),
                                ino: meta.ino(),
                            };
                            let _ = bpf_inode_storage_update_pod(map_fd, fd.as_raw_fd(), &tag);
                            if crate::guard::fd_is_overlayfs(&fd) {
                                for back in
                                    crate::guard::overlay_backing_paths(exe_path, &mountinfo)
                                {
                                    current_exes.insert(back.clone());
                                    if let Ok((bfd, _)) =
                                        crate::guard::open_regular_nofollow_fd(&back)
                                    {
                                        let _ = bpf_inode_storage_update_pod(
                                            map_fd,
                                            bfd.as_raw_fd(),
                                            &tag,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                for stale in self
                    .synced_authorized_storage_paths
                    .difference(&current_exes)
                {
                    if let Ok((fd, _)) = crate::guard::open_regular_nofollow_fd(stale) {
                        let _ = bpf_inode_storage_delete_fd(map_fd, fd.as_raw_fd());
                    }
                }
                self.synced_authorized_storage_paths = current_exes;
            }
        }
    }

    /// Reconcile the kernel's protected-pid set with `want`: push pids that are
    /// newly protected, drop pids that no longer are. Returns how many were
    /// newly inserted this call. The kernel map is the live source of truth the
    /// signal/ptrace probes consult, so this is what actually arms protection.
    /// W8-HI-01: Populate `warden_owned_maps` with every loaded Warden BPF map ID
    /// so `lsm/bpf_map` denies unauthorized write access from non-agent processes.
    pub fn populate_owned_map_ids(ebpf: &mut aya::Ebpf) -> usize {
        let mut ids: Vec<u32> = Vec::new();
        for (_, map) in ebpf.maps() {
            if let Ok(info) = map_data(map).info() {
                ids.push(info.id());
            }
        }
        let mut inserted = 0usize;
        if let Some(m) = ebpf.map_mut("warden_owned_maps") {
            if let Ok(mut hm) = aya::maps::HashMap::<_, u32, u32>::try_from(m) {
                for id in ids {
                    if hm.insert(id, 1u32, 0).is_ok() {
                        inserted += 1;
                    }
                }
            }
        }
        inserted
    }

    /// W8-HI-01: Verify live `runtime_cfg` kernel slots against expected desired
    /// values, automatically restoring any tampered/drifted slot and returning
    /// `(slot, expected, observed)` mismatches so callers emit `endpoint:self_tamper`.
    pub fn verify_and_restore_runtime_cfg(
        &mut self,
        expected_slots: &[(u32, u32)],
    ) -> Vec<(u32, u32, u32)> {
        let mut drifts = Vec::new();
        for &(slot, expected) in expected_slots {
            match self.runtime_cfg.get(&slot, 0) {
                Ok(actual) if actual != expected => {
                    drifts.push((slot, expected, actual));
                    let _ = self.runtime_cfg.set(slot, expected, 0);
                }
                _ => {}
            }
        }
        drifts
    }

    #[allow(dead_code)]
    pub fn sync_protected(&mut self, want: &BTreeSet<u32>) -> anyhow::Result<usize> {
        // Current keys in the kernel map.
        let have: BTreeSet<u32> = self.protected_pids.keys().filter_map(|k| k.ok()).collect();

        // Remove stale.
        for pid in have.difference(want) {
            // A pid that already exited leaves a stale key; remove is best-effort.
            let _ = self.protected_pids.remove(pid);
        }

        // Add new, bounded cleanly by the 4096-slot kernel map so a fork storm
        // inside a protected cgroup degrades loudly instead of crashing the agent.
        //
        // Capacity is accounted from the map's real key count, not inferred from
        // an insert error's message or from `want.len()`: a stale key whose removal
        // failed silently still occupies a slot, so `want.len() <= cap` does not
        // prove the map has room. Below capacity any insert error is a real failure
        // and stays fatal; the string match on `E2BIG` is removed for the same
        // reason it was removed from `sync_guarded_inodes`.
        const PROTECTED_PIDS_MAX: usize = 4096;
        let mut live_at_start = self.protected_pids.keys().count();
        let mut added = 0usize;
        let mut overflow = 0usize;
        for pid in want.difference(&have) {
            if live_at_start >= PROTECTED_PIDS_MAX {
                overflow += 1;
                continue;
            }
            self.protected_pids.insert(*pid, 1u8, 0)?;
            live_at_start += 1;
            added += 1;
        }
        if overflow > 0 {
            log::error!(
                "protect: protected_pids map (capacity {PROTECTED_PIDS_MAX}) dropped {overflow} \
                 PID(s) under cgroup fork pressure; protection is INCOMPLETE"
            );
        }
        Ok(added)
    }

    /// W8-M07: Priority-ordered reconciliation for `protected_pids` (capacity 4096).
    /// Removes stale entries first, then inserts in caller-supplied tier order
    /// (`protect_self` -> anchored targets -> capped tripwires) so spoofable
    /// lower-PID tripwires can never starve critical protected services.
    pub fn sync_protected_prioritized(&mut self, ordered: &[u32]) -> anyhow::Result<usize> {
        const PROTECTED_PIDS_MAX: usize = 4096;
        let want: BTreeSet<u32> = ordered.iter().copied().collect();
        let have: BTreeSet<u32> = self.protected_pids.keys().filter_map(|k| k.ok()).collect();
        for pid in have.difference(&want) {
            let _ = self.protected_pids.remove(pid);
        }
        // Same deterministic bound as `sync_protected`: count real slots (a failed
        // stale removal still holds one) and refuse new inserts at the ceiling
        // instead of matching `E2BIG` in an error string. Tier order is preserved:
        // an insert that does not fit is dropped from the tail, which is exactly
        // the spoofable tripwires this ordering exists to sacrifice first.
        let mut live_at_start = self.protected_pids.keys().count();
        let mut added = 0usize;
        let mut overflow = 0usize;
        for &pid in ordered {
            if have.contains(&pid) {
                continue;
            }
            if live_at_start >= PROTECTED_PIDS_MAX {
                overflow += 1;
                continue;
            }
            self.protected_pids.insert(pid, 1u8, 0)?;
            live_at_start += 1;
            added += 1;
        }
        if overflow > 0 {
            log::error!(
                "protect: protected_pids map (capacity {PROTECTED_PIDS_MAX}) dropped {overflow} \
                 lower-priority PID(s); protect_self and anchored targets were admitted first"
            );
        }
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Kind;

    #[test]
    fn w8_hi_04_stale_guard_keys_retain_only_cross_device_overmount_evidence() {
        let previous = (10u64, 100u64);
        let current = (11u64, 200u64);
        let path = "/etc/warden-protected.conf".to_string();
        let have: BTreeSet<(u64, u64)> = [previous].into_iter().collect();
        let want_keys: BTreeSet<(u64, u64)> = [current].into_iter().collect();
        let mut previous_paths = BTreeMap::new();
        previous_paths.insert(path.clone(), previous);
        let mut current_paths = BTreeMap::new();
        current_paths.insert(path.clone(), Some(current));

        assert_eq!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
            [previous].into_iter().collect(),
            "a tracked path now resolving to a wanted key on another device is overmount evidence"
        );

        // Same-device inode replacement is a normal rewrite, not an overmount:
        // the old key must be reaped so a stale policy cannot linger.
        current_paths.insert(path.clone(), Some((previous.0, 999)));
        assert!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths)
                .is_empty()
        );

        // Missing path, a path no longer tracked, and a current key that is not
        // wanted are all safe to reap.
        current_paths.insert(path.clone(), None);
        assert!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths)
                .is_empty()
        );
        assert!(
            stale_guard_keys_to_retain(&have, &want_keys, &BTreeMap::new(), &current_paths)
                .is_empty()
        );
        current_paths.insert(path, Some((11u64, 999)));
        assert!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths)
                .is_empty()
        );
    }

    #[test]
    fn w8_hi_04_previous_mapping_is_pinned_for_sticky_overmount_detection() {
        let key = (10u64, 100u64);
        let path = "/etc/shadow".to_string();
        let mut previous_paths = BTreeMap::new();
        previous_paths.insert(path.clone(), key);
        let have: BTreeSet<(u64, u64)> = [key].into_iter().collect();
        let want_keys: BTreeSet<(u64, u64)> = [(11u64, 200u64)].into_iter().collect();
        let mut current_paths = BTreeMap::new();
        current_paths.insert(path, Some((11u64, 200u64)));
        assert_eq!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
            [key].into_iter().collect()
        );
        // Once the path mapping is retained, a second tick with the same evidence
        // must keep reporting the same stale key (not forget it after one pass).
        assert_eq!(
            stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
            [key].into_iter().collect()
        );
    }

    #[test]
    fn the_perf_gate_refuses_only_when_both_facts_agree() {
        // The rule the kernel applies (kernel/events/core.c: the tracepoint/kprobe
        // case requires CAP_SYS_ADMIN while perf_event_paranoid > 1), measured on
        // Debian 13 / 6.12.107+deb13: paranoid=3 with CAP_BPF+CAP_PERFMON+
        // CAP_SYS_PTRACE+CAP_KILL → EACCES on the first attach; add CAP_SYS_ADMIN
        // → all 14 sensors and the 6 enforcing programs attach.
        for p in [2, 3, 4] {
            assert!(
                PerfGate::from_parts(Some(p), Some(false)).refuses_tracepoints(),
                "paranoid={p} without CAP_SYS_ADMIN is the refusal this preflight exists to name"
            );
        }
        assert!(
            PerfGate::from_parts(Some(4), Some(false)).refuses_tracepoints(),
            "the gate is `> 1`, not `== 3`: Ubuntu ships a patched 4 and it refuses too"
        );

        // Each way the answer can legitimately change…
        assert!(!PerfGate::from_parts(Some(1), Some(false)).refuses_tracepoints());
        assert!(!PerfGate::from_parts(Some(-1), Some(false)).refuses_tracepoints());
        assert!(!PerfGate::from_parts(Some(3), Some(true)).refuses_tracepoints());

        // …and each way it cannot be known. A preflight that guessed here would
        // refuse a start that was going to work, which is the false-negative class
        // doctor.rs's `State::Unreadable` exists to prevent.
        assert!(
            !PerfGate::from_parts(None, Some(false)).refuses_tracepoints(),
            "an unreadable knob is not a refusal"
        );
        assert!(
            !PerfGate::from_parts(Some(3), None).refuses_tracepoints(),
            "unreadable capabilities are not a refusal"
        );
    }

    #[test]
    fn the_gate_reads_this_host_and_refuses_exactly_when_the_kernel_would() {
        let g = PerfGate::read();
        // Both files are world-readable, so a None here is the parser's fault, not
        // the host's — which is the one way this test can be a real assertion.
        let paranoid = g
            .paranoid()
            .expect("kernel.perf_event_paranoid is readable and parses as an integer");
        assert!(
            (-1..=5).contains(&paranoid),
            "paranoid={paranoid} is not a value any kernel documents — the wrong file was read"
        );
        let admin = g
            .holds_sys_admin()
            .expect("/proc/self/status carries CapEff");
        assert_eq!(
            g.refuses_tracepoints(),
            paranoid > 1 && !admin,
            "the preflight and the kernel's rule must not be two different answers"
        );
    }

    #[test]
    fn the_refusal_sentence_names_the_knob_the_capability_and_both_remedies() {
        // An operator reads this once, in a journal line, while the host is
        // unprotected. It has to carry the whole answer.
        let s = PerfGate::from_parts(Some(3), Some(false)).explain();
        for needle in [
            "kernel.perf_event_paranoid is 3",
            "CAP_SYS_ADMIN",
            "CAP_PERFMON",
            "AmbientCapabilities",
            "kernel.perf_event_paranoid = 1",
        ] {
            assert!(s.contains(needle), "the sentence omits {needle}: {s}");
        }
    }

    #[test]
    fn the_worst_dropping_sensor_is_named() {
        // W2K-14 exists so the flood warning can answer "which sensor?" — the
        // largest per-kind loss is what the journal line prints.
        let mut c = SensorCounters::default();
        assert_eq!(c.worst_drop(), None, "nothing lost is not attributable");
        c.drops[Kind::Connect as usize] = 3;
        c.drops[Kind::File as usize] = 11;
        let (kind, n) = c.worst_drop().expect("a non-zero loss is attributable");
        assert_eq!(kind, Kind::File);
        assert_eq!(n, 11);
    }

    #[test]
    fn the_unused_slot_is_never_reported_as_a_sensor() {
        // Slot 0 is not an event kind. If it were ever mistaken for one, a kernel
        // that lost nothing would appear to have lost events on a sensor that does
        // not exist.
        let mut c = SensorCounters::default();
        c.drops[0] = 5;
        assert_eq!(c.worst_drop(), None);
    }

    #[test]
    fn every_decodable_kind_has_a_counter_slot() {
        // The kernel indexes both maps by `Kind as u32` and refuses to bump a slot
        // outside the bound, so a kind that outran KIND_SLOTS would stop being
        // counted while still being decoded normally in userspace — invisible loss
        // of the exact kind W-02 was added to make visible.
        for kind in Kind::ALL {
            let slot = kind as usize;
            assert!(
                slot > 0 && slot < KIND_SLOTS,
                "kind {kind:?} ({slot}) has no counter slot (KIND_SLOTS = {KIND_SLOTS})"
            );
            assert_eq!(
                Kind::from_u32(slot as u32),
                Some(kind),
                "the wire number for {kind:?} drifted from its discriminant"
            );
        }
    }

    #[test]
    fn partial_lsm_attachment_is_never_reported_as_complete() {
        let mut coverage = LsmCoverage::new();
        assert!(!coverage.complete());
        assert_eq!(
            coverage.state(LSM_PROGRAMS[0].0),
            LsmHookState::NotAttempted
        );
        for (prog, _) in LSM_PROGRAMS.iter().take(6) {
            coverage.set(prog, LsmHookState::Attaching);
            coverage.set(prog, LsmHookState::Attached);
        }
        coverage.set(LSM_PROGRAMS[6].0, LsmHookState::Failed);
        assert_eq!(coverage.attached_count(), 6);
        assert!(
            !coverage.complete(),
            "six of seven hooks is not full coverage"
        );
        assert!(coverage.summary().contains("6/7"));
        coverage.set(LSM_PROGRAMS[6].0, LsmHookState::Attached);
        assert!(coverage.complete());
    }

    #[test]
    fn failed_lsm_rollback_is_recorded_as_unknown_not_healthy() {
        let mut coverage = LsmCoverage::new();
        coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Attaching);
        coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Attached);
        coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Unknown);
        coverage.fail_rest(LsmHookState::NotAttempted);
        coverage.reason = Some("rollback failed".into());
        assert!(!coverage.complete());
        assert_eq!(coverage.state(LSM_PROGRAMS[0].0), LsmHookState::Unknown);
        assert!(coverage.summary().contains("UNKNOWN"));
    }

    #[test]
    fn a_missing_optional_network_half_invalidates_only_its_pair() {
        let mut hooks = NetworkHookCoverage::default();
        hooks.set("connect_start", LsmHookState::Attached);
        hooks.set("connect_result", LsmHookState::Failed);
        hooks.set("accept_start", LsmHookState::Attached);
        hooks.set("accept_flow", LsmHookState::Attached);
        assert!(!hooks.connect_pair_complete());
        assert!(hooks.accept_pair_complete());
        assert_eq!(hooks.attached_count(), 3);
    }

    // ── Phase 5: bounded, read-only BPF reconciliation ────────────────────

    fn snapshot(program_ids: &[u32], link_ids: &[(u32, u32)]) -> BpfSnapshot {
        BpfSnapshot {
            programs: program_ids
                .iter()
                .map(|id| ObservedProgram {
                    id: *id,
                    name: Some(format!("warden_hook_{id}")),
                })
                .collect(),
            links: link_ids
                .iter()
                .map(|(id, prog_id)| ObservedLink {
                    id: *id,
                    prog_id: *prog_id,
                })
                .collect(),
            // Unit fixtures that do not exercise maps explicitly carry a
            // complete empty identity, matching their empty map manifest.
            // Identity-specific tests replace this with fd-derived ids.
            map_identity: MapIdentitySnapshot {
                maps: Vec::new(),
                complete: true,
            },
            ..BpfSnapshot::default()
        }
    }

    #[test]
    fn an_unchanged_inventory_matches_without_any_claim_of_repair() {
        let expected = snapshot(&[10, 11], &[(100, 10), (101, 11)]);
        let report = reconcile_bpf(&expected, &expected);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(report.links_verdict, BpfReconciliationVerdict::Matched);
        assert!(report.missing_programs.is_empty() && report.unexpected_programs.is_empty());
        assert!(report.missing_links.is_empty() && report.unexpected_links.is_empty());
        let claims = report.claims();
        assert!(!claims[0].degraded && !claims[1].degraded);
        assert!(claims[0].required && claims[1].required);
        assert!(report.summary().contains("read-only"));
    }

    #[test]
    fn a_missing_program_is_measured_drift_identified_by_id() {
        let expected = snapshot(&[10, 11], &[(100, 10)]);
        let observed = snapshot(&[10], &[(100, 10)]);
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.links_verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(report.missing_programs, vec![11]);
        assert!(report.claims()[0].degraded);
        assert!(!report.claims()[1].degraded);
        assert!(report.summary().contains("1 missing"));
    }

    #[test]
    fn a_new_warden_program_is_drift_but_an_unrelated_program_is_not() {
        let expected = snapshot(&[10], &[]);
        let mut observed = snapshot(&[10], &[]);
        // Another process's BPF program with a different name is out of scope.
        observed.programs.push(ObservedProgram {
            id: 99,
            name: Some("other_agent_prog".into()),
        });
        assert_eq!(
            reconcile_bpf(&expected, &observed).verdict,
            BpfReconciliationVerdict::Matched
        );
        // A Warden-named program that was not captured at attach is drift.
        observed.programs.push(ObservedProgram {
            id: 100,
            name: Some("warden_unexpected".into()),
        });
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.unexpected_programs, vec![100]);
        assert!(!report.summary().contains("warden_unexpected"));
    }

    #[test]
    fn a_missing_link_is_drift_scoped_to_our_programs() {
        let expected = snapshot(&[10], &[(100, 10), (101, 10)]);
        let observed = snapshot(&[10], &[(100, 10)]);
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(report.links_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.missing_links, vec![101]);
        assert!(report.claims()[1].degraded);

        // A link belonging to somebody else's program must not be in scope.
        let mut unrelated = snapshot(&[10], &[(100, 10), (101, 10)]);
        unrelated.links.push(ObservedLink {
            id: 500,
            prog_id: 77,
        });
        let report = reconcile_bpf(&expected, &unrelated);
        assert_eq!(report.unexpected_links, Vec::<u32>::new());
        assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);
    }

    #[test]
    fn an_unreadable_walk_is_unavailable_never_an_empty_clean_inventory() {
        let expected = snapshot(&[10], &[(100, 10)]);
        let observed = BpfSnapshot {
            program_iteration_failed: true,
            link_iteration_failed: true,
            ..Default::default()
        };
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Unavailable);
        assert_eq!(
            report.programs_verdict,
            BpfReconciliationVerdict::Unavailable
        );
        assert_eq!(report.links_verdict, BpfReconciliationVerdict::Unavailable);
        // An empty snapshot cannot prove that an expected hook vanished.
        assert!(report.missing_programs.is_empty() && report.missing_links.is_empty());
        let claims = report.claims();
        assert_eq!(
            claims[0].status,
            crate::telemetry::MeasurementStatus::Unknown
        );
        assert_eq!(
            claims[1].status,
            crate::telemetry::MeasurementStatus::Unknown
        );
    }

    #[test]
    fn a_truncated_walk_cannot_produce_matched_even_if_it_looks_clean() {
        let expected = snapshot(&[10], &[(100, 10)]);
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.programs_omitted_at_least = 1;
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(
            report.programs_verdict,
            BpfReconciliationVerdict::Incomplete
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Incomplete);
        assert!(report.missing_programs.is_empty());

        // Truncation suppresses INFERRED absence: a missing expected id cannot
        // be distinguished from an omitted one.
        let mut absent = observed.clone();
        absent.programs = snapshot(&[], &[]).programs;
        let report = reconcile_bpf(&expected, &absent);
        assert_eq!(
            report.programs_verdict,
            BpfReconciliationVerdict::Incomplete
        );
        assert!(report.missing_programs.is_empty());

        // An explicitly SEEN extra id is a fact we hold even in a truncated
        // walk, and measured drift outranks the unreadable dimension.
        observed.programs.push(ObservedProgram {
            id: 999,
            name: Some("warden_extra".into()),
        });
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    }

    #[test]
    fn capture_scope_drops_other_agents_programs_and_links() {
        let mut raw = snapshot(&[10], &[(100, 10)]);
        raw.programs.push(ObservedProgram {
            id: 77,
            name: Some("other_agent_prog".into()),
        });
        raw.links.push(ObservedLink {
            id: 500,
            prog_id: 77,
        });
        // Limits survive scoping: removing entries is not the same as having
        // read a complete inventory.
        raw.links_omitted_at_least = 2;
        let scoped = warden_scoped(&raw);
        assert_eq!(scoped.programs.len(), 1);
        assert_eq!(scoped.links.len(), 1);
        assert_eq!(scoped.links_omitted_at_least, 2);
        assert!(!scoped.links_complete());
        assert_eq!(
            reconcile_bpf(&scoped, &scoped).links_verdict,
            BpfReconciliationVerdict::Incomplete
        );
    }

    #[test]
    fn the_snapshot_is_bounded_and_accounts_for_what_it_did_not_keep() {
        let mut raw = BpfSnapshot::default();
        for id in 0..(BPF_SNAPSHOT_MAX as u32 + 3) {
            raw.programs.push(ObservedProgram {
                id,
                name: Some(format!("warden_{id}")),
            });
        }
        assert_eq!(raw.programs.len(), BPF_SNAPSHOT_MAX + 3);
        // The reduction keeps its own bound; a caller that supplies more than
        // the bound is explicitly marked incomplete rather than silently cut.
        let mut counted = BpfSnapshot::default();
        for (index, p) in raw.programs.iter().enumerate() {
            if index >= BPF_SNAPSHOT_MAX {
                counted.programs_omitted_at_least += 1;
                break;
            }
            counted.programs.push(p.clone());
        }
        assert_eq!(counted.programs.len(), BPF_SNAPSHOT_MAX);
        assert_eq!(counted.programs_omitted_at_least, 1);
        assert!(!counted.programs_complete());
    }

    fn shape(map_type: u32, key: u32, value: u32, max: u32, flags: u32) -> MapShape {
        MapShape {
            map_type: Some(map_type),
            key_size: key,
            value_size: value,
            max_entries: max,
            flags,
        }
    }

    fn map(id: u32, name: &str, shape: MapShape) -> ObservedMap {
        ObservedMap {
            id,
            name: Some(name.to_string()),
            shape,
        }
    }

    #[test]
    fn a_link_that_keeps_its_id_but_changes_program_is_not_matched() {
        // Both program ids are expected, so the program dimension stays clean;
        // only the Link→Program relationship changed.
        let expected = snapshot(&[10, 11], &[(100, 10)]);
        let observed = snapshot(&[10, 11], &[(100, 11)]);
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
        // The id-set comparison is clean, but the link dimension must not be:
        // identity includes the parent program, so this is measured drift.
        assert_eq!(report.links_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(
            report.link_identity_verdict,
            BpfReconciliationVerdict::Drift
        );
        assert_eq!(
            report.link_program_drifts,
            vec![LinkProgramDrift {
                link_id: 100,
                expected_prog_id: 10,
                observed_prog_id: 11,
            }]
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
        assert!(report.claims()[2].degraded);
    }

    #[test]
    fn contradictory_link_identity_is_reported_not_silently_deduplicated() {
        let expected = snapshot(&[10, 11], &[(100, 10)]);
        let mut observed = snapshot(&[10, 11], &[(100, 10)]);
        observed.links.push(ObservedLink {
            id: 100,
            prog_id: 11,
        });
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.duplicate_link_ids, vec![100]);
        assert_eq!(
            report.link_identity_verdict,
            BpfReconciliationVerdict::Drift
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    }

    #[test]
    fn map_shape_mismatch_and_missing_map_are_measured_drift() {
        let good = shape(1, 4, 8, 16, 0);
        let changed = shape(1, 4, 16, 16, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![
            map(1, "events", good.clone()),
            map(2, "runtime_cfg", good.clone()),
        ];
        expected.map_identity = MapIdentitySnapshot {
            maps: expected.maps.clone(),
            complete: true,
        };
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.maps = vec![map(9, "events", changed)];
        let report = reconcile_bpf(&expected, &observed);
        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.missing_maps, vec!["runtime_cfg"]);
        assert_eq!(report.map_shape_mismatches, vec!["events"]);
        assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
        assert!(
            !report.map_ownership_limited,
            "fd-derived ids were captured, so ownership is not LIMITED"
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    }

    #[test]
    fn kernel_bpf_obj_name_truncates_to_15_bytes_for_map_reconciliation() {
        assert_eq!(kernel_bpf_obj_name("events"), "events");
        assert_eq!(kernel_bpf_obj_name("connect_pending"), "connect_pending");
        assert_eq!(kernel_bpf_obj_name("net_volume_stats"), "net_volume_stat");
    }

    #[test]
    fn only_warden_shaped_unexpected_maps_are_claimed_as_ours() {
        let good = shape(1, 4, 8, 16, 0);
        let mut snapshot_base = snapshot(&[10], &[(100, 10)]);
        snapshot_base.maps = vec![map(1, "events", good.clone())];
        snapshot_base.map_identity = MapIdentitySnapshot {
            maps: snapshot_base.maps.clone(),
            complete: true,
        };
        let mut observed = snapshot_base.clone();
        observed.maps.push(map(9, "other_agent_map", good.clone()));
        let report = reconcile_bpf(&snapshot_base, &observed);
        assert!(report.unexpected_maps.is_empty());
        assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);

        observed.maps.push(map(10, "warden_foreign_map", good));
        let report = reconcile_bpf(&snapshot_base, &observed);
        assert_eq!(report.unexpected_maps, vec!["warden_foreign_map"]);
        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Drift);
    }

    #[test]
    fn map_enumeration_failure_and_truncation_are_never_matched() {
        let good = shape(1, 4, 8, 16, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![map(1, "events", good.clone())];
        expected.map_identity = MapIdentitySnapshot {
            maps: expected.maps.clone(),
            complete: true,
        };

        let mut failed = expected.clone();
        failed.map_iteration_failed = true;
        let report = reconcile_bpf(&expected, &failed);
        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Unavailable);
        assert!(report.missing_maps.is_empty());

        let mut truncated = expected.clone();
        truncated.maps_omitted_at_least = 1;
        let report = reconcile_bpf(&expected, &truncated);
        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Incomplete);
        assert!(!report.claims()[3].degraded);
        assert_eq!(
            report.claims()[3].status,
            crate::telemetry::MeasurementStatus::Unknown
        );
    }

    #[test]
    fn an_unparseable_expected_map_manifest_is_unavailable_not_clean() {
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.map_definition_failed = true;
        let report = reconcile_bpf(&expected, &expected);
        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Unavailable);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Unavailable);
    }

    #[test]
    fn an_same_named_map_with_a_different_id_is_identity_drift() {
        let good = shape(1, 4, 8, 16, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![map(1, "events", good.clone())];
        expected.map_identity = MapIdentitySnapshot {
            maps: expected.maps.clone(),
            complete: true,
        };
        // Name and shape line up, so the inventory dimension is clean. The id
        // is different, which means this is not the map Warden loaded.
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.maps = vec![map(9, "events", good)];

        let report = reconcile_bpf(&expected, &observed);

        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(
            report.map_identity_drifts,
            vec![MapIdentityDrift {
                id: 1,
                expected_name: "events".to_string(),
                observed_name: None,
                shape_changed: false,
            }]
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    }

    #[test]
    fn an_unproven_map_identity_can_never_produce_an_overall_match() {
        let good = shape(1, 4, 8, 16, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![map(1, "events", good.clone())];
        // Deliberately not captured: the snapshot timestamp is older than the
        // identity proof. Inventory and identity must not be conflated.
        expected.map_identity = MapIdentitySnapshot::default();
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.maps = vec![map(1, "events", good)];

        let report = reconcile_bpf(&expected, &observed);

        assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Matched);
        assert_eq!(
            report.map_identity_verdict,
            BpfReconciliationVerdict::Unknown
        );
        assert!(report.map_ownership_limited);
        assert_eq!(report.verdict, BpfReconciliationVerdict::Unknown);
        assert_eq!(
            report.claims()[4].status,
            crate::telemetry::MeasurementStatus::Unknown
        );
        assert!(report.claims()[4].required);
    }

    #[test]
    fn a_reused_map_id_is_drift_even_when_the_name_looks_familiar() {
        let good = shape(1, 4, 8, 16, 0);
        let other = shape(2, 4, 4, 8, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![map(1, "events", good.clone())];
        expected.map_identity = MapIdentitySnapshot {
            maps: expected.maps.clone(),
            complete: true,
        };
        // The captured id is now a hash map under a different name. Name
        // grouping would report both sides as "missing" and "unexpected";
        // identity names the exact id reuse.
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.maps = vec![map(1, "reused", other)];

        let report = reconcile_bpf(&expected, &observed);

        assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(report.map_identity_drifts.len(), 1);
        assert_eq!(report.map_identity_drifts[0].id, 1);
        assert_eq!(
            report.map_identity_drifts[0].observed_name.as_deref(),
            Some("reused")
        );
        assert!(report.map_identity_drifts[0].shape_changed);
    }

    #[test]
    fn a_truncated_walk_cannot_turn_a_missing_map_id_into_drift_or_match() {
        let good = shape(1, 4, 8, 16, 0);
        let mut expected = snapshot(&[10], &[(100, 10)]);
        expected.maps = vec![map(1, "events", good.clone())];
        expected.map_identity = MapIdentitySnapshot {
            maps: expected.maps.clone(),
            complete: true,
        };
        let mut observed = snapshot(&[10], &[(100, 10)]);
        observed.maps_omitted_at_least = 1;

        let report = reconcile_bpf(&expected, &observed);

        assert!(
            report.map_identity_drifts.is_empty(),
            "absence cannot be inferred from a truncated walk"
        );
        assert_eq!(
            report.map_identity_verdict,
            BpfReconciliationVerdict::Incomplete
        );
        assert_eq!(report.verdict, BpfReconciliationVerdict::Incomplete);
    }

    #[test]
    fn the_report_advertises_read_only_behavior_only() {
        let expected = snapshot(&[10], &[(100, 10)]);
        let report = reconcile_bpf(&expected, &expected);
        let summary = report.summary();
        assert!(summary.contains("read-only"));
        assert!(summary.contains("no automatic repair"));
    }

    #[test]
    fn rasa_087_detached_cgroup_link_triggers_drift_only_when_owned_by_warden() {
        let expected = snapshot(&[10], &[(100, 10)]);

        let mut foreign_detached = snapshot(&[10], &[(100, 10)]);
        foreign_detached.links.push(ObservedLink {
            id: 999,
            prog_id: 9999,
        });
        foreign_detached.detached_cgroup_links.push(999);
        let foreign_report = reconcile_bpf(&expected, &foreign_detached);
        assert_eq!(
            foreign_report.links_verdict,
            BpfReconciliationVerdict::Matched
        );
        assert!(foreign_report.detached_cgroup_links.is_empty());

        let mut own_detached = snapshot(&[10], &[(100, 10)]);
        own_detached.detached_cgroup_links.push(100);
        let own_report = reconcile_bpf(&expected, &own_detached);
        assert_eq!(own_report.links_verdict, BpfReconciliationVerdict::Drift);
        assert_eq!(own_report.detached_cgroup_links, vec![100]);
    }
}

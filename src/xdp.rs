//! Phase 3 (V3): Line-rate XDP wire shield, anti-lockout LPM allowlist,
//! dynamic/static TTL shunning, per-IP LRU rate-limiting, and stateless
//! IPv4 TCP SYNPROXY controller.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{bail, Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::MapData;
use aya::programs::{xdp::XdpLinkId, Xdp, XdpFlags};
use aya::Pod;

/// Maximum LPM entries in `xdp_allow_v4` / `xdp_allow_v6` (matches `bpf/warden.h`).
pub const WARDEN_XDP_ALLOW_MAX: usize = 4096;
/// Maximum LPM entries in `xdp_shun_v4` / `xdp_shun_v6` (matches `bpf/warden.h`).
pub const WARDEN_XDP_SHUN_MAX: usize = 65536;
/// Number of per-CPU stat counters in `xdp_stats` (matches `bpf/warden.h`).
#[allow(dead_code)]
pub const WARDEN_XDP_STATS_LEN: usize = 10;

/// Slot index in kernel `runtime_cfg` for XDP mode (`0=disabled`, `1=shadow`, `2=armed`).
pub const CFG_XDP_MODE: u32 = 18;
/// Slot index in kernel `runtime_cfg` for stateless IPv4 TCP SYNPROXY arm (`0=off`, `1=armed`).
pub const CFG_XDP_SYNPROXY_ARM: u32 = 19;

pub const SHUN_REASON_CONFIG: u32 = 1;
pub const SHUN_REASON_QUARANTINE: u32 = 2;
#[allow(dead_code)]
pub const SHUN_REASON_AUTO: u32 = 3;
pub const SHUN_REASON_CONTAINMENT: u32 = 4;

/// XDP operational gate stored in `runtime_cfg[CFG_XDP_MODE]`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpMode {
    #[default]
    Disabled,
    Shadow,
    Armed,
}

impl XdpMode {
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::Shadow => 1,
            Self::Armed => 2,
        }
    }

    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Shadow,
            2 => Self::Armed,
            _ => Self::Disabled,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Shadow => "shadow",
            Self::Armed => "armed",
        }
    }
}

impl std::fmt::Display for XdpMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Requested XDP attach preference from config.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpAttachModePref {
    #[default]
    Native,
    Offload,
}

/// Observed kernel/NIC attach mode after probe + attach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XdpAttachKind {
    Offload,
    NativeDrv,
    GenericSkb,
}

impl XdpAttachKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offload => "xdpoffload",
            Self::NativeDrv => "xdpdrv",
            Self::GenericSkb => "xdpgeneric_degraded",
        }
    }

    #[allow(dead_code)]
    pub fn is_degraded(self) -> bool {
        matches!(self, Self::GenericSkb)
    }
}

impl std::fmt::Display for XdpAttachKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ABI mirror of `struct warden_xdp_cfg` in `bpf/warden.h` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XdpPolicyCfg {
    pub cookie_secret_cur: u64,
    pub cookie_secret_prev: u64,
    pub rate_pps: u32,
    pub burst_pkts: u32,
    pub synproxy_flags: u32,
    pub epoch: u32,
}

// SAFETY: `XdpPolicyCfg` is `#[repr(C)]` plain old data with no padding holes
// (2*u64 + 4*u32 = 32 bytes) matching `struct warden_xdp_cfg`.
unsafe impl Pod for XdpPolicyCfg {}

/// ABI mirror of `struct warden_xdp_shun_val` in `bpf/warden.h` (16 bytes).
///
/// `prefixlen` records the LPM trie prefix length of the key that owns this
/// value. The XDP shun fallback reads it to jump to the next less-specific
/// prefix after an expired match instead of probing a fixed ladder that could
/// skip active intermediate CIDRs (H-03).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XdpShunVal {
    pub expires_ns: u64,
    pub reason: u32,
    pub prefixlen: u32,
}

// SAFETY: `XdpShunVal` is `#[repr(C)]` plain old data with no padding holes
// (1*u64 + 2*u32 = 16 bytes) matching `struct warden_xdp_shun_val`.
unsafe impl Pod for XdpShunVal {}

/// ABI mirror of `struct warden_xdp_rl_state` in `bpf/warden.h` (32 bytes).
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XdpRlState {
    pub last_ns: u64,
    pub tokens_q16: u64,
    pub blocked_pkts: u64,
    pub total_pkts: u64,
}

// SAFETY: `XdpRlState` is `#[repr(C)]` plain old data (4*u64 = 32 bytes).
unsafe impl Pod for XdpRlState {}

/// Aggregated per-CPU counters read from kernel `xdp_stats` map.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XdpStats {
    pub rx_total: u64,
    pub pass_allowlist: u64,
    pub pass_normal: u64,
    pub shadow_would_drop: u64,
    pub drop_shun: u64,
    pub drop_ratelimit: u64,
    pub drop_malformed: u64,
    pub tx_synack: u64,
    pub syn_cookie_ok: u64,
    pub drop_bad_cookie: u64,
}

impl XdpStats {
    pub fn total_dropped(&self) -> u64 {
        self.drop_shun
            .saturating_add(self.drop_ratelimit)
            .saturating_add(self.drop_malformed)
            .saturating_add(self.drop_bad_cookie)
    }
}

/// NIC metadata discovered from sysfs before XDP attachment or in `doctor`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XdpInterfaceReport {
    pub name: String,
    pub driver: String,
    pub rx_queues: usize,
    pub operstate: String,
    pub is_virtual: bool,
    pub likely_native_xdp: bool,
}

/// Drivers known to ship native `ndo_bpf` XDP support in mainline Linux.
const KNOWN_NATIVE_XDP_DRIVERS: &[&str] = &[
    "ixgbe",
    "i40e",
    "ice",
    "igb",
    "igc",
    "mlx5_core",
    "mlx4_en",
    "ena",
    "bnxt_en",
    "virtio_net",
    "veth",
    "tun",
    "aqc111",
    "atlantic",
    "r8169",
    "tg3",
    "e1000e",
    "vmxnet3",
    "hv_netvsc",
    "mana",
];

/// Validates a Linux network interface name syntactically (`IFNAMSIZ` < 16).
pub fn validate_iface_name(iface: &str) -> Result<()> {
    if iface.is_empty() {
        bail!("XDP interface name must not be empty");
    }
    if iface.len() >= 16 {
        bail!("XDP interface name {iface:?} exceeds Linux IFNAMSIZ (15 bytes)");
    }
    if iface == "." || iface == ".." {
        bail!("XDP interface name must not be '.' or '..'");
    }
    if !iface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        bail!("XDP interface name {iface:?} contains disallowed characters");
    }
    Ok(())
}

/// Reads NIC driver name, RX queue count, and operstate from `/sys/class/net/<iface>`.
pub fn inspect_interface(iface: &str) -> Result<XdpInterfaceReport> {
    inspect_interface_under(Path::new("/sys/class/net"), iface)
}

pub(crate) fn inspect_interface_under(net_root: &Path, iface: &str) -> Result<XdpInterfaceReport> {
    validate_iface_name(iface)?;
    let iface_dir = net_root.join(iface);
    if !iface_dir.exists() {
        bail!(
            "network interface {iface:?} not present under {}",
            net_root.display()
        );
    }

    let operstate = fs::read_to_string(iface_dir.join("operstate"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let driver_link = iface_dir.join("device/driver");
    let (driver, is_virtual) = match fs::read_link(&driver_link) {
        Ok(target) => {
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
            (name, false)
        }
        Err(_) => {
            // Virtual interfaces like veth/bridge/dummy have no PCI device/driver link;
            // check uevent DEVTYPE if present.
            let uevent = fs::read_to_string(iface_dir.join("uevent")).unwrap_or_default();
            let devtype = uevent
                .lines()
                .find_map(|l| l.strip_prefix("DEVTYPE="))
                .map(str::trim)
                .unwrap_or("virtual");
            (devtype.to_string(), true)
        }
    };

    let rx_queues = fs::read_dir(iface_dir.join("queues"))
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("rx-"))
        })
        .count();

    let likely_native_xdp = KNOWN_NATIVE_XDP_DRIVERS.contains(&driver.as_str()) || !is_virtual;

    Ok(XdpInterfaceReport {
        name: iface.to_string(),
        driver,
        rx_queues,
        operstate,
        is_virtual,
        likely_native_xdp,
    })
}

/// Attaches `warden_xdp_shield` to a single network interface.
///
/// Honors driver/hardware attachment strictly unless `allow_generic_fallback` is
/// explicitly enabled. Never falls back silently to slow `SKB_MODE`.
pub fn attach_xdp_interface(
    prog: &mut Xdp,
    iface: &str,
    pref: XdpAttachModePref,
    allow_generic_fallback: bool,
) -> Result<(XdpLinkId, XdpAttachKind)> {
    validate_iface_name(iface)?;
    if let Ok(rep) = inspect_interface(iface) {
        log::info!(
            "xdp: inspecting iface={} driver={} rx_queues={} operstate={}",
            rep.name,
            rep.driver,
            rep.rx_queues,
            rep.operstate
        );
    }

    match pref {
        XdpAttachModePref::Offload => {
            match prog.attach(iface, XdpFlags::HW_MODE) {
                Ok(id) => Ok((id, XdpAttachKind::Offload)),
                Err(hw_err) => {
                    log::warn!(
                        "xdp: hardware offload attach failed on iface={iface} ({hw_err}); trying native DRV_MODE"
                    );
                    if let Ok(id) = prog.attach(iface, XdpFlags::DRV_MODE) {
                        return Ok((id, XdpAttachKind::NativeDrv));
                    }
                    if allow_generic_fallback {
                        let id = prog.attach(iface, XdpFlags::SKB_MODE).with_context(|| {
                            format!("attaching XDP SKB_MODE fallback to {iface} after offload+drv failed")
                        })?;
                        log::warn!(
                            "xdp: attached iface={iface} in generic SKB mode (xdpgeneric_degraded)"
                        );
                        return Ok((id, XdpAttachKind::GenericSkb));
                    }
                    Err(hw_err).with_context(|| {
                        format!(
                            "XDP offload/driver attach failed on {iface} and allow_generic_fallback=false"
                        )
                    })
                }
            }
        }
        XdpAttachModePref::Native => match prog.attach(iface, XdpFlags::DRV_MODE) {
            Ok(id) => Ok((id, XdpAttachKind::NativeDrv)),
            Err(drv_err) => {
                if allow_generic_fallback {
                    let id = prog.attach(iface, XdpFlags::SKB_MODE).with_context(|| {
                        format!("attaching XDP SKB_MODE fallback to {iface}: drv_err={drv_err}")
                    })?;
                    log::warn!(
                        "xdp: native DRV_MODE failed on iface={iface} ({drv_err}); fell back to xdpgeneric_degraded"
                    );
                    Ok((id, XdpAttachKind::GenericSkb))
                } else {
                    Err(drv_err).with_context(|| {
                        format!(
                            "native XDP DRV_MODE attach failed on {iface} (set allow_generic_fallback=true to permit slow SKB mode)"
                        )
                    })
                }
            }
        },
    }
}

/// Normalized IPv4/IPv6 CIDR network with host bits masked off.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CidrNet {
    V4([u8; 4], u32),
    V6([u8; 16], u32),
}

pub fn mask_v4(ip: Ipv4Addr, prefix: u32) -> Result<[u8; 4]> {
    if prefix > 32 {
        bail!("invalid IPv4 CIDR prefix length {prefix}");
    }
    let raw = u32::from(ip);
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Ok((raw & mask).to_be_bytes())
}

pub fn mask_v6(ip: Ipv6Addr, prefix: u32) -> Result<[u8; 16]> {
    if prefix > 128 {
        bail!("invalid IPv6 CIDR prefix length {prefix}");
    }
    let raw = u128::from(ip);
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    Ok((raw & mask).to_be_bytes())
}

/// W8-H09: Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into native `IpAddr::V4`
/// so dual-stack sockets target `xdp_shun_v4` / `xdp_allow_v4` and loopback checks hold.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// W8-H09: Unwrap IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/96..=128`) into native `CidrNet::V4`.
pub fn canonicalize_cidr(cidr: CidrNet) -> CidrNet {
    match cidr {
        CidrNet::V6(octets, prefix) if prefix >= 96 => {
            let v6 = Ipv6Addr::from(octets);
            if let Some(v4) = v6.to_ipv4_mapped() {
                let p4 = prefix - 96;
                if let Ok(m4) = mask_v4(v4, p4) {
                    return CidrNet::V4(m4, p4);
                }
            }
            CidrNet::V6(octets, prefix)
        }
        other => other,
    }
}

/// Parses either `"10.0.0.0/8"`, `"192.0.2.5"` (defaults to `/32` or `/128`), or IPv6 CIDR.
pub fn parse_cidr(spec: &str) -> Result<CidrNet> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("empty CIDR entry");
    }
    match trimmed.split_once('/') {
        Some((addr_str, prefix_str)) => {
            let ip: IpAddr = addr_str
                .parse()
                .with_context(|| format!("invalid IP address in CIDR {trimmed:?}"))?;
            let prefix: u32 = prefix_str
                .parse()
                .with_context(|| format!("invalid prefix length in CIDR {trimmed:?}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(CidrNet::V4(mask_v4(v4, prefix)?, prefix)),
                IpAddr::V6(v6) => Ok(canonicalize_cidr(CidrNet::V6(mask_v6(v6, prefix)?, prefix))),
            }
        }
        None => {
            let ip: IpAddr = trimmed
                .parse()
                .with_context(|| format!("invalid IP address {trimmed:?}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(CidrNet::V4(v4.octets(), 32)),
                IpAddr::V6(v6) => Ok(canonicalize_cidr(CidrNet::V6(v6.octets(), 128))),
            }
        }
    }
}

/// Mandatory anti-lockout CIDRs that can never be shunned by XDP (`127.0.0.0/8`, `::1/128`).
pub fn mandatory_anti_lockout_cidrs() -> [CidrNet; 2] {
    [
        CidrNet::V4([127, 0, 0, 0], 8),
        CidrNet::V6(Ipv6Addr::LOCALHOST.octets(), 128),
    ]
}

pub type XdpAllowV4Key = ([u8; 4], u32);
pub type XdpAllowV6Key = ([u8; 16], u32);
pub type XdpAllowV4Set = HashSet<XdpAllowV4Key>;
pub type XdpAllowV6Set = HashSet<XdpAllowV6Key>;
type XdpAllowV4Map = HashMap<XdpAllowV4Key, u32>;
type XdpAllowV6Map = HashMap<XdpAllowV6Key, u32>;
type XdpAllowV4Upsert = (XdpAllowV4Key, u32);
type XdpAllowV6Upsert = (XdpAllowV6Key, u32);
type XdpAllowV4Applied = (XdpAllowV4Key, Option<u32>);
type XdpAllowV6Applied = (XdpAllowV6Key, Option<u32>);
type XdpAllowV4Removed = (XdpAllowV4Key, u32);
type XdpAllowV6Removed = (XdpAllowV6Key, u32);
type XdpShunV4Map = HashMap<XdpAllowV4Key, XdpShunVal>;
type XdpShunV6Map = HashMap<XdpAllowV6Key, XdpShunVal>;

/// Splits user-configured allowlist CIDRs plus protected infrastructure IPs
/// (loopback, control-plane endpoints) into deduplicated V4/V6 LPM sets.
pub fn build_allow_sets(
    configured_cidrs: &[String],
    infra_ips: &[IpAddr],
) -> Result<(XdpAllowV4Set, XdpAllowV6Set)> {
    let mut v4 = HashSet::new();
    let mut v6 = HashSet::new();

    for net in mandatory_anti_lockout_cidrs() {
        match net {
            CidrNet::V4(a, p) => {
                v4.insert((a, p));
            }
            CidrNet::V6(a, p) => {
                v6.insert((a, p));
            }
        }
    }

    for ip in infra_ips {
        match canonicalize_ip(*ip) {
            IpAddr::V4(addr) => {
                v4.insert((addr.octets(), 32));
            }
            IpAddr::V6(addr) => {
                v6.insert((addr.octets(), 128));
            }
        }
    }

    for raw in configured_cidrs {
        match parse_cidr(raw)? {
            CidrNet::V4(a, p) => {
                v4.insert((a, p));
            }
            CidrNet::V6(a, p) => {
                v6.insert((a, p));
            }
        }
    }

    if v4.len() > WARDEN_XDP_ALLOW_MAX {
        bail!(
            "XDP IPv4 allowlist exceeds kernel map capacity ({} > {WARDEN_XDP_ALLOW_MAX})",
            v4.len()
        );
    }
    if v6.len() > WARDEN_XDP_ALLOW_MAX {
        bail!(
            "XDP IPv6 allowlist exceeds kernel map capacity ({} > {WARDEN_XDP_ALLOW_MAX})",
            v6.len()
        );
    }

    Ok((v4, v6))
}

/// W8-HI-05: Role bitmask matching `WARDEN_XDP_ALLOW_*` in `bpf/warden.h`.
pub const WARDEN_XDP_ALLOW_NORMAL: u32 = 0x1;
pub const WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE: u32 = 0x2;

/// Transactional userspace mirror of `xdp_allow_v4` / `xdp_allow_v6`.
#[derive(Debug, Default)]
pub struct XdpAllowState {
    v4: XdpAllowV4Map,
    v6: XdpAllowV6Map,
    base_v4: XdpAllowV4Set,
    base_v6: XdpAllowV6Set,
    extra_v4: XdpAllowV4Set,
    extra_v6: XdpAllowV6Set,
}

/// Minimal allowlist map abstraction so `XdpAllowState` rollback semantics can
/// be exercised with fault-injecting fake maps in unit tests.
trait XdpAllowMap<K> {
    fn allow_insert(&mut self, prefix: u32, addr: K, value: u32) -> Result<()>;
    fn allow_remove(&mut self, prefix: u32, addr: K) -> Result<()>;
}

impl XdpAllowMap<[u8; 4]> for LpmTrie<MapData, [u8; 4], u32> {
    fn allow_insert(&mut self, prefix: u32, addr: [u8; 4], value: u32) -> Result<()> {
        self.insert(&LpmKey::new(prefix, addr), value, 0)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("inserting xdp_allow_v4/{prefix}"))
    }

    fn allow_remove(&mut self, prefix: u32, addr: [u8; 4]) -> Result<()> {
        self.remove(&LpmKey::new(prefix, addr))
            .map_err(anyhow::Error::from)
            .with_context(|| format!("removing xdp_allow_v4/{prefix}"))
    }
}

impl XdpAllowMap<[u8; 16]> for LpmTrie<MapData, [u8; 16], u32> {
    fn allow_insert(&mut self, prefix: u32, addr: [u8; 16], value: u32) -> Result<()> {
        self.insert(&LpmKey::new(prefix, addr), value, 0)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("inserting xdp_allow_v6/{prefix}"))
    }

    fn allow_remove(&mut self, prefix: u32, addr: [u8; 16]) -> Result<()> {
        self.remove(&LpmKey::new(prefix, addr))
            .map_err(anyhow::Error::from)
            .with_context(|| format!("removing xdp_allow_v6/{prefix}"))
    }
}

fn rollback_allow_upserts<M4, M6>(
    v4_map: &mut M4,
    v6_map: &mut M6,
    applied_v4: &[XdpAllowV4Applied],
    applied_v6: &[XdpAllowV6Applied],
) where
    M4: XdpAllowMap<[u8; 4]>,
    M6: XdpAllowMap<[u8; 16]>,
{
    for ((addr, pref), prev) in applied_v4 {
        let _ = match prev {
            Some(old_val) => v4_map.allow_insert(*pref, *addr, *old_val),
            None => v4_map.allow_remove(*pref, *addr),
        };
    }
    for ((addr, pref), prev) in applied_v6 {
        let _ = match prev {
            Some(old_val) => v6_map.allow_insert(*pref, *addr, *old_val),
            None => v6_map.allow_remove(*pref, *addr),
        };
    }
}

fn restore_removed_allow_entries<M4, M6>(
    v4_map: &mut M4,
    v6_map: &mut M6,
    removed_v4: &[XdpAllowV4Removed],
    removed_v6: &[XdpAllowV6Removed],
) where
    M4: XdpAllowMap<[u8; 4]>,
    M6: XdpAllowMap<[u8; 16]>,
{
    for ((addr, pref), old_val) in removed_v4 {
        let _ = v4_map.allow_insert(*pref, *addr, *old_val);
    }
    for ((addr, pref), old_val) in removed_v6 {
        let _ = v6_map.allow_insert(*pref, *addr, *old_val);
    }
}

impl XdpAllowState {
    pub fn sync(
        &mut self,
        v4_map: &mut LpmTrie<MapData, [u8; 4], u32>,
        v6_map: &mut LpmTrie<MapData, [u8; 16], u32>,
        desired_v4: &XdpAllowV4Set,
        desired_v6: &XdpAllowV6Set,
    ) -> Result<()> {
        self.sync_maps(v4_map, v6_map, desired_v4, desired_v6)
    }

    fn sync_maps<M4, M6>(
        &mut self,
        v4_map: &mut M4,
        v6_map: &mut M6,
        desired_v4: &XdpAllowV4Set,
        desired_v6: &XdpAllowV6Set,
    ) -> Result<()>
    where
        M4: XdpAllowMap<[u8; 4]>,
        M6: XdpAllowMap<[u8; 16]>,
    {
        let prev_base_v4 = std::mem::replace(&mut self.base_v4, desired_v4.clone());
        let prev_base_v6 = std::mem::replace(&mut self.base_v6, desired_v6.clone());
        if let Err(e) = self.sync_union(v4_map, v6_map) {
            self.base_v4 = prev_base_v4;
            self.base_v6 = prev_base_v6;
            return Err(e);
        }
        Ok(())
    }

    pub fn set_containment_allow(
        &mut self,
        v4_map: &mut LpmTrie<MapData, [u8; 4], u32>,
        v6_map: &mut LpmTrie<MapData, [u8; 16], u32>,
        extra_v4: XdpAllowV4Set,
        extra_v6: XdpAllowV6Set,
    ) -> Result<()> {
        self.set_containment_allow_maps(v4_map, v6_map, extra_v4, extra_v6)
    }

    fn set_containment_allow_maps<M4, M6>(
        &mut self,
        v4_map: &mut M4,
        v6_map: &mut M6,
        extra_v4: XdpAllowV4Set,
        extra_v6: XdpAllowV6Set,
    ) -> Result<()>
    where
        M4: XdpAllowMap<[u8; 4]>,
        M6: XdpAllowMap<[u8; 16]>,
    {
        let prev_v4 = std::mem::replace(&mut self.extra_v4, extra_v4);
        let prev_v6 = std::mem::replace(&mut self.extra_v6, extra_v6);
        if let Err(e) = self.sync_union(v4_map, v6_map) {
            self.extra_v4 = prev_v4;
            self.extra_v6 = prev_v6;
            return Err(e);
        }
        Ok(())
    }

    pub fn clear_containment_allow(
        &mut self,
        v4_map: &mut LpmTrie<MapData, [u8; 4], u32>,
        v6_map: &mut LpmTrie<MapData, [u8; 16], u32>,
    ) -> Result<()> {
        self.clear_containment_allow_maps(v4_map, v6_map)
    }

    fn clear_containment_allow_maps<M4, M6>(
        &mut self,
        v4_map: &mut M4,
        v6_map: &mut M6,
    ) -> Result<()>
    where
        M4: XdpAllowMap<[u8; 4]>,
        M6: XdpAllowMap<[u8; 16]>,
    {
        if self.extra_v4.is_empty() && self.extra_v6.is_empty() {
            return Ok(());
        }
        let prev_v4 = std::mem::take(&mut self.extra_v4);
        let prev_v6 = std::mem::take(&mut self.extra_v6);
        if let Err(e) = self.sync_union(v4_map, v6_map) {
            self.extra_v4 = prev_v4;
            self.extra_v6 = prev_v6;
            return Err(e);
        }
        Ok(())
    }

    /// W8-HI-05: Compute desired role bitmasks (`NORMAL = 1`, `CONTAINMENT_LIFELINE = 2`)
    /// so `warden_xdp_shield` drops baseline `allow_cidrs`/`infra_ips` during `ContainHost`.
    pub fn compute_desired_roles(
        base_v4: &XdpAllowV4Set,
        extra_v4: &XdpAllowV4Set,
        base_v6: &XdpAllowV6Set,
        extra_v6: &XdpAllowV6Set,
    ) -> (XdpAllowV4Map, XdpAllowV6Map) {
        let mut desired_v4: XdpAllowV4Map = HashMap::new();
        let mut desired_v6: XdpAllowV6Map = HashMap::new();
        for k in base_v4 {
            *desired_v4.entry(*k).or_insert(0) |= WARDEN_XDP_ALLOW_NORMAL;
        }
        for k in extra_v4 {
            *desired_v4.entry(*k).or_insert(0) |= WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE;
        }
        for k in base_v6 {
            *desired_v6.entry(*k).or_insert(0) |= WARDEN_XDP_ALLOW_NORMAL;
        }
        for k in extra_v6 {
            *desired_v6.entry(*k).or_insert(0) |= WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE;
        }
        for net in mandatory_anti_lockout_cidrs() {
            match net {
                CidrNet::V4(a, p) => {
                    *desired_v4.entry((a, p)).or_insert(0) |=
                        WARDEN_XDP_ALLOW_NORMAL | WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE;
                }
                CidrNet::V6(a, p) => {
                    *desired_v6.entry((a, p)).or_insert(0) |=
                        WARDEN_XDP_ALLOW_NORMAL | WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE;
                }
            }
        }
        (desired_v4, desired_v6)
    }

    fn sync_union<M4, M6>(&mut self, v4_map: &mut M4, v6_map: &mut M6) -> Result<()>
    where
        M4: XdpAllowMap<[u8; 4]>,
        M6: XdpAllowMap<[u8; 16]>,
    {
        let (desired_v4, desired_v6) = Self::compute_desired_roles(
            &self.base_v4,
            &self.extra_v4,
            &self.base_v6,
            &self.extra_v6,
        );
        if desired_v4.len() > WARDEN_XDP_ALLOW_MAX || desired_v6.len() > WARDEN_XDP_ALLOW_MAX {
            bail!("XDP allowlist exceeds WARDEN_XDP_ALLOW_MAX");
        }

        let to_upsert_v4: Vec<XdpAllowV4Upsert> = desired_v4
            .iter()
            .filter(|(k, v)| self.v4.get(*k) != Some(*v))
            .map(|(k, v)| (*k, *v))
            .collect();
        let to_upsert_v6: Vec<XdpAllowV6Upsert> = desired_v6
            .iter()
            .filter(|(k, v)| self.v6.get(*k) != Some(*v))
            .map(|(k, v)| (*k, *v))
            .collect();
        let to_rm_v4: Vec<XdpAllowV4Key> = self
            .v4
            .keys()
            .filter(|k| !desired_v4.contains_key(*k))
            .copied()
            .collect();
        let to_rm_v6: Vec<XdpAllowV6Key> = self
            .v6
            .keys()
            .filter(|k| !desired_v6.contains_key(*k))
            .copied()
            .collect();

        let mut applied_v4: Vec<XdpAllowV4Applied> = Vec::with_capacity(to_upsert_v4.len());
        let mut applied_v6: Vec<XdpAllowV6Applied> = Vec::with_capacity(to_upsert_v6.len());
        let mut removed_v4: Vec<XdpAllowV4Removed> = Vec::with_capacity(to_rm_v4.len());
        let mut removed_v6: Vec<XdpAllowV6Removed> = Vec::with_capacity(to_rm_v6.len());

        for ((addr, pref), role_mask) in &to_upsert_v4 {
            if let Err(e) = v4_map.allow_insert(*pref, *addr, *role_mask) {
                rollback_allow_upserts(v4_map, v6_map, &applied_v4, &applied_v6);
                return Err(e);
            }
            applied_v4.push(((*addr, *pref), self.v4.get(&(*addr, *pref)).copied()));
        }
        for ((addr, pref), role_mask) in &to_upsert_v6 {
            if let Err(e) = v6_map.allow_insert(*pref, *addr, *role_mask) {
                rollback_allow_upserts(v4_map, v6_map, &applied_v4, &applied_v6);
                return Err(e);
            }
            applied_v6.push(((*addr, *pref), self.v6.get(&(*addr, *pref)).copied()));
        }

        for (addr, pref) in &to_rm_v4 {
            if let Err(e) = v4_map.allow_remove(*pref, *addr) {
                restore_removed_allow_entries(v4_map, v6_map, &removed_v4, &removed_v6);
                rollback_allow_upserts(v4_map, v6_map, &applied_v4, &applied_v6);
                return Err(e);
            }
            if let Some(old_val) = self.v4.get(&(*addr, *pref)).copied() {
                removed_v4.push(((*addr, *pref), old_val));
            }
        }
        for (addr, pref) in &to_rm_v6 {
            if let Err(e) = v6_map.allow_remove(*pref, *addr) {
                restore_removed_allow_entries(v4_map, v6_map, &removed_v4, &removed_v6);
                rollback_allow_upserts(v4_map, v6_map, &applied_v4, &applied_v6);
                return Err(e);
            }
            if let Some(old_val) = self.v6.get(&(*addr, *pref)).copied() {
                removed_v6.push(((*addr, *pref), old_val));
            }
        }

        self.v4 = desired_v4;
        self.v6 = desired_v6;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }
}

/// R30-T1-02: Exact-match hash key mirroring `struct warden_xdp_lpm_v4_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpShunV4HashKey {
    pub prefix_len: u32,
    pub addr: [u8; 4],
}

// SAFETY: Plain #[repr(C)] POD with no padding (4 + 4 = 8 bytes).
unsafe impl aya::Pod for XdpShunV4HashKey {}

/// R30-T1-02: Exact-match hash key mirroring `struct warden_xdp_lpm_v6_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpShunV6HashKey {
    pub prefix_len: u32,
    pub addr: [u8; 16],
}

// SAFETY: Plain #[repr(C)] POD with no padding (4 + 16 = 20 bytes).
unsafe impl aya::Pod for XdpShunV6HashKey {}

/// R30-T1-02: Synchronized wrapper pairing `xdp_shun_v4` LPM trie with exact-match
/// `xdp_shun_cov_v4` hash map so covering-prefix fallback walks never miss.
pub struct MirroredXdpShunV4 {
    pub trie: LpmTrie<MapData, [u8; 4], XdpShunVal>,
    pub cov: aya::maps::HashMap<MapData, XdpShunV4HashKey, XdpShunVal>,
}

impl MirroredXdpShunV4 {
    pub fn insert(
        &mut self,
        key: &LpmKey<[u8; 4]>,
        value: XdpShunVal,
        flags: u64,
    ) -> std::result::Result<(), aya::maps::MapError> {
        let hk = XdpShunV4HashKey {
            prefix_len: key.prefix_len(),
            addr: key.data(),
        };
        let prev = self.cov.get(&hk, 0).ok();
        self.cov.insert(hk, value, flags)?;
        if let Err(e) = self.trie.insert(key, value, flags) {
            match prev {
                Some(old) => {
                    let _ = self.cov.insert(hk, old, 0);
                }
                None => {
                    let _ = self.cov.remove(&hk);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn remove(
        &mut self,
        key: &LpmKey<[u8; 4]>,
    ) -> std::result::Result<(), aya::maps::MapError> {
        let hk = XdpShunV4HashKey {
            prefix_len: key.prefix_len(),
            addr: key.data(),
        };
        let trie_res = self.trie.remove(key);
        let cov_res = match self.cov.remove(&hk) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(e),
        };
        trie_res?;
        cov_res
    }
}

/// R30-T1-02: Synchronized wrapper pairing `xdp_shun_v6` LPM trie with exact-match
/// `xdp_shun_cov_v6` hash map.
pub struct MirroredXdpShunV6 {
    pub trie: LpmTrie<MapData, [u8; 16], XdpShunVal>,
    pub cov: aya::maps::HashMap<MapData, XdpShunV6HashKey, XdpShunVal>,
}

impl MirroredXdpShunV6 {
    pub fn insert(
        &mut self,
        key: &LpmKey<[u8; 16]>,
        value: XdpShunVal,
        flags: u64,
    ) -> std::result::Result<(), aya::maps::MapError> {
        let hk = XdpShunV6HashKey {
            prefix_len: key.prefix_len(),
            addr: key.data(),
        };
        let prev = self.cov.get(&hk, 0).ok();
        self.cov.insert(hk, value, flags)?;
        if let Err(e) = self.trie.insert(key, value, flags) {
            match prev {
                Some(old) => {
                    let _ = self.cov.insert(hk, old, 0);
                }
                None => {
                    let _ = self.cov.remove(&hk);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn remove(
        &mut self,
        key: &LpmKey<[u8; 16]>,
    ) -> std::result::Result<(), aya::maps::MapError> {
        let hk = XdpShunV6HashKey {
            prefix_len: key.prefix_len(),
            addr: key.data(),
        };
        let trie_res = self.trie.remove(key);
        let cov_res = match self.cov.remove(&hk) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(e),
        };
        trie_res?;
        cov_res
    }
}

/// Transactional userspace mirror of `xdp_shun_v4` / `xdp_shun_v6`, keeping
/// static configured CIDRs and dynamic quarantine/auto shuns separated by `reason`.
#[derive(Debug, Default)]
pub struct XdpShunState {
    v4: XdpShunV4Map,
    v6: XdpShunV6Map,
}

fn ipv4_prefix_covers(net: [u8; 4], net_pfx: u32, target: [u8; 4], target_pfx: u32) -> bool {
    if net_pfx > target_pfx || net_pfx > 32 {
        return false;
    }
    if net_pfx == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(32 - net_pfx).unwrap_or(0);
    (u32::from_be_bytes(net) & mask) == (u32::from_be_bytes(target) & mask)
}

fn ipv6_prefix_covers(net: [u8; 16], net_pfx: u32, target: [u8; 16], target_pfx: u32) -> bool {
    if net_pfx > target_pfx || net_pfx > 128 {
        return false;
    }
    if net_pfx == 0 {
        return true;
    }
    let mask = u128::MAX.checked_shl(128 - net_pfx).unwrap_or(0);
    (u128::from_be_bytes(net) & mask) == (u128::from_be_bytes(target) & mask)
}

impl XdpShunState {
    /// C-04: Returns true if any permanent (`expires_ns == 0`) LPM rule already
    /// covers `(addr, prefix)`. Inserting a timed more-specific entry underneath
    /// a permanent CIDR would shadow the permanent rule once the timer expires.
    pub fn is_covered_by_permanent_v4(&self, addr: [u8; 4], prefix: u32) -> bool {
        self.v4.iter().any(|((net, pfx), val)| {
            val.expires_ns == 0
                && val.reason != SHUN_REASON_CONTAINMENT
                && ipv4_prefix_covers(*net, *pfx, addr, prefix)
        })
    }

    pub fn is_covered_by_permanent_v6(&self, addr: [u8; 16], prefix: u32) -> bool {
        self.v6.iter().any(|((net, pfx), val)| {
            val.expires_ns == 0
                && val.reason != SHUN_REASON_CONTAINMENT
                && ipv6_prefix_covers(*net, *pfx, addr, prefix)
        })
    }

    /// Synchronizes static `[xdp].shun_cidrs` (`reason = SHUN_REASON_CONFIG`)
    /// without disturbing active dynamic quarantine/auto entries.
    pub fn sync_static_cidrs(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        configured_cidrs: &[String],
    ) -> Result<()> {
        let mut desired_v4 = HashSet::new();
        let mut desired_v6 = HashSet::new();
        for raw in configured_cidrs {
            match parse_cidr(raw)? {
                CidrNet::V4(a, p) => {
                    desired_v4.insert((a, p));
                }
                CidrNet::V6(a, p) => {
                    desired_v6.insert((a, p));
                }
            }
        }

        // Each key's value embeds its own prefix length so the kernel fallback
        // can walk every less-specific shun after an expired match (H-03).
        let static_val_for = |prefixlen: u32| XdpShunVal {
            expires_ns: 0,
            reason: SHUN_REASON_CONFIG,
            prefixlen,
        };

        // W8-L04: Identify stale static entries first so post-removal capacity
        // (`len - rm + new`) is evaluated accurately during rotations near capacity.
        let rm_v4: Vec<_> = self
            .v4
            .iter()
            .filter(|(k, v)| v.reason == SHUN_REASON_CONFIG && !desired_v4.contains(*k))
            .map(|(k, _)| *k)
            .collect();
        let rm_v6: Vec<_> = self
            .v6
            .iter()
            .filter(|(k, v)| v.reason == SHUN_REASON_CONFIG && !desired_v6.contains(*k))
            .map(|(k, _)| *k)
            .collect();

        let new_v4 = desired_v4
            .iter()
            .filter(|k| !self.v4.contains_key(*k))
            .count();
        let new_v6 = desired_v6
            .iter()
            .filter(|k| !self.v6.contains_key(*k))
            .count();
        // R32-T2-02: If dynamic timed shuns saturate the map, evict soonest-expiring
        // non-config/non-containment timed entries (expired entries naturally sort first)
        // before failing static CIDR sync.
        let excess_v4 = (self.v4.len().saturating_sub(rm_v4.len()) + new_v4)
            .saturating_sub(WARDEN_XDP_SHUN_MAX);
        let excess_v6 = (self.v6.len().saturating_sub(rm_v6.len()) + new_v6)
            .saturating_sub(WARDEN_XDP_SHUN_MAX);
        if excess_v4 > 0 {
            let evictable_v4 = self
                .v4
                .values()
                .filter(|v| Self::is_evictable_timed(v))
                .count();
            if evictable_v4 < excess_v4 {
                bail!("XDP shun list exceeds kernel WARDEN_XDP_SHUN_MAX ({WARDEN_XDP_SHUN_MAX})");
            }
        }
        if excess_v6 > 0 {
            let evictable_v6 = self
                .v6
                .values()
                .filter(|v| Self::is_evictable_timed(v))
                .count();
            if evictable_v6 < excess_v6 {
                bail!("XDP shun list exceeds kernel WARDEN_XDP_SHUN_MAX ({WARDEN_XDP_SHUN_MAX})");
            }
        }
        if excess_v4 > 0 && self.evict_timed_v4(v4_map, excess_v4) < excess_v4 {
            bail!("XDP shun list exceeds kernel WARDEN_XDP_SHUN_MAX ({WARDEN_XDP_SHUN_MAX})");
        }
        if excess_v6 > 0 && self.evict_timed_v6(v6_map, excess_v6) < excess_v6 {
            bail!("XDP shun list exceeds kernel WARDEN_XDP_SHUN_MAX ({WARDEN_XDP_SHUN_MAX})");
        }

        // R19-T1-04 & R19-T1-05: Delete obsolete static entries BEFORE inserting
        // new ones so rotating CIDRs near WARDEN_XDP_SHUN_MAX never trips E2BIG,
        // and retain userspace mirrors if a kernel remove fails (non-ENOENT).
        let mut removed_v4: Vec<(XdpAllowV4Key, XdpShunVal)> = Vec::new();
        let mut removed_v6: Vec<(XdpAllowV6Key, XdpShunVal)> = Vec::new();
        for k in &rm_v4 {
            match v4_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    if let Some(prev) = self.v4.remove(k) {
                        removed_v4.push((*k, prev));
                    }
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v4: keeping userspace mirror for {:?} after remove error: {e}",
                        k
                    );
                }
            }
        }
        for k in &rm_v6 {
            match v6_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    if let Some(prev) = self.v6.remove(k) {
                        removed_v6.push((*k, prev));
                    }
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v6: keeping userspace mirror for {:?} after remove error: {e}",
                        k
                    );
                }
            }
        }

        // W8-L05: Snapshot overwritten pre-existing entries (e.g. dynamic shuns)
        // so partial-failure rollback restores them and any removed static entries.
        let mut added_v4: Vec<XdpAllowV4Key> = Vec::new();
        let mut added_v6: Vec<XdpAllowV6Key> = Vec::new();
        let mut overwritten_v4: Vec<(XdpAllowV4Key, XdpShunVal)> = Vec::new();
        let mut overwritten_v6: Vec<(XdpAllowV6Key, XdpShunVal)> = Vec::new();
        let rollback = |v4_map: &mut MirroredXdpShunV4,
                        v6_map: &mut MirroredXdpShunV6,
                        state_v4: &mut HashMap<XdpAllowV4Key, XdpShunVal>,
                        state_v6: &mut HashMap<XdpAllowV6Key, XdpShunVal>,
                        added_v4: &[XdpAllowV4Key],
                        added_v6: &[XdpAllowV6Key],
                        overwritten_v4: &[(XdpAllowV4Key, XdpShunVal)],
                        overwritten_v6: &[(XdpAllowV6Key, XdpShunVal)],
                        removed_v4: &[(XdpAllowV4Key, XdpShunVal)],
                        removed_v6: &[(XdpAllowV6Key, XdpShunVal)]| {
            for ak in added_v4 {
                let _ = v4_map.remove(&LpmKey::new(ak.1, ak.0));
            }
            for (ok, ov) in overwritten_v4 {
                let _ = v4_map.insert(&LpmKey::new(ok.1, ok.0), *ov, 0);
            }
            for ak in added_v6 {
                let _ = v6_map.remove(&LpmKey::new(ak.1, ak.0));
            }
            for (ok, ov) in overwritten_v6 {
                let _ = v6_map.insert(&LpmKey::new(ok.1, ok.0), *ov, 0);
            }
            for (rk, rv) in removed_v4 {
                if v4_map.insert(&LpmKey::new(rk.1, rk.0), *rv, 0).is_ok() {
                    state_v4.insert(*rk, *rv);
                }
            }
            for (rk, rv) in removed_v6 {
                if v6_map.insert(&LpmKey::new(rk.1, rk.0), *rv, 0).is_ok() {
                    state_v6.insert(*rk, *rv);
                }
            }
        };
        for k in &desired_v4 {
            let static_val = static_val_for(k.1);
            if self.v4.get(k).is_some_and(|v| *v == static_val) {
                continue;
            }
            if let Some(prev) = self.v4.get(k).copied() {
                if let Err(e) = v4_map.insert(&LpmKey::new(k.1, k.0), static_val, 0) {
                    rollback(
                        v4_map,
                        v6_map,
                        &mut self.v4,
                        &mut self.v6,
                        &added_v4,
                        &added_v6,
                        &overwritten_v4,
                        &overwritten_v6,
                        &removed_v4,
                        &removed_v6,
                    );
                    return Err(e).context("updating static xdp_shun_v4");
                }
                overwritten_v4.push((*k, prev));
            } else {
                if let Err(e) = v4_map.insert(&LpmKey::new(k.1, k.0), static_val, 0) {
                    rollback(
                        v4_map,
                        v6_map,
                        &mut self.v4,
                        &mut self.v6,
                        &added_v4,
                        &added_v6,
                        &overwritten_v4,
                        &overwritten_v6,
                        &removed_v4,
                        &removed_v6,
                    );
                    return Err(e).context("inserting static xdp_shun_v4");
                }
                added_v4.push(*k);
            }
        }
        for k in &desired_v6 {
            let static_val = static_val_for(k.1);
            if self.v6.get(k).is_some_and(|v| *v == static_val) {
                continue;
            }
            if let Some(prev) = self.v6.get(k).copied() {
                if let Err(e) = v6_map.insert(&LpmKey::new(k.1, k.0), static_val, 0) {
                    rollback(
                        v4_map,
                        v6_map,
                        &mut self.v4,
                        &mut self.v6,
                        &added_v4,
                        &added_v6,
                        &overwritten_v4,
                        &overwritten_v6,
                        &removed_v4,
                        &removed_v6,
                    );
                    return Err(e).context("updating static xdp_shun_v6");
                }
                overwritten_v6.push((*k, prev));
            } else {
                if let Err(e) = v6_map.insert(&LpmKey::new(k.1, k.0), static_val, 0) {
                    rollback(
                        v4_map,
                        v6_map,
                        &mut self.v4,
                        &mut self.v6,
                        &added_v4,
                        &added_v6,
                        &overwritten_v4,
                        &overwritten_v6,
                        &removed_v4,
                        &removed_v6,
                    );
                    return Err(e).context("inserting static xdp_shun_v6");
                }
                added_v6.push(*k);
            }
        }
        for k in &desired_v4 {
            self.v4.insert(*k, static_val_for(k.1));
        }
        for k in &desired_v6 {
            self.v6.insert(*k, static_val_for(k.1));
        }
        // C-04: Prune any timed dynamic entries now shadowed by a permanent CIDR.
        let shadowed_v4: Vec<_> = self
            .v4
            .iter()
            .filter(|((a, p), v)| {
                v.expires_ns != 0
                    && desired_v4
                        .iter()
                        .any(|(na, np)| ipv4_prefix_covers(*na, *np, *a, *p))
            })
            .map(|(k, _)| *k)
            .collect();
        for k in shadowed_v4 {
            let _ = v4_map.remove(&LpmKey::new(k.1, k.0));
            self.v4.remove(&k);
        }
        let shadowed_v6: Vec<_> = self
            .v6
            .iter()
            .filter(|((a, p), v)| {
                v.expires_ns != 0
                    && desired_v6
                        .iter()
                        .any(|(na, np)| ipv6_prefix_covers(*na, *np, *a, *p))
            })
            .map(|(k, _)| *k)
            .collect();
        for k in shadowed_v6 {
            let _ = v6_map.remove(&LpmKey::new(k.1, k.0));
            self.v6.remove(&k);
        }

        Ok(())
    }

    pub fn upsert_ip(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        ip: IpAddr,
        expires_ns: u64,
        reason: u32,
    ) -> Result<()> {
        let ip = canonicalize_ip(ip);
        if ip.is_loopback() {
            bail!("refusing to shun loopback address {ip} via XDP");
        }
        let val = XdpShunVal {
            expires_ns,
            reason,
            prefixlen: 0,
        };
        match ip {
            IpAddr::V4(v4) => {
                let val = XdpShunVal {
                    prefixlen: 32,
                    ..val
                };
                if expires_ns != 0 && self.is_covered_by_permanent_v4(v4.octets(), 32) {
                    return Ok(());
                }
                let k = (v4.octets(), 32u32);
                if !self.v4.contains_key(&k) && self.v4.len() >= WARDEN_XDP_SHUN_MAX {
                    bail!("xdp_shun_v4 map full ({WARDEN_XDP_SHUN_MAX})");
                }
                // WRD-16 + RASA-099: Preserve maximum TTL across identical or covering
                // timed shuns, NEVER inheriting `expires_ns = 0` from an armed
                // `SHUN_REASON_CONTAINMENT` catch-all (otherwise containment promotes
                // every timed quarantine IP added during lockdown into a permanent drop).
                let mut merged = val;
                if let Some(prev) = self.v4.get(&k) {
                    if prev.reason != SHUN_REASON_CONTAINMENT {
                        merged.expires_ns = if prev.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            prev.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                for (&(pnet, ppref), pval) in &self.v4 {
                    if pval.reason != SHUN_REASON_CONTAINMENT
                        && ppref < 32
                        && ipv4_prefix_covers(pnet, ppref, v4.octets(), 32)
                    {
                        merged.expires_ns = if pval.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            pval.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                v4_map
                    .insert(&LpmKey::new(32, v4.octets()), merged, 0)
                    .with_context(|| format!("upserting {v4} in xdp_shun_v4"))?;
                self.v4.insert(k, merged);
            }
            IpAddr::V6(v6) => {
                let val = XdpShunVal {
                    prefixlen: 128,
                    ..val
                };
                if expires_ns != 0 && self.is_covered_by_permanent_v6(v6.octets(), 128) {
                    return Ok(());
                }
                let k = (v6.octets(), 128u32);
                if !self.v6.contains_key(&k) && self.v6.len() >= WARDEN_XDP_SHUN_MAX {
                    bail!("xdp_shun_v6 map full ({WARDEN_XDP_SHUN_MAX})");
                }
                // WRD-16 + RASA-099: Preserve maximum TTL across identical or covering
                // timed shuns, NEVER inheriting `expires_ns = 0` from containment.
                let mut merged = val;
                if let Some(prev) = self.v6.get(&k) {
                    if prev.reason != SHUN_REASON_CONTAINMENT {
                        merged.expires_ns = if prev.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            prev.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                for (&(pnet, ppref), pval) in &self.v6 {
                    if pval.reason != SHUN_REASON_CONTAINMENT
                        && ppref < 128
                        && ipv6_prefix_covers(pnet, ppref, v6.octets(), 128)
                    {
                        merged.expires_ns = if pval.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            pval.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                v6_map
                    .insert(&LpmKey::new(128, v6.octets()), merged, 0)
                    .with_context(|| format!("upserting {v6} in xdp_shun_v6"))?;
                self.v6.insert(k, merged);
            }
        }
        Ok(())
    }

    pub fn upsert_cidr(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        cidr: CidrNet,
        expires_ns: u64,
        reason: u32,
    ) -> Result<()> {
        let cidr = canonicalize_cidr(cidr);
        let val = XdpShunVal {
            expires_ns,
            reason,
            prefixlen: 0,
        };
        match cidr {
            CidrNet::V4(net, pref) => {
                let val = XdpShunVal {
                    prefixlen: pref,
                    ..val
                };
                if pref == 0 || ipv4_prefix_covers(net, pref, [127, 0, 0, 1], 32) {
                    bail!("refusing to shun /0 or loopback-covering IPv4 CIDR via XDP");
                }
                // FINDING-003 (C-04 parity): Never let a timed CIDR shadow a broader
                // permanent static shun or downgrade/overwrite an identical permanent
                // static shun with a TTL that purge_expired would later delete.
                if expires_ns != 0 && self.is_covered_by_permanent_v4(net, pref) {
                    return Ok(());
                }
                let k = (net, pref);
                if !self.v4.contains_key(&k) && self.v4.len() >= WARDEN_XDP_SHUN_MAX {
                    bail!("xdp_shun_v4 map full ({WARDEN_XDP_SHUN_MAX})");
                }
                // WRD-16: Preserve maximum TTL across identical or covering timed CIDRs.
                let mut merged = val;
                if let Some(prev) = self.v4.get(&k) {
                    if prev.reason != SHUN_REASON_CONTAINMENT {
                        merged.expires_ns = if prev.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            prev.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                for (&(pnet, ppref), pval) in &self.v4 {
                    if pval.reason != SHUN_REASON_CONTAINMENT
                        && ppref < pref
                        && ipv4_prefix_covers(pnet, ppref, net, pref)
                    {
                        merged.expires_ns = if pval.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            pval.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                v4_map
                    .insert(&LpmKey::new(pref, net), merged, 0)
                    .with_context(|| format!("upserting v4/{pref} in xdp_shun_v4"))?;
                self.v4.insert(k, merged);
                // WARDEN-V6-08: Evict narrower covered timed entries whose expiry is
                // <= the newly inserted broader CIDR so their earlier expiry cannot
                // shadow the active broader shun until the next 10s purge tick.
                let subsumed_v4: Vec<XdpAllowV4Key> = self
                    .v4
                    .iter()
                    .filter(|(&(cnet, cpref), cval)| {
                        cpref > pref
                            && ipv4_prefix_covers(net, pref, cnet, cpref)
                            && cval.expires_ns != 0
                            && (merged.expires_ns == 0 || cval.expires_ns <= merged.expires_ns)
                    })
                    .map(|(&ck, _)| ck)
                    .collect();
                for (cnet, cpref) in subsumed_v4 {
                    match v4_map.remove(&LpmKey::new(cpref, cnet)) {
                        Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                            self.v4.remove(&(cnet, cpref));
                        }
                        Err(e) => {
                            log::warn!("xdp_shun_v4: keeping subsumed mirror {:?}/{cpref} after remove error: {e}", cnet);
                        }
                    }
                }
            }
            CidrNet::V6(net, pref) => {
                let val = XdpShunVal {
                    prefixlen: pref,
                    ..val
                };
                if pref == 0 || ipv6_prefix_covers(net, pref, Ipv6Addr::LOCALHOST.octets(), 128) {
                    bail!("refusing to shun ::/0 or loopback-covering IPv6 CIDR via XDP");
                }
                if expires_ns != 0 && self.is_covered_by_permanent_v6(net, pref) {
                    return Ok(());
                }
                let k = (net, pref);
                if !self.v6.contains_key(&k) && self.v6.len() >= WARDEN_XDP_SHUN_MAX {
                    bail!("xdp_shun_v6 map full ({WARDEN_XDP_SHUN_MAX})");
                }
                // WRD-16 + RASA-099: Preserve maximum TTL across identical or covering
                // timed IPv6 CIDRs without inheriting `expires_ns = 0` from containment.
                let mut merged = val;
                if let Some(prev) = self.v6.get(&k) {
                    if prev.reason != SHUN_REASON_CONTAINMENT {
                        merged.expires_ns = if prev.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            prev.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                for (&(pnet, ppref), pval) in &self.v6 {
                    if pval.reason != SHUN_REASON_CONTAINMENT
                        && ppref < pref
                        && ipv6_prefix_covers(pnet, ppref, net, pref)
                    {
                        merged.expires_ns = if pval.expires_ns == 0 || merged.expires_ns == 0 {
                            0
                        } else {
                            pval.expires_ns.max(merged.expires_ns)
                        };
                    }
                }
                v6_map
                    .insert(&LpmKey::new(pref, net), merged, 0)
                    .with_context(|| format!("upserting v6/{pref} in xdp_shun_v6"))?;
                self.v6.insert(k, merged);
                // WARDEN-V6-08: Evict narrower covered IPv6 timed entries subsumed by
                // this broader CIDR so they cannot create a TTL-shadowing bypass window.
                let subsumed_v6: Vec<XdpAllowV6Key> = self
                    .v6
                    .iter()
                    .filter(|(&(cnet, cpref), cval)| {
                        cpref > pref
                            && ipv6_prefix_covers(net, pref, cnet, cpref)
                            && cval.expires_ns != 0
                            && (merged.expires_ns == 0 || cval.expires_ns <= merged.expires_ns)
                    })
                    .map(|(&ck, _)| ck)
                    .collect();
                for (cnet, cpref) in subsumed_v6 {
                    match v6_map.remove(&LpmKey::new(cpref, cnet)) {
                        Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                            self.v6.remove(&(cnet, cpref));
                        }
                        Err(e) => {
                            log::warn!("xdp_shun_v6: keeping subsumed mirror {:?}/{cpref} after remove error: {e}", cnet);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Remove a dynamic single-IP shun entry. Never removes permanent static
    /// `[xdp].shun_cidrs` entries (`expires_ns == 0` or `SHUN_REASON_CONFIG`).
    pub fn remove_ip(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        ip: IpAddr,
    ) {
        let ip = canonicalize_ip(ip);
        match ip {
            IpAddr::V4(v4) => {
                let k = (v4.octets(), 32u32);
                let removable = self
                    .v4
                    .get(&k)
                    .is_some_and(|v| v.expires_ns != 0 && v.reason != SHUN_REASON_CONFIG);
                if removable {
                    match v4_map.remove(&LpmKey::new(32, v4.octets())) {
                        Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                            self.v4.remove(&k);
                        }
                        Err(e) => {
                            log::warn!(
                                "xdp_shun_v4: remove_ip({v4}) failed, retaining mirror: {e}"
                            );
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                let k = (v6.octets(), 128u32);
                let removable = self
                    .v6
                    .get(&k)
                    .is_some_and(|v| v.expires_ns != 0 && v.reason != SHUN_REASON_CONFIG);
                if removable {
                    match v6_map.remove(&LpmKey::new(128, v6.octets())) {
                        Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                            self.v6.remove(&k);
                        }
                        Err(e) => {
                            log::warn!(
                                "xdp_shun_v6: remove_ip({v6}) failed, retaining mirror: {e}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[inline]
    fn is_evictable_timed(v: &XdpShunVal) -> bool {
        v.expires_ns != 0 && v.reason != SHUN_REASON_CONFIG && v.reason != SHUN_REASON_CONTAINMENT
    }

    fn evict_timed_v4(&mut self, v4_map: &mut MirroredXdpShunV4, needed: usize) -> usize {
        if needed == 0 {
            return 0;
        }
        let mut candidates: Vec<(u64, XdpAllowV4Key)> = self
            .v4
            .iter()
            .filter(|(_, v)| Self::is_evictable_timed(v))
            .map(|(k, v)| (v.expires_ns, *k))
            .collect();
        candidates.sort_unstable_by_key(|(exp, _)| *exp);
        let mut evicted = 0usize;
        for (_, k) in candidates {
            if evicted >= needed {
                break;
            }
            match v4_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v4.remove(&k);
                    evicted += 1;
                }
                Err(e) => {
                    log::warn!("xdp_shun_v4: timed eviction failed for {:?}: {e}", k);
                }
            }
        }
        evicted
    }

    fn evict_timed_v6(&mut self, v6_map: &mut MirroredXdpShunV6, needed: usize) -> usize {
        if needed == 0 {
            return 0;
        }
        let mut candidates: Vec<(u64, XdpAllowV6Key)> = self
            .v6
            .iter()
            .filter(|(_, v)| Self::is_evictable_timed(v))
            .map(|(k, v)| (v.expires_ns, *k))
            .collect();
        candidates.sort_unstable_by_key(|(exp, _)| *exp);
        let mut evicted = 0usize;
        for (_, k) in candidates {
            if evicted >= needed {
                break;
            }
            match v6_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v6.remove(&k);
                    evicted += 1;
                }
                Err(e) => {
                    log::warn!("xdp_shun_v6: timed eviction failed for {:?}: {e}", k);
                }
            }
        }
        evicted
    }

    pub fn purge_expired(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        now_ns: u64,
    ) -> usize {
        let mut purged = 0usize;
        let exp4: Vec<_> = self
            .v4
            .iter()
            .filter(|(_, v)| v.expires_ns > 0 && v.expires_ns <= now_ns)
            .map(|(k, _)| *k)
            .collect();
        for k in exp4 {
            match v4_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v4.remove(&k);
                    purged += 1;
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v4: retaining expired mirror {:?} after remove error: {e}",
                        k
                    );
                }
            }
        }
        let exp6: Vec<_> = self
            .v6
            .iter()
            .filter(|(_, v)| v.expires_ns > 0 && v.expires_ns <= now_ns)
            .map(|(k, _)| *k)
            .collect();
        for k in exp6 {
            match v6_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v6.remove(&k);
                    purged += 1;
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v6: retaining expired mirror {:?} after remove error: {e}",
                        k
                    );
                }
            }
        }
        purged
    }

    pub fn clear_dynamic(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
    ) -> usize {
        self.clear_matching(v4_map, v6_map, |v| v.reason != SHUN_REASON_CONFIG)
    }

    /// RASA-104: Clear only dynamic quarantine shuns (`SHUN_REASON_QUARANTINE`),
    /// leaving `SHUN_REASON_CONFIG`, `SHUN_REASON_CONTAINMENT`, and `SHUN_REASON_AUTO`
    /// intact when response posture moves from `Armed` to `Shadow`.
    pub fn clear_quarantine_only(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
    ) -> usize {
        self.clear_matching(v4_map, v6_map, |v| v.reason == SHUN_REASON_QUARANTINE)
    }

    fn clear_matching<F>(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        pred: F,
    ) -> usize
    where
        F: Fn(&XdpShunVal) -> bool,
    {
        let mut cleared = 0usize;
        let dyn4: Vec<_> = self
            .v4
            .iter()
            .filter(|(_, v)| pred(v))
            .map(|(k, _)| *k)
            .collect();
        for k in dyn4 {
            match v4_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v4.remove(&k);
                    cleared += 1;
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v4: clear_matching failed for {:?}, retaining mirror: {e}",
                        k
                    );
                }
            }
        }
        let dyn6: Vec<_> = self
            .v6
            .iter()
            .filter(|(_, v)| pred(v))
            .map(|(k, _)| *k)
            .collect();
        for k in dyn6 {
            match v6_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v6.remove(&k);
                    cleared += 1;
                }
                Err(e) => {
                    log::warn!(
                        "xdp_shun_v6: clear_matching failed for {:?}, retaining mirror: {e}",
                        k
                    );
                }
            }
        }
        cleared
    }

    /// Engage host-containment catch-all `0.0.0.0/0` & `::/0` XDP drops.
    /// `xdp_allow_v4` / `xdp_allow_v6` are evaluated BEFORE `xdp_shun_*` in
    /// `warden_xdp_shield`, so WardenCloud & configured lifeline CIDRs still pass.
    pub fn engage_containment(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
        expires_ns: u64,
    ) -> Result<()> {
        let val = XdpShunVal {
            expires_ns,
            reason: SHUN_REASON_CONTAINMENT,
            prefixlen: 0,
        };
        let k4 = ([0u8; 4], 0u32);
        let k6 = ([0u8; 16], 0u32);
        // R32-T2-02: Evict soonest-expiring dynamic timed shuns so containment
        // can still be engaged under timed-shun map saturation.
        if !self.v4.contains_key(&k4) && self.v4.len() >= WARDEN_XDP_SHUN_MAX {
            let needed = self.v4.len() - WARDEN_XDP_SHUN_MAX + 1;
            if self.evict_timed_v4(v4_map, needed) < needed {
                bail!("xdp_shun_v4 full ({WARDEN_XDP_SHUN_MAX})");
            }
        }
        if !self.v6.contains_key(&k6) && self.v6.len() >= WARDEN_XDP_SHUN_MAX {
            let needed = self.v6.len() - WARDEN_XDP_SHUN_MAX + 1;
            if self.evict_timed_v6(v6_map, needed) < needed {
                bail!("xdp_shun_v6 full ({WARDEN_XDP_SHUN_MAX})");
            }
        }
        // R41-T1-03: Preserve any pre-existing 0.0.0.0/0 shun on v6 insert failure.
        let prev_v4 = self.v4.get(&k4).copied();
        v4_map
            .insert(&LpmKey::new(0, [0u8; 4]), val, 0)
            .context("inserting host containment 0.0.0.0/0 into xdp_shun_v4")?;
        if let Err(e) = v6_map.insert(&LpmKey::new(0, [0u8; 16]), val, 0) {
            match prev_v4 {
                Some(old_val) => {
                    let _ = v4_map.insert(&LpmKey::new(0, [0u8; 4]), old_val, 0);
                }
                None => {
                    let _ = v4_map.remove(&LpmKey::new(0, [0u8; 4]));
                }
            }
            return Err(e).context("inserting host containment ::/0 into xdp_shun_v6");
        }
        self.v4.insert(k4, val);
        self.v6.insert(k6, val);
        Ok(())
    }

    /// Remove host-containment catch-all entries without touching normal or static shuns.
    pub fn clear_containment(
        &mut self,
        v4_map: &mut MirroredXdpShunV4,
        v6_map: &mut MirroredXdpShunV6,
    ) -> usize {
        let mut cleared = 0usize;
        let c4: Vec<_> = self
            .v4
            .iter()
            .filter(|(_, v)| v.reason == SHUN_REASON_CONTAINMENT)
            .map(|(k, _)| *k)
            .collect();
        for k in c4 {
            // R41-T1-04: Treat KeyNotFound as already cleared so stale mirror entries
            // are not retained indefinitely.
            match v4_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v4.remove(&k);
                    cleared += 1;
                }
                Err(e) => log::error!(
                    "xdp: endpoint:self_degraded: removing containment xdp_shun_v4 entry ({e}); mirror retained for retry"
                ),
            }
        }
        let c6: Vec<_> = self
            .v6
            .iter()
            .filter(|(_, v)| v.reason == SHUN_REASON_CONTAINMENT)
            .map(|(k, _)| *k)
            .collect();
        for k in c6 {
            // R41-T1-04: Treat KeyNotFound as already cleared so stale mirror entries
            // are not retained indefinitely.
            match v6_map.remove(&LpmKey::new(k.1, k.0)) {
                Ok(()) | Err(aya::maps::MapError::KeyNotFound) => {
                    self.v6.remove(&k);
                    cleared += 1;
                }
                Err(e) => log::error!(
                    "xdp: endpoint:self_degraded: removing containment xdp_shun_v6 entry ({e}); mirror retained for retry"
                ),
            }
        }
        cleared
    }

    #[allow(dead_code)]
    pub fn counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }
}

/// Manages dual-generation cryptographic secrets for stateless SYNPROXY cookies.
#[derive(Debug)]
pub struct CookieSecretRotator {
    cur: u64,
    prev: u64,
    epoch: u32,
}

impl CookieSecretRotator {
    pub fn new() -> Result<Self> {
        let cur = read_urandom_u64()?;
        let prev = read_urandom_u64()?;
        Ok(Self {
            cur,
            prev,
            epoch: 0,
        })
    }

    #[cfg(test)]
    pub fn from_seeds(cur: u64, prev: u64, epoch: u32) -> Self {
        Self { cur, prev, epoch }
    }

    pub fn rotate(&mut self) -> Result<()> {
        let next = read_urandom_u64()?;
        self.prev = self.cur;
        self.cur = next;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(())
    }

    #[cfg(test)]
    pub fn rotate_with(&mut self, next: u64) {
        self.prev = self.cur;
        self.cur = next;
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn current_cfg(&self, rate_pps: u32, burst_pkts: u32, strict_ack: bool) -> XdpPolicyCfg {
        XdpPolicyCfg {
            cookie_secret_cur: self.cur,
            cookie_secret_prev: self.prev,
            rate_pps,
            burst_pkts,
            synproxy_flags: u32::from(strict_ack),
            epoch: self.epoch,
        }
    }
}

fn read_urandom_u64() -> Result<u64> {
    let mut f = File::open("/dev/urandom").context("opening /dev/urandom for XDP cookie secret")?;
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf)
        .context("reading 8 bytes from /dev/urandom")?;
    let v = u64::from_le_bytes(buf);
    Ok(if v == 0 { 0x9e37_79b9_7f4a_7c15 } else { v })
}

/// Inspects `net.ipv4.tcp_syncookies` before arming kernel-native XDP SYNPROXY.
/// Returns `Ok(1)` / `Ok(2)` when enabled (`2` recommended for stateless XDP 3WHS),
/// or fails closed (`Err`) when disabled (`0`) or unreadable.
pub fn synproxy_kernel_ready() -> Result<u8> {
    let raw = fs::read_to_string("/proc/sys/net/ipv4/tcp_syncookies")
        .context("reading /proc/sys/net/ipv4/tcp_syncookies")?;
    let val: u8 = raw
        .trim()
        .parse()
        .context("parsing /proc/sys/net/ipv4/tcp_syncookies")?;
    if val == 0 {
        bail!(
            "/proc/sys/net/ipv4/tcp_syncookies is 0; refusing to arm XDP SYNPROXY because \
             the kernel TCP stack would reject cookie ACKs"
        );
    }
    Ok(val)
}

/// Userspace mirror of kernel `xdp_syn_cookie` ARX mixer for deterministic verification.
#[cfg(test)]
pub fn compute_syn_cookie(
    secret: u64,
    saddr_be: u32,
    daddr_be: u32,
    sport_be: u16,
    dport_be: u16,
    client_seq_host: u32,
    gen_bit: u32,
) -> u32 {
    let mut v0 = secret ^ 0x736f_6d65_7073_6575u64;
    let mut v1 = ((saddr_be as u64) << 32) | (daddr_be as u64);
    let mut v2 = ((sport_be as u64) << 48) | ((dport_be as u64) << 32) | (client_seq_host as u64);
    let mut v3 = secret ^ 0x646f_7261_6e64_6f6du64;

    for _ in 0..4 {
        v0 = v0.wrapping_add(v1);
        v1 = v1.rotate_left(13) ^ v0;
        v0 = v0.rotate_left(32);

        v2 = v2.wrapping_add(v3);
        v3 = v3.rotate_left(16) ^ v2;

        v0 = v0.wrapping_add(v3);
        v3 = v3.rotate_left(21) ^ v0;

        v2 = v2.wrapping_add(v1);
        v1 = v1.rotate_left(17) ^ v2;
        v2 = v2.rotate_left(32);
    }

    let mixed = v0 ^ v1 ^ v2 ^ v3;
    (((mixed >> 32) as u32) & 0xffff_ff00u32) | ((gen_bit & 1) << 7) | 0x05u32
}

/// Validates an ACK cookie against the 2-generation secret pair matching kernel logic.
#[cfg(test)]
pub fn verify_syn_cookie(
    cfg: &XdpPolicyCfg,
    saddr_be: u32,
    daddr_be: u32,
    sport_be: u16,
    dport_be: u16,
    client_seq_host: u32,
    ack_cookie_host: u32,
) -> bool {
    let gen = (ack_cookie_host >> 7) & 1;
    let sec = if gen == (cfg.epoch & 1) {
        cfg.cookie_secret_cur
    } else {
        cfg.cookie_secret_prev
    };
    let expected = compute_syn_cookie(
        sec,
        saddr_be,
        daddr_be,
        sport_be,
        dport_be,
        client_seq_host,
        gen,
    );
    ack_cookie_host == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;
    use std::os::unix::fs::symlink;

    #[test]
    fn abi_struct_sizes_match_kernel_c() {
        assert_eq!(size_of::<XdpPolicyCfg>(), 32);
        assert_eq!(size_of::<XdpShunVal>(), 16);
        assert_eq!(size_of::<XdpRlState>(), 32);
    }

    #[test]
    fn iface_name_validation_rejects_traversal_and_long_names() {
        assert!(validate_iface_name("eth0").is_ok());
        assert!(validate_iface_name("ens5f0np0").is_ok());
        assert!(validate_iface_name("").is_err());
        assert!(validate_iface_name(".").is_err());
        assert!(validate_iface_name("..").is_err());
        assert!(validate_iface_name("eth0/foo").is_err());
        assert!(validate_iface_name("this_iface_is_way_too_long").is_err());
    }

    #[test]
    fn sysfs_interface_inspector_reads_driver_and_rx_queues() {
        let dir = std::env::temp_dir().join(format!("warden_xdp_sysfs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let eth = dir.join("ens3");
        fs::create_dir_all(eth.join("queues/rx-0")).expect("rx0");
        fs::create_dir_all(eth.join("queues/rx-1")).expect("rx1");
        fs::create_dir_all(eth.join("queues/tx-0")).expect("tx0");
        fs::create_dir_all(eth.join("device")).expect("device");
        fs::write(eth.join("operstate"), "up\n").expect("operstate");
        symlink("/sys/bus/pci/drivers/ixgbe", eth.join("device/driver")).expect("symlink");

        let rep = inspect_interface_under(&dir, "ens3").expect("inspect");
        assert_eq!(rep.driver, "ixgbe");
        assert_eq!(rep.rx_queues, 2);
        assert_eq!(rep.operstate, "up");
        assert!(!rep.is_virtual);
        assert!(rep.likely_native_xdp);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn anti_lockout_always_seeds_loopback_and_infra_ips() {
        let infra: Vec<IpAddr> = vec![
            "10.0.0.1".parse().expect("ip"),
            "2001:db8::1".parse().expect("ip6"),
        ];
        let (v4, v6) = build_allow_sets(&["192.168.10.99/24".to_string()], &infra).expect("sets");
        assert!(v4.contains(&([127, 0, 0, 0], 8)));
        assert!(v6.contains(&(Ipv6Addr::LOCALHOST.octets(), 128)));
        assert!(v4.contains(&([10, 0, 0, 1], 32)));
        assert!(v6.contains(&(
            "2001:db8::1".parse::<Ipv6Addr>().expect("ip6").octets(),
            128
        )));
        // Host bits in 192.168.10.99/24 must normalize cleanly to .0
        assert!(v4.contains(&([192, 168, 10, 0], 24)));
    }

    #[test]
    fn syn_cookie_dual_generation_survives_secret_rotation() {
        let mut rot =
            CookieSecretRotator::from_seeds(0x1111_2222_3333_4444, 0xaaaa_bbbb_cccc_dddd, 0);
        let cfg0 = rot.current_cfg(1000, 200, true);
        let saddr = u32::from_be_bytes([203, 0, 113, 9]);
        let daddr = u32::from_be_bytes([198, 51, 100, 1]);
        let sport = 54321u16.to_be();
        let dport = 443u16.to_be();
        let cseq = 0x1234_5678u32;

        // Cookie minted at epoch 0 (gen 0) with cur secret.
        let cookie0 = compute_syn_cookie(
            cfg0.cookie_secret_cur,
            saddr,
            daddr,
            sport,
            dport,
            cseq,
            cfg0.epoch & 1,
        );
        assert!(verify_syn_cookie(
            &cfg0, saddr, daddr, sport, dport, cseq, cookie0
        ));

        // Rotate secret once: cur moves to prev, epoch becomes 1.
        // Client ACK from cookie0 MUST STILL verify against `prev`!
        rot.rotate_with(0x9999_8888_7777_6666);
        let cfg1 = rot.current_cfg(1000, 200, true);
        assert!(verify_syn_cookie(
            &cfg1, saddr, daddr, sport, dport, cseq, cookie0
        ));

        // Tampered seq or wrong IP must FAIL verification.
        assert!(!verify_syn_cookie(
            &cfg1,
            saddr,
            daddr,
            sport,
            dport,
            cseq + 1,
            cookie0
        ));
        assert!(!verify_syn_cookie(
            &cfg1,
            saddr + 1,
            daddr,
            sport,
            dport,
            cseq,
            cookie0
        ));

        // Rotate again (epoch 2): epoch 0's cookie has aged out and now fails.
        rot.rotate_with(0x5555_4444_3333_2222);
        let cfg2 = rot.current_cfg(1000, 200, true);
        assert!(!verify_syn_cookie(
            &cfg2, saddr, daddr, sport, dport, cseq, cookie0
        ));
    }

    #[test]
    fn property_test_4096_cidr_normalization_and_cookie_determinism() {
        let mut rng = 0xdead_beef_cafe_babe_u64;
        let next_u64 = |s: &mut u64| {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        for _ in 0..4096 {
            let ip_raw = next_u64(&mut rng) as u32;
            let prefix = (next_u64(&mut rng) % 33) as u32;
            let v4 = Ipv4Addr::from(ip_raw);
            let spec = format!("{v4}/{prefix}");
            let CidrNet::V4(net, p) = parse_cidr(&spec).expect("valid v4 cidr") else {
                panic!("expected v4");
            };
            assert_eq!(p, prefix);
            let net_u32 = u32::from_be_bytes(net);
            if prefix < 32 {
                let host_mask = !0u32 >> prefix;
                assert_eq!(net_u32 & host_mask, 0, "host bits leaked for {spec}");
            }

            let secret = next_u64(&mut rng) | 1;
            let cfg = XdpPolicyCfg {
                cookie_secret_cur: secret,
                cookie_secret_prev: secret ^ 0xff,
                rate_pps: 1000,
                burst_pkts: 100,
                synproxy_flags: 1,
                epoch: (next_u64(&mut rng) & 1) as u32,
            };
            let sport = (next_u64(&mut rng) as u16).to_be();
            let dport = (next_u64(&mut rng) as u16).to_be();
            let cseq = next_u64(&mut rng) as u32;
            let cookie = compute_syn_cookie(
                cfg.cookie_secret_cur,
                ip_raw.to_be(),
                0x0100007f,
                sport,
                dport,
                cseq,
                cfg.epoch & 1,
            );
            assert!(verify_syn_cookie(
                &cfg,
                ip_raw.to_be(),
                0x0100007f,
                sport,
                dport,
                cseq,
                cookie
            ));
        }
    }

    #[test]
    fn sec_c04_permanent_cidr_blocks_timed_more_specific_shadowing() {
        let mut state = XdpShunState::default();
        state.v4.insert(
            ([198, 51, 100, 0], 24),
            XdpShunVal {
                expires_ns: 0,
                reason: SHUN_REASON_CONFIG,
                prefixlen: 24,
            },
        );
        assert!(state.is_covered_by_permanent_v4([198, 51, 100, 42], 32));
        assert!(!state.is_covered_by_permanent_v4([203, 0, 113, 42], 32));
    }

    #[test]
    fn finding_003_and_p2_01_xdp_permanent_cidr_and_loopback_guards() {
        let mut st = XdpShunState::default();
        st.v4.insert(
            ([198, 51, 100, 0], 24),
            XdpShunVal {
                expires_ns: 0,
                reason: SHUN_REASON_CONFIG,
                prefixlen: 24,
            },
        );
        // Identical permanent CIDR and narrower CIDR must both be detected as covered.
        assert!(st.is_covered_by_permanent_v4([198, 51, 100, 0], 24));
        assert!(st.is_covered_by_permanent_v4([198, 51, 100, 128], 25));
        assert!(!st.is_covered_by_permanent_v4([203, 0, 113, 0], 24));

        // Loopback-covering broad CIDRs (126.0.0.0/7 and ::/127) must be caught.
        assert!(ipv4_prefix_covers([126, 0, 0, 0], 7, [127, 0, 0, 1], 32));
        assert!(ipv6_prefix_covers(
            [0u8; 16],
            127,
            Ipv6Addr::LOCALHOST.octets(),
            128
        ));
    }

    #[derive(Default)]
    struct FakeAllowMap<K: Eq + std::hash::Hash + Copy> {
        entries: HashMap<(u32, K), u32>,
        fail_insert: Option<(u32, K)>,
        fail_remove: Option<(u32, K)>,
    }

    impl<K: Eq + std::hash::Hash + Copy> XdpAllowMap<K> for FakeAllowMap<K> {
        fn allow_insert(&mut self, prefix: u32, addr: K, value: u32) -> Result<()> {
            if self.fail_insert == Some((prefix, addr)) {
                anyhow::bail!("injected allow insert failure");
            }
            self.entries.insert((prefix, addr), value);
            Ok(())
        }

        fn allow_remove(&mut self, prefix: u32, addr: K) -> Result<()> {
            if self.fail_remove == Some((prefix, addr)) {
                anyhow::bail!("injected allow remove failure");
            }
            if self.entries.remove(&(prefix, addr)).is_none() {
                anyhow::bail!("missing allow entry");
            }
            Ok(())
        }
    }

    #[test]
    fn xdp_allow_sync_failure_rolls_back_base_and_kernel_entries() {
        let mut state = XdpAllowState::default();
        let mut f4: FakeAllowMap<[u8; 4]> = FakeAllowMap::default();
        let mut f6: FakeAllowMap<[u8; 16]> = FakeAllowMap::default();
        let k4 = ([198, 51, 100, 0], 24u32);
        let k6 = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            128u32,
        );
        let base_v4: HashSet<([u8; 4], u32)> = [k4].into_iter().collect();
        let base_v6: HashSet<([u8; 16], u32)> = [k6].into_iter().collect();

        f6.fail_insert = Some((k6.1, k6.0));
        let err = state
            .sync_maps(&mut f4, &mut f6, &base_v4, &base_v6)
            .expect_err("injected v6 insert failure must fail sync");
        assert!(err.to_string().contains("injected allow insert failure"));
        assert!(state.base_v4.is_empty(), "failed sync must restore base_v4");
        assert!(state.base_v6.is_empty(), "failed sync must restore base_v6");
        assert_eq!(
            state.counts(),
            (0, 0),
            "failed sync must not publish mirror"
        );
        assert!(
            f4.entries.is_empty(),
            "v4 upserts must be rolled back after v6 failure"
        );
        assert!(f6.entries.is_empty(), "v6 upserts must be rolled back");

        f6.fail_insert = None;
        state
            .sync_maps(&mut f4, &mut f6, &base_v4, &base_v6)
            .expect("retry after clearing fault must succeed");
        assert_eq!(
            f4.entries.get(&(k4.1, k4.0)),
            Some(&WARDEN_XDP_ALLOW_NORMAL)
        );
        assert_eq!(
            f6.entries.get(&(k6.1, k6.0)),
            Some(&WARDEN_XDP_ALLOW_NORMAL)
        );
        assert_eq!(state.counts(), (f4.entries.len(), f6.entries.len()));
    }

    #[test]
    fn xdp_allow_containment_set_and_clear_failures_are_transactional() {
        let mut state = XdpAllowState::default();
        let mut f4: FakeAllowMap<[u8; 4]> = FakeAllowMap::default();
        let mut f6: FakeAllowMap<[u8; 16]> = FakeAllowMap::default();
        let shared = ([192, 0, 2, 5], 32u32);
        let extra = ([198, 51, 100, 10], 32u32);
        let base_v4: HashSet<([u8; 4], u32)> = [shared].into_iter().collect();
        let empty6: HashSet<([u8; 16], u32)> = HashSet::new();
        state
            .sync_maps(&mut f4, &mut f6, &base_v4, &empty6)
            .expect("base sync");
        assert_eq!(
            f4.entries.get(&(shared.1, shared.0)),
            Some(&WARDEN_XDP_ALLOW_NORMAL)
        );
        let baseline_entries = f4.entries.clone();

        // A failing containment-lifeline upsert must roll back earlier role-mask
        // changes (shared moves NORMAL -> NORMAL|LIFELINE) and keep extra empty.
        let extras: HashSet<([u8; 4], u32)> = [shared, extra].into_iter().collect();
        f4.fail_insert = Some((extra.1, extra.0));
        assert!(state
            .set_containment_allow_maps(&mut f4, &mut f6, extras.clone(), empty6.clone())
            .is_err());
        assert_eq!(
            f4.entries, baseline_entries,
            "failed set must restore kernel map"
        );
        assert!(
            state.extra_v4.is_empty(),
            "failed set must restore extra_v4 mirror"
        );
        assert_eq!(
            f4.entries.get(&(shared.1, shared.0)),
            Some(&WARDEN_XDP_ALLOW_NORMAL)
        );

        f4.fail_insert = None;
        state
            .set_containment_allow_maps(&mut f4, &mut f6, extras.clone(), empty6.clone())
            .expect("set containment allow");
        assert_eq!(
            f4.entries.get(&(shared.1, shared.0)),
            Some(&(WARDEN_XDP_ALLOW_NORMAL | WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE))
        );
        assert_eq!(
            f4.entries.get(&(extra.1, extra.0)),
            Some(&WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE)
        );
        let with_extra_entries = f4.entries.clone();
        let with_extra_counts = state.counts();

        // Clearing containment must never silently ignore a failed removal: the
        // lift owner could otherwise keep stale lifeline allows in normal mode.
        f4.fail_remove = Some((extra.1, extra.0));
        assert!(state
            .clear_containment_allow_maps(&mut f4, &mut f6)
            .is_err());
        assert_eq!(
            f4.entries, with_extra_entries,
            "failed clear must restore kernels and roll back role-mask upserts"
        );
        assert_eq!(
            state.counts(),
            with_extra_counts,
            "failed clear must restore extra mirror"
        );
        assert_eq!(
            f4.entries.get(&(shared.1, shared.0)),
            Some(&(WARDEN_XDP_ALLOW_NORMAL | WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE))
        );

        f4.fail_remove = None;
        state
            .clear_containment_allow_maps(&mut f4, &mut f6)
            .expect("retry clear containment allow");
        assert_eq!(
            f4.entries.get(&(shared.1, shared.0)),
            Some(&WARDEN_XDP_ALLOW_NORMAL)
        );
        assert!(!f4.entries.contains_key(&(extra.1, extra.0)));
        assert!(state.extra_v4.is_empty());
        assert_eq!(state.counts(), (f4.entries.len(), f6.entries.len()));

        // Empty-extra fast path remains a no-op even if maps would fail.
        f4.fail_insert = Some((shared.1, shared.0));
        state
            .clear_containment_allow_maps(&mut f4, &mut f6)
            .expect("empty extra clear is a no-op");
    }
}

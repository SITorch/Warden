//! egress.rs — the userspace half of Phase 7's cgroup egress enforcement.
//!
//! This module is deliberately separate from `network_rules.deny_destinations`
//! (the Phase 3 OBSERVE policy) and from `policy.rs` (the honesty layer). Three
//! distinct facts are kept apart here, because conflating any two of them is
//! how a policy engine grows a false "traffic blocked" claim:
//!
//!   1. **desired rules** — exact `(family, protocol, addr, port)` tuples an
//!      operator wrote in `[egress].deny`;
//!   2. **verified attachment** — which of the four cgroup programs actually
//!      loaded and attached to the configured cgroup (a fact returned by the
//!      kernel, never by the config);
//!   3. **kernel disposition** — the `egress_stats` counters the kernel bumped
//!      when a rule matched or a denial happened.
//!
//! Two independent switches must be on before a matching DENY actually refuses
//! traffic: the hooks must be attached (only when `[egress] enabled = true` and
//! a cgroup path was supplied) **and** `CFG_EGRESS_ARM` must be 1. Both default
//! OFF. A rule in the map with arm=0 is an audit record that says "would deny",
//! nothing more.
//!
//! Map updates are transactional with rollback: a generation is published only
//! when every insert landed. A failed insert restores the previous generation's
//! entries and reports `policy_map_ready = false`, so `policy.rs` degrades its
//! claim instead of silently reporting partial coverage.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap, MapData};
use serde::{Deserialize, Serialize};

use crate::policy::Preflight;

/// Capacity of `egress_policy` — must match `WARDEN_EGRESS_POLICY_MAX` in
/// `bpf/warden.h`, checked against the shipped object by a structural test.
pub const EGRESS_POLICY_MAX: usize = 1024;

/// Capacity of each LPM_TRIE egress map (`egress_lpm_v4`, `egress_lpm_v6`).
/// Must match `WARDEN_EGRESS_LPM_MAX` in `bpf/warden.h`.
pub const EGRESS_LPM_MAX: usize = 4096;

/// Slot count of `egress_stats` — must match `WARDEN_EGRESS_STATS`.
pub const EGRESS_STATS: usize = 6;

/// `enum warden_egress_stat` in warden.h.
pub const STAT_HIT_ALLOW: u32 = 0;
pub const STAT_HIT_DENY: u32 = 1;
pub const STAT_DENIED: u32 = 2;
pub const STAT_MAP_FULL: u32 = 3;
pub const STAT_PKT_SHADOW: u32 = 4;
pub const STAT_PKT_DENIED: u32 = 5;

/// `CFG_EGRESS_ARM` — must match warden.h. The kernel fails closed to SHADOW
/// when this slot is absent or 0, so an unseeded map can never deny by mistake.
pub const CFG_EGRESS_ARM: u32 = 13;

/// `CFG_EGRESS_PKT_ARM` — must match warden.h. Controls packet-level drop on
/// already-established connections in `cgroup_skb/egress` (SHADOW by default).
pub const CFG_EGRESS_PKT_ARM: u32 = 16;

/// `CFG_CONTAINMENT_ARM` — must match warden.h. When 1, kernel egress and XDP
/// fail closed for all traffic except explicit exact lifelines and loopback.
pub const CFG_CONTAINMENT_ARM: u32 = 21;

/// Wire-identical to `struct warden_egress_key` in `bpf/warden.h`.
///
/// `port` carries the port in NETWORK byte order as a *native integer value*:
/// the BPF side stores `ctx->user_port` verbatim (a 16-bit load of
/// `sockaddr_in.sin_port`), and this side stores `port.to_be()`. On either
/// endianness those are the same integer, hence the same bytes in the map.
/// `addr` carries 4 (IPv4) or 16 (IPv6) network-order octets in the leading
/// bytes; the rest stay zero.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EgressKey {
    pub family: u32,
    pub protocol: u32,
    pub addr: [u8; 16],
    pub port: u16,
    pub _pad: u16,
}

// SAFETY: repr(C), fixed size (28 bytes), all integer fields, every bit pattern
// valid, no pointer/padding-sensitive layout in the value semantics — the
// aya::Pod contract, same as guard::InodeKey.
unsafe impl aya::Pod for EgressKey {}

/// Wire-identical to `struct warden_egress_rule` in `bpf/warden.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressRule {
    pub deny: u32,
    pub generation: u32,
}

// SAFETY: repr(C), two u32s, no padding, every bit pattern valid.
unsafe impl aya::Pod for EgressRule {}

/// Wire-identical to `struct warden_lpm_v4_data` in `bpf/warden.h` (12 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV4Data {
    pub cgroup_be: [u8; 8],
    pub addr: [u8; 4],
}

// SAFETY: repr(C), pure byte arrays, 1-byte alignment, zero padding.
unsafe impl aya::Pod for LpmV4Data {}

/// Wire-identical to `struct warden_lpm_v6_data` in `bpf/warden.h` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV6Data {
    pub cgroup_be: [u8; 8],
    pub addr: [u8; 16],
}

// SAFETY: repr(C), pure byte arrays, 1-byte alignment, zero padding.
unsafe impl aya::Pod for LpmV6Data {}

/// Wire-identical to `struct warden_lpm_rule` in `bpf/warden.h` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpmRule {
    pub deny: u32,
    pub generation: u32,
    pub expires_ns: u64,
    pub port: u16,
    pub proto: u8,
    pub pkt_enforce: u8,
    pub _pad: u32,
}

// SAFETY: repr(C), naturally aligned POD integers, zero implicit padding.
unsafe impl aya::Pod for LpmRule {}

/// Ordered key representation for deterministic userspace snapshot & rollback of
/// `aya::maps::lpm_trie::Key<LpmV4Data>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV4KeySpec {
    pub prefix_len: u32,
    pub data: LpmV4Data,
}

impl LpmV4KeySpec {
    pub fn to_aya(self) -> LpmKey<LpmV4Data> {
        LpmKey::new(self.prefix_len, self.data)
    }

    pub fn from_aya(key: &LpmKey<LpmV4Data>) -> Self {
        Self {
            prefix_len: key.prefix_len(),
            data: key.data(),
        }
    }
}

/// Ordered key representation for deterministic userspace snapshot & rollback of
/// `aya::maps::lpm_trie::Key<LpmV6Data>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV6KeySpec {
    pub prefix_len: u32,
    pub data: LpmV6Data,
}

impl LpmV6KeySpec {
    pub fn to_aya(self) -> LpmKey<LpmV6Data> {
        LpmKey::new(self.prefix_len, self.data)
    }

    pub fn from_aya(key: &LpmKey<LpmV6Data>) -> Self {
        Self {
            prefix_len: key.prefix_len(),
            data: key.data(),
        }
    }
}

/// R30-T1-01: Exact-match hash key mirroring `struct warden_lpm_v4_key` for
/// `egress_cov_v4` covering-prefix lookups.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpmV4HashKey {
    pub prefix_len: u32,
    pub data: LpmV4Data,
}

// SAFETY: Plain #[repr(C)] POD with no padding (4 + 8 + 4 = 16 bytes).
unsafe impl aya::Pod for LpmV4HashKey {}

/// R30-T1-01: Exact-match hash key mirroring `struct warden_lpm_v6_key` for
/// `egress_cov_v6` covering-prefix lookups.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpmV6HashKey {
    pub prefix_len: u32,
    pub data: LpmV6Data,
}

// SAFETY: Plain #[repr(C)] POD with no padding (4 + 8 + 16 = 28 bytes).
unsafe impl aya::Pod for LpmV6HashKey {}

impl LpmV4KeySpec {
    pub fn to_hash_key(&self) -> LpmV4HashKey {
        LpmV4HashKey {
            prefix_len: self.prefix_len,
            data: self.data,
        }
    }
}

impl LpmV6KeySpec {
    pub fn to_hash_key(&self) -> LpmV6HashKey {
        LpmV6HashKey {
            prefix_len: self.prefix_len,
            data: self.data,
        }
    }
}

/// R30-T1-01: Synchronized wrapper pairing `egress_lpm_v4` with exact-match
/// `egress_cov_v4` so every insert/remove keeps covering-prefix fallback intact.
pub struct MirroredEgressLpmV4 {
    pub trie: LpmTrie<MapData, LpmV4Data, LpmRule>,
    pub cov: HashMap<MapData, LpmV4HashKey, LpmRule>,
}

impl EgressLpmV4Map for MirroredEgressLpmV4 {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
        EgressLpmV4Map::entries(&self.trie)
    }

    fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        let hk = key.to_hash_key();
        let prev = self.cov.get(&hk, 0).ok();
        self.cov
            .insert(hk, *value, 0)
            .map_err(|e| anyhow::anyhow!("could not insert egress_cov_v4 rule {key:?}: {e}"))?;
        if let Err(e) = EgressLpmV4Map::insert(&mut self.trie, key, value) {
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

    fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
        let hk = key.to_hash_key();
        let trie_res = EgressLpmV4Map::remove(&mut self.trie, key);
        let cov_res = match self.cov.remove(&hk) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "could not remove egress_cov_v4 rule {key:?}: {e}"
            )),
        };
        trie_res?;
        cov_res
    }
}

/// R30-T1-01: Synchronized wrapper pairing `egress_lpm_v6` with exact-match
/// `egress_cov_v6`.
pub struct MirroredEgressLpmV6 {
    pub trie: LpmTrie<MapData, LpmV6Data, LpmRule>,
    pub cov: HashMap<MapData, LpmV6HashKey, LpmRule>,
}

impl EgressLpmV6Map for MirroredEgressLpmV6 {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
        EgressLpmV6Map::entries(&self.trie)
    }

    fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        let hk = key.to_hash_key();
        let prev = self.cov.get(&hk, 0).ok();
        self.cov
            .insert(hk, *value, 0)
            .map_err(|e| anyhow::anyhow!("could not insert egress_cov_v6 rule {key:?}: {e}"))?;
        if let Err(e) = EgressLpmV6Map::insert(&mut self.trie, key, value) {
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

    fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
        let hk = key.to_hash_key();
        let trie_res = EgressLpmV6Map::remove(&mut self.trie, key);
        let cov_res = match self.cov.remove(&hk) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "could not remove egress_cov_v6 rule {key:?}: {e}"
            )),
        };
        trie_res?;
        cov_res
    }
}

/// Typed read/write interface over `egress_lpm_v4`.
pub trait EgressLpmV4Map {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>>;
    fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()>;
    fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()>;
}

impl EgressLpmV4Map for LpmTrie<MapData, LpmV4Data, LpmRule> {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
        let mut out = BTreeMap::new();
        for entry in self.iter() {
            let (key, val) =
                entry.map_err(|e| anyhow::anyhow!("could not enumerate egress_lpm_v4: {e}"))?;
            out.insert(LpmV4KeySpec::from_aya(&key), val);
        }
        Ok(out)
    }

    fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        let aya_key = key.to_aya();
        self.insert(&aya_key, *value, 0)
            .map_err(|e| anyhow::anyhow!("could not insert egress_lpm_v4 rule {key:?}: {e}"))
    }

    fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
        let aya_key = key.to_aya();
        self.remove(&aya_key)
            .map_err(|e| anyhow::anyhow!("could not remove egress_lpm_v4 rule {key:?}: {e}"))
    }
}

/// Typed read/write interface over `egress_lpm_v6`.
pub trait EgressLpmV6Map {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>>;
    fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> anyhow::Result<()>;
    fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()>;
}

impl EgressLpmV6Map for LpmTrie<MapData, LpmV6Data, LpmRule> {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
        let mut out = BTreeMap::new();
        for entry in self.iter() {
            let (key, val) =
                entry.map_err(|e| anyhow::anyhow!("could not enumerate egress_lpm_v6: {e}"))?;
            out.insert(LpmV6KeySpec::from_aya(&key), val);
        }
        Ok(out)
    }

    fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        let aya_key = key.to_aya();
        self.insert(&aya_key, *value, 0)
            .map_err(|e| anyhow::anyhow!("could not insert egress_lpm_v6 rule {key:?}: {e}"))
    }

    fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
        let aya_key = key.to_aya();
        self.remove(&aya_key)
            .map_err(|e| anyhow::anyhow!("could not remove egress_lpm_v6 rule {key:?}: {e}"))
    }
}

/// The smallest surface of `egress_policy` the reload state machine needs.
///
/// Keeping this as a trait is what lets map insert/remove/enumeration failures
/// be injected in an unprivileged test. The production implementation is the
/// real aya hash map; no test-only fallback exists in `Loader`.
pub trait EgressPolicyMap {
    fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>>;
    fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> anyhow::Result<()>;
    fn remove(&mut self, key: &EgressKey) -> anyhow::Result<()>;
}

impl EgressPolicyMap for HashMap<MapData, EgressKey, EgressRule> {
    fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>> {
        let mut out = BTreeMap::new();
        for entry in self.iter() {
            let (key, value) =
                entry.map_err(|e| anyhow::anyhow!("could not enumerate egress_policy: {e}"))?;
            out.insert(key, value);
        }
        Ok(out)
    }

    fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> anyhow::Result<()> {
        self.insert(key, value, 0).map_err(|e| {
            anyhow::anyhow!("could not insert egress rule {key:?}; map full or kernel refused: {e}")
        })
    }

    fn remove(&mut self, key: &EgressKey) -> anyhow::Result<()> {
        self.remove(key)
            .map_err(|e| anyhow::anyhow!("could not remove egress rule {key:?}: {e}"))
    }
}

/// The arm slot is a second, independent switch. Writes are never trusted until
/// read back, so the same interface exposes both directions.
pub trait EgressArmSlot {
    fn write(&mut self, on: bool) -> anyhow::Result<()>;
    fn read(&self) -> anyhow::Result<bool>;
}

impl EgressArmSlot for Array<MapData, u32> {
    fn write(&mut self, on: bool) -> anyhow::Result<()> {
        self.set(CFG_EGRESS_ARM, u32::from(on), 0)
            .map_err(|e| anyhow::anyhow!("could not write CFG_EGRESS_ARM: {e}"))
    }

    fn read(&self) -> anyhow::Result<bool> {
        let raw = self
            .get(&CFG_EGRESS_ARM, 0)
            .map_err(|e| anyhow::anyhow!("could not read CFG_EGRESS_ARM: {e}"))?;
        Ok(raw == 1)
    }
}

/// The one counter a *userspace* writer must increment: a refused rule insert.
///
/// The kernel increments slots 0-2 from the decision path; slot 3 exists so a
/// failed `egress_policy` update is visible in the same array the operator
/// samples. Before this trait existed the slot was documented and read but
/// never written, so "map_full=0" could not be distinguished from "failures
/// are not counted".
pub trait EgressStatsWriter {
    fn note_map_full(&mut self) -> anyhow::Result<()>;
}

impl EgressStatsWriter for Array<MapData, u64> {
    fn note_map_full(&mut self) -> anyhow::Result<()> {
        let before = self
            .get(&STAT_MAP_FULL, 0)
            .map_err(|e| anyhow::anyhow!("could not read WARDEN_EGRESS_MAP_FULL: {e}"))?;
        let after = before
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("WARDEN_EGRESS_MAP_FULL counter overflow"))?;
        self.set(STAT_MAP_FULL, after, 0)
            .map_err(|e| anyhow::anyhow!("could not write WARDEN_EGRESS_MAP_FULL: {e}"))?;
        if self.get(&STAT_MAP_FULL, 0)? != after {
            anyhow::bail!("WARDEN_EGRESS_MAP_FULL read back did not match the write");
        }
        Ok(())
    }
}

#[cfg(test)]
struct NoOpStats;

#[cfg(test)]
impl EgressStatsWriter for NoOpStats {
    fn note_map_full(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// The four cgroup hook families this build can attach. Order is stable and
/// used for reporting; a hook is only ever marked attached when the kernel
/// accepted `bpf_link_create`, never because config asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressHook {
    Connect4,
    Connect6,
    Sendmsg4,
    Sendmsg6,
}

impl EgressHook {
    pub const ALL: [EgressHook; 4] = [
        EgressHook::Connect4,
        EgressHook::Connect6,
        EgressHook::Sendmsg4,
        EgressHook::Sendmsg6,
    ];

    pub fn program_name(self) -> &'static str {
        match self {
            EgressHook::Connect4 => "warden_egress_connect4",
            EgressHook::Connect6 => "warden_egress_connect6",
            EgressHook::Sendmsg4 => "warden_egress_sendmsg4",
            EgressHook::Sendmsg6 => "warden_egress_sendmsg6",
        }
    }

    pub fn section(self) -> &'static str {
        match self {
            EgressHook::Connect4 => "cgroup/connect4",
            EgressHook::Connect6 => "cgroup/connect6",
            EgressHook::Sendmsg4 => "cgroup/sendmsg4",
            EgressHook::Sendmsg6 => "cgroup/sendmsg6",
        }
    }
}

/// Optional Phase 1 V3 packet-level `cgroup_skb/egress` hook for cutting off
/// already-established outbound connections when BOTH `CFG_EGRESS_ARM` and
/// `CFG_EGRESS_PKT_ARM` are armed.
pub const EGRESS_PKT_PROGRAM_NAME: &str = "warden_egress_pkt";

/// L4 protocol selector for LPM CIDR rules (`any` matches both TCP and UDP/ICMP).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CidrProto {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl CidrProto {
    pub fn as_u8(self) -> u8 {
        match self {
            CidrProto::Any => 0,
            CidrProto::Tcp => 6,
            CidrProto::Udp => 17,
        }
    }
}

/// One CIDR-based (or host-scoped) cgroup egress rule backed by `egress_lpm_v4|v6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressCidrRule {
    pub cidr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub protocol: CidrProto,
    /// Optional cgroup v2 directory scoping this rule; `None` applies across all
    /// attached cgroups (`cgroup_id = 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    /// Set `true` to carve out an explicit ALLOW exception inside a broader DENY CIDR.
    #[serde(default)]
    pub allow: bool,
    /// Enforce on already-established connections via `cgroup_skb/egress` when armed.
    #[serde(default = "default_true")]
    pub pkt_enforce: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledLpmKey {
    V4(LpmV4KeySpec),
    V6(LpmV6KeySpec),
}

fn mask_ipv4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(ip);
    let masked = if prefix == 0 {
        0
    } else if prefix >= 32 {
        bits
    } else {
        bits & (!0u32 << (32 - u32::from(prefix)))
    };
    Ipv4Addr::from(masked)
}

fn mask_ipv6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(ip);
    let masked = if prefix == 0 {
        0
    } else if prefix >= 128 {
        bits
    } else {
        bits & (!0u128 << (128 - u32::from(prefix)))
    };
    Ipv6Addr::from(masked)
}

/// Parse `"a.b.c.d/prefix"`, bare IPv4/IPv6, or `"::ffff:a.b.c.d/prefix"` into
/// a masked LPM key with `cgroup_id` prefix bits (`0` = wildcard cgroup).
pub fn compile_cidr_key(raw: &str, cgroup_id: u64) -> anyhow::Result<CompiledLpmKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("CIDR cannot be empty");
    }
    let (addr_part, prefix_part) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (trimmed, None),
    };
    let ip = IpAddr::from_str(addr_part)
        .map_err(|e| anyhow::anyhow!("invalid CIDR address {raw:?}: {e}"))?;
    let cg_be = cgroup_id.to_be_bytes();

    match ip {
        IpAddr::V4(v4) => {
            let pfx = match prefix_part {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| anyhow::anyhow!("invalid IPv4 prefix length in {raw:?}"))?,
                None => 32,
            };
            if pfx > 32 {
                anyhow::bail!("IPv4 prefix /{pfx} exceeds 32 in {raw:?}");
            }
            let masked = mask_ipv4(v4, pfx);
            Ok(CompiledLpmKey::V4(LpmV4KeySpec {
                prefix_len: 64 + u32::from(pfx),
                data: LpmV4Data {
                    cgroup_be: cg_be,
                    addr: masked.octets(),
                },
            }))
        }
        IpAddr::V6(v6) => {
            let pfx = match prefix_part {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| anyhow::anyhow!("invalid IPv6 prefix length in {raw:?}"))?,
                None => 128,
            };
            if pfx > 128 {
                anyhow::bail!("IPv6 prefix /{pfx} exceeds 128 in {raw:?}");
            }
            // Canonicalize `::ffff:a.b.c.d[/p]` where p >= 96 into AF_INET LPM_TRIE
            // so a dual-stack mapped socket cannot bypass an IPv4 rule.
            if let Some(v4) = v6.to_ipv4_mapped() {
                if pfx >= 96 {
                    let v4_pfx = pfx - 96;
                    let masked = mask_ipv4(v4, v4_pfx);
                    return Ok(CompiledLpmKey::V4(LpmV4KeySpec {
                        prefix_len: 64 + u32::from(v4_pfx),
                        data: LpmV4Data {
                            cgroup_be: cg_be,
                            addr: masked.octets(),
                        },
                    }));
                }
            }
            let masked = mask_ipv6(v6, pfx);
            Ok(CompiledLpmKey::V6(LpmV6KeySpec {
                prefix_len: 64 + u32::from(pfx),
                data: LpmV6Data {
                    cgroup_be: cg_be,
                    addr: masked.octets(),
                },
            }))
        }
    }
}

/// SEC-03 / SEC-04: Returns true if LPM prefix `net` covers `target`.
/// When `allow_wildcard_cgroup` is true, a host-wide (`cgroup_be == [0; 8]`)
/// `net` rule also covers a cgroup-specific `target`.
pub fn lpm_v4_key_covers(
    net: &LpmV4KeySpec,
    target: &LpmV4KeySpec,
    allow_wildcard_cgroup: bool,
) -> bool {
    let cg_ok = net.data.cgroup_be == target.data.cgroup_be
        || (allow_wildcard_cgroup && net.data.cgroup_be == [0u8; 8]);
    if !cg_ok || net.prefix_len < 64 || target.prefix_len < 64 {
        return false;
    }
    let net_pfx = net.prefix_len - 64;
    let target_pfx = target.prefix_len - 64;
    if net_pfx > target_pfx || net_pfx > 32 {
        return false;
    }
    if net_pfx == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(32 - net_pfx).unwrap_or(0);
    (u32::from_be_bytes(net.data.addr) & mask) == (u32::from_be_bytes(target.data.addr) & mask)
}

/// IPv6 counterpart to [`lpm_v4_key_covers`].
pub fn lpm_v6_key_covers(
    net: &LpmV6KeySpec,
    target: &LpmV6KeySpec,
    allow_wildcard_cgroup: bool,
) -> bool {
    let cg_ok = net.data.cgroup_be == target.data.cgroup_be
        || (allow_wildcard_cgroup && net.data.cgroup_be == [0u8; 8]);
    if !cg_ok || net.prefix_len < 64 || target.prefix_len < 64 {
        return false;
    }
    let net_pfx = net.prefix_len - 64;
    let target_pfx = target.prefix_len - 64;
    if net_pfx > target_pfx || net_pfx > 128 {
        return false;
    }
    if net_pfx == 0 {
        return true;
    }
    let mask = u128::MAX.checked_shl(128 - net_pfx).unwrap_or(0);
    (u128::from_be_bytes(net.data.addr) & mask) == (u128::from_be_bytes(target.data.addr) & mask)
}

impl EgressCidrRule {
    pub fn compile(
        &self,
        generation: u32,
        expires_ns: u64,
        resolve_cgroup: &dyn Fn(&Path) -> anyhow::Result<u64>,
    ) -> anyhow::Result<(CompiledLpmKey, LpmRule)> {
        let cgid = match self.cgroup_path.as_deref() {
            Some(p) => resolve_cgroup(p)?,
            None => 0,
        };
        let key = compile_cidr_key(&self.cidr, cgid)?;
        let rule = LpmRule {
            deny: u32::from(!self.allow),
            generation,
            expires_ns,
            port: self.port.to_be(),
            proto: self.protocol.as_u8(),
            pkt_enforce: u8::from(self.pkt_enforce),
            _pad: 0,
        };
        Ok((key, rule))
    }
}

/// Which hooks are confirmed attached. `Default` is all false — "nothing
/// attached" is the safe initial fact, and `all()` is the only thing that may
/// upgrade a policy claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressHooks {
    pub connect4: bool,
    pub connect6: bool,
    pub sendmsg4: bool,
    pub sendmsg6: bool,
}

impl EgressHooks {
    pub fn mark(&mut self, hook: EgressHook) {
        match hook {
            EgressHook::Connect4 => self.connect4 = true,
            EgressHook::Connect6 => self.connect6 = true,
            EgressHook::Sendmsg4 => self.sendmsg4 = true,
            EgressHook::Sendmsg6 => self.sendmsg6 = true,
        }
    }

    pub fn has(self, hook: EgressHook) -> bool {
        match hook {
            EgressHook::Connect4 => self.connect4,
            EgressHook::Connect6 => self.connect6,
            EgressHook::Sendmsg4 => self.sendmsg4,
            EgressHook::Sendmsg6 => self.sendmsg6,
        }
    }

    /// True only when every hook the object ships is attached. A one-sided
    /// attach (IPv4 only, say) is a partial view and must be reported as such —
    /// it must never be read as "egress is enforced".
    pub fn all(self) -> bool {
        EgressHook::ALL.iter().all(|h| self.has(*h))
    }

    pub fn count(self) -> usize {
        EgressHook::ALL.iter().filter(|h| self.has(**h)).count()
    }

    pub fn summary(self) -> String {
        let names: Vec<&str> = EgressHook::ALL
            .iter()
            .filter(|h| self.has(**h))
            .map(|h| h.section())
            .collect();
        if names.is_empty() {
            "none attached".to_string()
        } else {
            names.join(", ")
        }
    }
}

/// L4 protocol in an exact rule. Default TCP because the pre-existing
/// `deny_destinations` spelling (`ip:port`) has always described a TCP dial.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressProtocol {
    #[default]
    Tcp,
    Udp,
}

impl EgressProtocol {
    pub fn as_ipproto(self) -> u32 {
        match self {
            EgressProtocol::Tcp => 6,  // IPPROTO_TCP
            EgressProtocol::Udp => 17, // IPPROTO_UDP
        }
    }
}

/// One operator-authored deny rule. `port = 0` is the only wildcard the kernel
/// understands: "any port for this address+protocol". There is no hostname,
/// CIDR, or process-name wildcard — a deny must name an address an operator can
/// read and audit. An IPv4-mapped IPv6 literal names the same endpoint as the
/// equivalent dotted IPv4 literal and compiles to the same canonical key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDeny {
    pub address: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub protocol: EgressProtocol,
}

impl EgressDeny {
    /// Compile the human rule into the exact ABI key the BPF map is keyed by.
    /// Invalid input is an error, never a silently-looser rule: an unparseable
    /// address must not become "deny 0.0.0.0" (which could block far more than
    /// the operator intended) or be dropped from the map unnoticed.
    pub fn to_key(&self) -> anyhow::Result<EgressKey> {
        let ip = IpAddr::from_str(self.address.trim())
            .map_err(|e| anyhow::anyhow!("invalid egress deny address {:?}: {e}", self.address))?;
        let mut full = [0u8; 16];
        let family = match ip {
            IpAddr::V4(v4) => {
                full[..4].copy_from_slice(&v4.octets());
                2u32 // AF_INET
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                // F06: `::ffff:a.b.c.d` is the same logical endpoint as `a.b.c.d`.
                // Canonicalize it here, the single policy-key boundary, so a
                // dotted IPv4 deny and a mapped observation share one key.
                Some(v4) => {
                    full[..4].copy_from_slice(&v4.octets());
                    2u32 // AF_INET
                }
                None => {
                    full[..16].copy_from_slice(&v6.octets());
                    10u32 // AF_INET6
                }
            },
        };
        Ok(EgressKey {
            family,
            protocol: self.protocol.as_ipproto(),
            addr: full,
            port: self.port.to_be(),
            _pad: 0,
        })
    }
}

/// The live view of the egress policy. `generation` is monotonically increasing
/// and only advances on a fully successful sync; `ready` is false after a failed
/// sync whose rollback could not be fully confirmed.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    generation: u32,
    current: BTreeMap<EgressKey, EgressRule>,
    ready: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            generation: 0,
            current: BTreeMap::new(),
            ready: true, // an empty, never-written policy is a valid policy
        }
    }
}

impl EgressPolicy {
    /// Build the exact desired map contents. Duplicate keys collapse (last wins)
    /// so a config with the same rule twice cannot waste one of the 256 slots.
    pub fn plan(
        denies: &[EgressDeny],
        generation: u32,
    ) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>> {
        let mut out = BTreeMap::new();
        for d in denies {
            let key = d.to_key()?;
            out.insert(
                key,
                EgressRule {
                    deny: 1,
                    generation,
                },
            );
        }
        // WRD-04: For any port-specific DENY rule, insert a companion port=0 hint
        // (deny = 2 = WARDEN_EGRESS_HINT_PORT_DENY) if no full port=0 DENY already
        // exists, so ext_overflow / fragmented packets still fail closed in BPF.
        let port_keys: Vec<EgressKey> = out.keys().filter(|k| k.port != 0).copied().collect();
        for pk in port_keys {
            let mut hint_key = pk;
            hint_key.port = 0;
            out.entry(hint_key).or_insert(EgressRule {
                deny: 2,
                generation,
            });
        }
        if out.len() > EGRESS_POLICY_MAX {
            anyhow::bail!(
                "{} distinct egress deny rule(s) exceed the kernel map capacity of {EGRESS_POLICY_MAX}",
                out.len()
            );
        }
        Ok(out)
    }

    /// Reconcile `denies` into the live kernel map.
    ///
    /// Rollback contract: snapshot the old contents first. On any kernel write
    /// failure, remove everything this call touched and re-install the snapshot.
    /// `ready` is set false if rollback cannot be confirmed, which propagates to
    /// `Preflight::policy_map_ready` and therefore degrades the enforcement
    /// claim — a partial map is never presented as complete coverage.
    /// Same transactional reconciliation, but records a refused insert in the
    /// shared `egress_stats` array so an operator sees the coverage gap.
    pub fn sync_with_stats<M: EgressPolicyMap, S: EgressStatsWriter>(
        &mut self,
        map: &mut M,
        denies: &[EgressDeny],
        stats: &mut S,
    ) -> anyhow::Result<usize> {
        let next_gen = self.generation.wrapping_add(1).max(1);
        let desired = Self::plan(denies, next_gen)?;
        let snapshot = self.current.clone();

        // Reads of the live map are the authoritative "what is actually there"
        // before we change it; `self.current` is a cache of our own last write.
        let present = match map.entries() {
            Ok(entries) => entries,
            Err(e) => {
                self.ready = false;
                return Err(e);
            }
        };
        let _ = &snapshot;
        // R41-T1-02: Journal only keys actually removed, overwritten, or inserted
        // so rollback restores live non-u32::MAX entries (including dynamic
        // quarantine rules) and never fails removing keys that were never inserted.
        let mut removed_entries: Vec<(EgressKey, EgressRule)> = Vec::new();
        let mut mutated_desired: Vec<(EgressKey, Option<EgressRule>)> = Vec::new();

        let mut failed: Option<anyhow::Error> = None;
        for (k, v) in &present {
            // Preserve live containment allow rules (`generation == u32::MAX`) across SIGHUP.
            if v.generation == u32::MAX {
                continue;
            }
            if !desired.contains_key(k) {
                if map.remove(k).is_err() {
                    failed = Some(anyhow::anyhow!("could not remove stale egress rule {k:?}"));
                    break;
                }
                removed_entries.push((*k, *v));
            }
        }
        let mut stats_note: Option<anyhow::Error> = None;
        if failed.is_none() {
            for (k, v) in &desired {
                // RC7-069: Never overwrite an active host-containment lifeline (`u32::MAX`).
                if present.get(k).is_some_and(|pv| pv.generation == u32::MAX) {
                    continue;
                }
                let prev_val = present.get(k).copied();
                if map.insert(k, v).is_err() {
                    // Exactly once, at the refusal itself: no later rollback
                    // step may inflate this count with its own bookkeeping.
                    stats_note = stats.note_map_full().err();
                    failed = Some(anyhow::anyhow!(
                        "could not insert egress rule {k:?}; map full or kernel refused"
                    ));
                    break;
                }
                mutated_desired.push((*k, prev_val));
            }
        }

        if let Some(err) = failed {
            // R41-T1-01: Seed live_lifelines from `present` and fail closed
            // (abort destructive rollback loops) if refreshing `map.entries()` fails.
            let mut live_lifelines: std::collections::BTreeSet<EgressKey> = present
                .iter()
                .filter(|(_, v)| v.generation == u32::MAX)
                .map(|(k, _)| *k)
                .collect();
            let mut rollback_ok = true;
            match map.entries() {
                Ok(live_entries) => {
                    for (k, v) in live_entries {
                        if v.generation == u32::MAX {
                            live_lifelines.insert(k);
                        }
                    }
                    // Undo inserted/overwritten desired keys in reverse order.
                    for (k, prev_val) in mutated_desired.iter().rev() {
                        if live_lifelines.contains(k) {
                            continue;
                        }
                        match prev_val {
                            Some(old_rule) => {
                                if map.insert(k, old_rule).is_err() {
                                    rollback_ok = false;
                                }
                            }
                            None => {
                                if map.remove(k).is_err() {
                                    rollback_ok = false;
                                }
                            }
                        }
                    }
                    // Restore removed live non-u32::MAX entries (static + dynamic quarantine).
                    for (k, old_rule) in removed_entries.iter().rev() {
                        if live_lifelines.contains(k) {
                            continue;
                        }
                        if map.insert(k, old_rule).is_err() {
                            rollback_ok = false;
                        }
                    }
                }
                Err(refresh_err) => {
                    log::error!(
                        "egress: endpoint:self_degraded: map.entries() failed during policy rollback ({refresh_err}); aborting destructive rollback to protect u32::MAX lifelines"
                    );
                    rollback_ok = false;
                }
            }
            self.ready = false;
            let stats_detail = match stats_note {
                Some(e) => format!("; map-full counter write FAILED: {e}"),
                None => String::new(),
            };
            return Err(anyhow::anyhow!(
                "{err}; rollback {}{stats_detail}",
                if rollback_ok {
                    "restored the previous generation"
                } else {
                    "COULD NOT BE CONFIRMED — treat egress policy as DEGRADED"
                }
            ));
        }

        self.current = desired;
        self.generation = next_gen;
        self.ready = true;
        Ok(self.current.len())
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn len(&self) -> usize {
        self.current.len()
    }

    pub fn is_empty(&self) -> bool {
        self.current.is_empty()
    }

    /// The kernel facts this policy contributes to `policy::Preflight`. The
    /// program and hook bits come from the caller (verified at attach time);
    /// this only answers "is the policy map in a known-good generation".
    pub fn preflight_part(&self) -> bool {
        self.ready
    }

    /// Read the live map back and require the exact generation that was just
    /// planned. A write that returned success but did not land is not a policy.
    pub fn verify<M: EgressPolicyMap>(
        map: &M,
        expected: &BTreeMap<EgressKey, EgressRule>,
    ) -> anyhow::Result<()> {
        // RC7-069: Ignore active host-containment lifelines (`generation == u32::MAX`)
        // preserved across SIGHUP so verify_map never triggers spurious containment rollback.
        let all_entries = map.entries()?;
        let lifeline_keys: std::collections::BTreeSet<EgressKey> = all_entries
            .iter()
            .filter(|(_, v)| v.generation == u32::MAX)
            .map(|(k, _)| *k)
            .collect();
        let actual: BTreeMap<EgressKey, EgressRule> = all_entries
            .into_iter()
            .filter(|(_, v)| v.generation != u32::MAX)
            .collect();
        let expected_filtered: BTreeMap<EgressKey, EgressRule> = expected
            .iter()
            .filter(|(k, _)| !lifeline_keys.contains(k))
            .map(|(k, v)| (*k, *v))
            .collect();
        if actual.len() != expected_filtered.len() {
            anyhow::bail!(
                "egress policy verification failed: kernel map has {} non-containment entr(y/ies), expected {}",
                actual.len(),
                expected_filtered.len()
            );
        }
        for (key, rule) in expected {
            // If containment inserted a lifeline (`u32::MAX`) on the same key, skip overwrite comparison.
            if !actual.contains_key(key) {
                let all_entries = map.entries()?;
                if all_entries
                    .get(key)
                    .is_some_and(|live| live.generation == u32::MAX)
                {
                    continue;
                }
                anyhow::bail!("egress verification key disappeared");
            }
            let live = actual
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("egress verification key disappeared"))?;
            if live.deny != rule.deny || live.generation != rule.generation {
                anyhow::bail!(
                    "egress policy verification failed for {key:?}: live {:?} != planned {:?}",
                    live,
                    rule
                );
            }
        }
        Ok(())
    }

    pub fn verify_map<M: EgressPolicyMap>(&self, map: &M) -> anyhow::Result<()> {
        Self::verify(map, &self.current)
    }
}

/// A snapshot of the kernel's egress counters. Every field is monotonic since
/// load; callers that want "just now" must difference two samples.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressStats {
    pub hit_allow: u64,
    pub hit_deny: u64,
    pub denied: u64,
    pub map_full: u64,
    pub pkt_shadow: u64,
    pub pkt_denied: u64,
}

impl EgressStats {
    pub fn read(map: &Array<MapData, u64>) -> anyhow::Result<Self> {
        // Read every slot declared by the shared ABI, then name them. If
        // warden.h and this file disagree on the count, the read fails loudly
        // rather than leaving a counter unobserved (a silent zero would be the
        // same false reassurance W-02 removed for the ring).
        let mut slots = [0u64; EGRESS_STATS];
        for (index, slot) in slots.iter_mut().enumerate() {
            *slot = map.get(&(index as u32), 0)?;
        }
        Ok(Self {
            hit_allow: slots[STAT_HIT_ALLOW as usize],
            hit_deny: slots[STAT_HIT_DENY as usize],
            denied: slots[STAT_DENIED as usize],
            map_full: slots[STAT_MAP_FULL as usize],
            pkt_shadow: slots[STAT_PKT_SHADOW as usize],
            pkt_denied: slots[STAT_PKT_DENIED as usize],
        })
    }

    /// True when this sample proves an armed rule actually refused an operation
    /// or dropped an established packet. A nonzero `hit_deny`/`pkt_shadow` alone
    /// is only shadow-mode accounting.
    pub fn has_verified_denial(self) -> bool {
        self.denied > 0 || self.pkt_denied > 0
    }
}

/// Stateful, rollback-safe synchronizer for `egress_lpm_v4` and `egress_lpm_v6`.
#[derive(Debug, Clone, Default)]
pub struct LpmPolicyState {
    pub generation: u32,
    pub v4: BTreeMap<LpmV4KeySpec, LpmRule>,
    pub v6: BTreeMap<LpmV6KeySpec, LpmRule>,
    pub ready: bool,
}

impl LpmPolicyState {
    pub fn new() -> Self {
        Self {
            generation: 0,
            v4: BTreeMap::new(),
            v6: BTreeMap::new(),
            ready: true,
        }
    }

    pub fn plan(
        rules: &[EgressCidrRule],
        generation: u32,
        resolve_cgroup: &dyn Fn(&Path) -> anyhow::Result<u64>,
    ) -> anyhow::Result<(
        BTreeMap<LpmV4KeySpec, LpmRule>,
        BTreeMap<LpmV6KeySpec, LpmRule>,
    )> {
        let mut v4 = BTreeMap::new();
        let mut v6 = BTreeMap::new();
        // R29-T1-01: Merge or reject same-prefix LPM collisions instead of silently
        // overwriting an earlier broader DENY with a narrower DENY or ALLOW.
        let merge_same_prefix = |prev: LpmRule,
                                 next: LpmRule,
                                 label: &str|
         -> anyhow::Result<LpmRule> {
            if prev.deny == next.deny
                && prev.port == next.port
                && prev.proto == next.proto
                && prev.pkt_enforce == next.pkt_enforce
            {
                return Ok(next);
            }
            if prev.deny == 1 && next.deny == 1 {
                let prev_subsumes = (prev.port == 0 || prev.port == next.port)
                    && (prev.proto == 0 || prev.proto == next.proto)
                    && prev.pkt_enforce >= next.pkt_enforce;
                if prev_subsumes {
                    return Ok(prev);
                }
                let next_subsumes = (next.port == 0 || next.port == prev.port)
                    && (next.proto == 0 || next.proto == prev.proto)
                    && next.pkt_enforce >= prev.pkt_enforce;
                if next_subsumes {
                    return Ok(next);
                }
                anyhow::bail!("incompatible duplicate static {label} DENY rules on same prefix");
            }
            if prev.deny == 0 && next.deny == 0 {
                let prev_subsumes = (prev.port == 0 || prev.port == next.port)
                    && (prev.proto == 0 || prev.proto == next.proto);
                if prev_subsumes {
                    return Ok(prev);
                }
                let next_subsumes = (next.port == 0 || next.port == prev.port)
                    && (next.proto == 0 || next.proto == prev.proto);
                if next_subsumes {
                    return Ok(next);
                }
                anyhow::bail!("incompatible duplicate static {label} ALLOW rules on same prefix");
            }
            anyhow::bail!("conflicting static {label} ALLOW and DENY rules on same prefix");
        };
        let mut explicit_v4_keys = std::collections::BTreeSet::new();
        let mut mirrored_v4: Vec<(LpmV4KeySpec, LpmRule)> = Vec::new();
        for rule in rules {
            match rule.compile(generation, 0, resolve_cgroup)? {
                (CompiledLpmKey::V4(k), v) => {
                    explicit_v4_keys.insert(k);
                    if let Some(&prev) = v4.get(&k) {
                        let merged = merge_same_prefix(prev, v, "IPv4 CIDR")?;
                        v4.insert(k, merged);
                    } else {
                        v4.insert(k, v);
                    }
                }
                (CompiledLpmKey::V6(k), v) => {
                    if let Some(&prev) = v6.get(&k) {
                        let merged = merge_same_prefix(prev, v, "IPv6 CIDR")?;
                        v6.insert(k, merged);
                    } else {
                        v6.insert(k, v);
                    }
                    // H-10 + R29-T1-01: Defer ::/0 / ::ffff:0:0/96 mirroring until after
                    // all explicit rules are collected, and reconcile conflicts cleanly.
                    let v6_pfx = k.prefix_len.saturating_sub(64);
                    if v6_pfx <= 96 {
                        let mapped_prefix = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0);
                        let masked_mapped = mask_ipv6(mapped_prefix, v6_pfx as u8);
                        if masked_mapped.octets() == k.data.addr {
                            let v4_key = LpmV4KeySpec {
                                prefix_len: 64,
                                data: LpmV4Data {
                                    cgroup_be: k.data.cgroup_be,
                                    addr: [0, 0, 0, 0],
                                },
                            };
                            mirrored_v4.push((v4_key, v));
                        }
                    }
                }
            }
        }
        for (v4_key, v) in mirrored_v4 {
            if explicit_v4_keys.contains(&v4_key) {
                continue;
            }
            if let Some(&prev) = v4.get(&v4_key) {
                let merged = merge_same_prefix(prev, v, "IPv4-mirrored-from-IPv6 CIDR")?;
                v4.insert(v4_key, merged);
            } else {
                v4.insert(v4_key, v);
            }
        }
        // FINDING-002: Prevent overlapping static CIDR rules from silently
        // shadowing a broader static DENY rule in the single-lookup LPM trie.
        // - If a narrower static DENY is completely subsumed by a broader
        //   static DENY (same cgroup, broader or equal port/proto/pkt_enforce),
        //   drop the redundant narrower entry so it cannot punch a port/proto hole.
        // - If a narrower static DENY or port/proto-scoped ALLOW overlaps a
        //   broader static DENY with incompatible port/proto, fail closed.
        let mut drop_v4 = Vec::new();
        for (nk, nv) in &v4 {
            for (dk, dv) in &v4 {
                if dk == nk || dv.deny != 1 || !lpm_v4_key_covers(dk, nk, false) {
                    continue;
                }
                if nv.deny == 1 {
                    let subsumed = (dv.port == 0 || dv.port == nv.port)
                        && (dv.proto == 0 || dv.proto == nv.proto)
                        && dv.pkt_enforce >= nv.pkt_enforce;
                    if subsumed {
                        drop_v4.push(*nk);
                        break;
                    } else {
                        anyhow::bail!(
                            "overlapping static IPv4 CIDR DENY rules would shadow broader rule (broader={dk:?}, narrower={nk:?})"
                        );
                    }
                } else if nv.port != 0 || nv.proto != 0 {
                    anyhow::bail!(
                        "port/proto-scoped static IPv4 CIDR ALLOW would punch a hole in broader DENY rule (broader={dk:?}, narrower={nk:?})"
                    );
                }
            }
        }
        for k in drop_v4 {
            v4.remove(&k);
        }
        let mut drop_v6 = Vec::new();
        for (nk, nv) in &v6 {
            for (dk, dv) in &v6 {
                if dk == nk || dv.deny != 1 || !lpm_v6_key_covers(dk, nk, false) {
                    continue;
                }
                if nv.deny == 1 {
                    let subsumed = (dv.port == 0 || dv.port == nv.port)
                        && (dv.proto == 0 || dv.proto == nv.proto)
                        && dv.pkt_enforce >= nv.pkt_enforce;
                    if subsumed {
                        drop_v6.push(*nk);
                        break;
                    } else {
                        anyhow::bail!(
                            "overlapping static IPv6 CIDR DENY rules would shadow broader rule (broader={dk:?}, narrower={nk:?})"
                        );
                    }
                } else if nv.port != 0 || nv.proto != 0 {
                    anyhow::bail!(
                        "port/proto-scoped static IPv6 CIDR ALLOW would punch a hole in broader DENY rule (broader={dk:?}, narrower={nk:?})"
                    );
                }
            }
        }
        for k in drop_v6 {
            v6.remove(&k);
        }

        if v4.len() > EGRESS_LPM_MAX || v6.len() > EGRESS_LPM_MAX {
            anyhow::bail!(
                "LPM policy exceeds map capacity {EGRESS_LPM_MAX} (v4={}, v6={})",
                v4.len(),
                v6.len()
            );
        }
        Ok((v4, v6))
    }

    pub fn sync_with_stats<M4: EgressLpmV4Map, M6: EgressLpmV6Map, S: EgressStatsWriter>(
        &mut self,
        map4: &mut M4,
        map6: &mut M6,
        rules: &[EgressCidrRule],
        resolve_cgroup: &dyn Fn(&Path) -> anyhow::Result<u64>,
        stats: &mut S,
    ) -> anyhow::Result<(usize, usize)> {
        let next_gen = self.generation.wrapping_add(1).max(1);
        let (desired_v4, desired_v6) = Self::plan(rules, next_gen, resolve_cgroup)?;
        let snap_v4 = self.v4.clone();
        let snap_v6 = self.v6.clone();

        let live_v4 = map4.entries()?;
        let live_v6 = map6.entries()?;

        // R17-T1-01: Build protected u32::MAX key sets from the LIVE kernel BPF
        // maps (not only in-memory `snap_v4`/`snap_v6`), because `containment.rs`
        // writes u32::MAX lifelines and catch-all DENY rules directly into the
        // kernel maps bypassing `LpmPolicyState`.
        let protected_v4: std::collections::BTreeSet<LpmV4KeySpec> = live_v4
            .iter()
            .filter(|(_, v)| v.generation == u32::MAX)
            .map(|(k, _)| *k)
            .collect();
        let protected_v6: std::collections::BTreeSet<LpmV6KeySpec> = live_v6
            .iter()
            .filter(|(_, v)| v.generation == u32::MAX)
            .map(|(k, _)| *k)
            .collect();

        let mut fail: Option<anyhow::Error> = None;
        let mut stats_note: Option<anyhow::Error> = None;

        // W8-M15: Exact transaction journal — track only keys actually inserted
        // and dynamic TTL entries actually evicted so rollback never calls
        // remove() on uninserted keys (ENOENT) and never drops dynamic TTL rules.
        let mut inserted_v4: Vec<LpmV4KeySpec> = Vec::new();
        let mut inserted_v6: Vec<LpmV6KeySpec> = Vec::new();
        let mut removed_static_v4: Vec<(LpmV4KeySpec, LpmRule)> = Vec::new();
        let mut removed_static_v6: Vec<(LpmV6KeySpec, LpmRule)> = Vec::new();
        let mut evicted_dyn_v4: Vec<(LpmV4KeySpec, LpmRule)> = Vec::new();
        let mut evicted_dyn_v6: Vec<(LpmV6KeySpec, LpmRule)> = Vec::new();
        // R37-T2-03: Snapshot active dynamic TTL entries overwritten by static inserts
        // so rollback restores them instead of deleting them via `!snap_v4.contains_key(k)`.
        let mut overwritten_dyn_v4: Vec<(LpmV4KeySpec, LpmRule)> = Vec::new();
        let mut overwritten_dyn_v6: Vec<(LpmV6KeySpec, LpmRule)> = Vec::new();

        // Preserve non-static runtime rules (`expires_ns != 0`) EXCEPT those
        // shadowed by a broader permanent wildcard DENY rule (SEC-03, mirroring
        // XDP C-04), while reconciling static generation rules (`expires_ns == 0`).
        for (k, v) in &live_v4 {
            if v.generation == u32::MAX {
                continue;
            }
            let shadowed_by_perm_deny = v.expires_ns != 0
                && desired_v4.iter().any(|(dk, dv)| {
                    dv.deny == 1
                        && dv.expires_ns == 0
                        && lpm_v4_key_covers(dk, k, false)
                        && (dv.port == 0 || dv.port == v.port)
                        && (dv.proto == 0 || dv.proto == v.proto)
                        && dv.pkt_enforce >= v.pkt_enforce
                });
            if (v.expires_ns == 0 && !desired_v4.contains_key(k)) || shadowed_by_perm_deny {
                if map4.remove(k).is_err() {
                    fail = Some(anyhow::anyhow!("failed to remove stale egress_lpm_v4 rule"));
                    break;
                }
                if v.expires_ns != 0 {
                    evicted_dyn_v4.push((*k, *v));
                } else {
                    removed_static_v4.push((*k, *v));
                }
            }
        }
        if fail.is_none() {
            for (k, v) in &live_v6 {
                if v.generation == u32::MAX {
                    continue;
                }
                let shadowed_by_perm_deny = v.expires_ns != 0
                    && desired_v6.iter().any(|(dk, dv)| {
                        dv.deny == 1
                            && dv.expires_ns == 0
                            && lpm_v6_key_covers(dk, k, false)
                            && (dv.port == 0 || dv.port == v.port)
                            && (dv.proto == 0 || dv.proto == v.proto)
                            && dv.pkt_enforce >= v.pkt_enforce
                    });
                if (v.expires_ns == 0 && !desired_v6.contains_key(k)) || shadowed_by_perm_deny {
                    if map6.remove(k).is_err() {
                        fail = Some(anyhow::anyhow!("failed to remove stale egress_lpm_v6 rule"));
                        break;
                    }
                    if v.expires_ns != 0 {
                        evicted_dyn_v6.push((*k, *v));
                    } else {
                        removed_static_v6.push((*k, *v));
                    }
                }
            }
        }
        // W8-H08 + R29-T1-04: Ensure dynamic pins/quarantine entries (expires_ns != 0)
        // cannot exhaust EGRESS_LPM_MAX, using O(log N) BTreeSet lookup instead of O(N^2).
        if fail.is_none() {
            if let Ok(cur_v4) = map4.entries() {
                let cur_v4_keys: std::collections::BTreeSet<LpmV4KeySpec> =
                    cur_v4.keys().copied().collect();
                let new_needed = desired_v4
                    .keys()
                    .filter(|dk| !cur_v4_keys.contains(*dk))
                    .count();
                if cur_v4.len().saturating_add(new_needed) > EGRESS_LPM_MAX {
                    let overflow = cur_v4.len().saturating_add(new_needed) - EGRESS_LPM_MAX;
                    let mut dyn_v4: Vec<(LpmV4KeySpec, LpmRule)> = cur_v4
                        .iter()
                        .filter(|(ck, cv)| {
                            cv.expires_ns != 0
                                && cv.generation != u32::MAX
                                && !desired_v4.contains_key(ck)
                        })
                        .map(|(ck, cv)| (*ck, *cv))
                        .collect();
                    dyn_v4.sort_by_key(|(_, rule)| rule.expires_ns);
                    for (ek, erule) in dyn_v4.into_iter().take(overflow) {
                        if map4.remove(&ek).is_ok() {
                            evicted_dyn_v4.push((ek, erule));
                        }
                    }
                }
            }
            if let Ok(cur_v6) = map6.entries() {
                let cur_v6_keys: std::collections::BTreeSet<LpmV6KeySpec> =
                    cur_v6.keys().copied().collect();
                let new_needed = desired_v6
                    .keys()
                    .filter(|dk| !cur_v6_keys.contains(*dk))
                    .count();
                if cur_v6.len().saturating_add(new_needed) > EGRESS_LPM_MAX {
                    let overflow = cur_v6.len().saturating_add(new_needed) - EGRESS_LPM_MAX;
                    let mut dyn_v6: Vec<(LpmV6KeySpec, LpmRule)> = cur_v6
                        .iter()
                        .filter(|(ck, cv)| {
                            cv.expires_ns != 0
                                && cv.generation != u32::MAX
                                && !desired_v6.contains_key(ck)
                        })
                        .map(|(ck, cv)| (*ck, *cv))
                        .collect();
                    dyn_v6.sort_by_key(|(_, rule)| rule.expires_ns);
                    for (ek, erule) in dyn_v6.into_iter().take(overflow) {
                        if map6.remove(&ek).is_ok() {
                            evicted_dyn_v6.push((ek, erule));
                        }
                    }
                }
            }
        }
        if fail.is_none() {
            for (k, v) in &desired_v4 {
                if protected_v4.contains(k)
                    || snap_v4.get(k).is_some_and(|cur| cur.generation == u32::MAX)
                {
                    continue;
                }
                if let Some(prev) = live_v4.get(k) {
                    if prev.expires_ns != 0 && prev.generation != u32::MAX {
                        overwritten_dyn_v4.push((*k, *prev));
                    }
                }
                if map4.insert(k, v).is_err() {
                    stats_note = stats.note_map_full().err();
                    fail = Some(anyhow::anyhow!("failed to insert egress_lpm_v4 rule {k:?}"));
                    break;
                }
                inserted_v4.push(*k);
            }
        }
        if fail.is_none() {
            for (k, v) in &desired_v6 {
                if protected_v6.contains(k)
                    || snap_v6.get(k).is_some_and(|cur| cur.generation == u32::MAX)
                {
                    continue;
                }
                if let Some(prev) = live_v6.get(k) {
                    if prev.expires_ns != 0 && prev.generation != u32::MAX {
                        overwritten_dyn_v6.push((*k, *prev));
                    }
                }
                if map6.insert(k, v).is_err() {
                    stats_note = stats.note_map_full().err();
                    fail = Some(anyhow::anyhow!("failed to insert egress_lpm_v6 rule {k:?}"));
                    break;
                }
                inserted_v6.push(*k);
            }
        }

        if let Some(err) = fail {
            let mut rb_ok = true;
            for k in &inserted_v4 {
                if protected_v4.contains(k)
                    || snap_v4.get(k).is_some_and(|cur| cur.generation == u32::MAX)
                {
                    continue;
                }
                if !snap_v4.contains_key(k) && map4.remove(k).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &snap_v4 {
                if protected_v4.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map4.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &removed_static_v4 {
                if protected_v4.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map4.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &overwritten_dyn_v4 {
                if map4.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &evicted_dyn_v4 {
                if protected_v4.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map4.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for k in &inserted_v6 {
                if protected_v6.contains(k)
                    || snap_v6.get(k).is_some_and(|cur| cur.generation == u32::MAX)
                {
                    continue;
                }
                if !snap_v6.contains_key(k) && map6.remove(k).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &snap_v6 {
                if protected_v6.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map6.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &removed_static_v6 {
                if protected_v6.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map6.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &overwritten_dyn_v6 {
                if map6.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            for (k, v) in &evicted_dyn_v6 {
                if protected_v6.contains(k) || v.generation == u32::MAX {
                    continue;
                }
                if map6.insert(k, v).is_err() {
                    rb_ok = false;
                }
            }
            self.ready = false;
            let s_msg = stats_note
                .map(|e| format!("; map-full stat write failed: {e}"))
                .unwrap_or_default();
            return Err(anyhow::anyhow!(
                "{err}; LPM rollback {}{s_msg}",
                if rb_ok {
                    "restored prior generation"
                } else {
                    "INCOMPLETE — DEGRADED"
                }
            ));
        }

        let mut committed_v4 = desired_v4;
        for k in &protected_v4 {
            committed_v4.remove(k);
        }
        let mut committed_v6 = desired_v6;
        for k in &protected_v6 {
            committed_v6.remove(k);
        }
        self.v4 = committed_v4;
        self.v6 = committed_v6;
        self.generation = next_gen;
        self.ready = true;
        Ok((self.v4.len(), self.v6.len()))
    }
}

/// Everything the rest of the agent needs to state an honest egress claim.
#[derive(Debug, Clone)]
pub struct EgressRuntime {
    pub hooks: EgressHooks,
    pub armed: bool,
    pub enabled: bool,
    /// RC7-070: True when `CgroupPathChanged` SIGHUP invalidated startup hooks so
    /// ContainHost / SetPosture refuse to treat orphaned links as usable.
    pub cgroup_orphaned: bool,
    /// True only when `cgroup_skb/egress` attached to all target cgroups.
    pub pkt_attached: bool,
    /// Kernel-confirmed `CFG_EGRESS_PKT_ARM` state (established packet cutoff).
    pub pkt_armed: bool,
    /// Number of unique non-root cgroups currently holding attached egress hooks.
    pub attached_cgroups: usize,
    /// Active `egress_lpm_v4` / `egress_lpm_v6` static rules.
    pub lpm_v4_rules: usize,
    pub lpm_v6_rules: usize,
    /// A load-time fact that a reload cannot change must be named in the status
    /// line. This is never a substitute for `enabled`/`armed` — it is the reason
    /// a truthful "DISABLED" line may still mention hooks attached at startup.
    pub note: Option<String>,
    policy: EgressPolicy,
    lpm_policy: LpmPolicyState,
}

impl EgressRuntime {
    pub fn new(enabled: bool, armed: bool) -> Self {
        Self {
            hooks: EgressHooks::default(),
            armed,
            enabled,
            cgroup_orphaned: false,
            pkt_attached: false,
            pkt_armed: false,
            attached_cgroups: 0,
            lpm_v4_rules: 0,
            lpm_v6_rules: 0,
            note: None,
            policy: EgressPolicy::default(),
            lpm_policy: LpmPolicyState::new(),
        }
    }

    pub fn policy_mut(&mut self) -> &mut EgressPolicy {
        &mut self.policy
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    pub fn lpm_policy_mut(&mut self) -> &mut LpmPolicyState {
        &mut self.lpm_policy
    }

    pub fn lpm_policy(&self) -> &LpmPolicyState {
        &self.lpm_policy
    }

    /// Positive proof, assembled from facts the kernel returned — never from
    /// config. An arm bit written by userspace is included because the reader
    /// can confirm it back from `runtime_cfg`; see `Loader::egress_armed`.
    pub fn preflight(&self) -> Preflight {
        Preflight::from_facts(
            self.enabled && self.armed && self.hooks.all(),
            self.hooks.all(),
            !self.enabled || (self.policy.preflight_part() && self.lpm_policy.ready),
        )
    }

    /// A one-line startup/reload summary that says what is true, not what was
    /// requested. Shadow mode is stated explicitly so nobody reads "deny
    /// rules loaded" as "traffic is being blocked".
    pub fn summary(&self) -> String {
        let base = if !self.enabled {
            // Hooks are attached only at load. After a reload disables egress,
            // they are still present in the kernel but the arm slot and policy
            // have been cleared. Saying "hooks not attached" there would be a
            // false statement about a still-live bpf_link.
            if self.hooks.count() > 0 {
                "egress enforcement: DISABLED BY POLICY (startup hooks still attached, arm \
                 cleared and policy cleared; restart to detach; no rule can deny while arm=0)"
                    .to_string()
            } else {
                "egress enforcement: DISABLED (cgroup hooks not attached; observe-only policy only)"
                    .to_string()
            }
        } else {
            let mode = if self.armed { "ARMED" } else { "SHADOW" };
            let pkt_mode = if self.pkt_attached {
                if self.armed && self.pkt_armed {
                    "pkt_cutoff=ARMED"
                } else {
                    "pkt_cutoff=SHADOW"
                }
            } else {
                "pkt_cutoff=UNATTACHED"
            };
            let rules =
                if self.policy.is_empty() && self.lpm_v4_rules == 0 && self.lpm_v6_rules == 0 {
                    "no rules".to_string()
                } else {
                    format!(
                        "{} exact + {}/{} LPM(v4/v6) rule(s)",
                        self.policy.len(),
                        self.lpm_v4_rules,
                        self.lpm_v6_rules
                    )
                };
            format!(
                "egress enforcement: {mode} ({pkt_mode}, cgroups={}), hooks {}/4 attached ({}), policy generation {} ({rules}, ready={})",
                self.attached_cgroups,
                self.hooks.count(),
                self.hooks.summary(),
                self.policy.generation(),
                self.policy.ready() && self.lpm_policy.ready
            )
        };
        match &self.note {
            Some(note) => format!("{base} [{note}]"),
            None => base,
        }
    }
}

/// The five reload situations that matter for a cgroup egress deny primitive.
///
/// Hook attachment is a load-time fact. `classify` deliberately uses the
/// *running* config (the one the process booted with), not the last requested
/// one, so a restart-required request keeps being reported as restart-required
/// on every later SIGHUP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressReloadTransition {
    /// A: enabled at load → disabled in the new config.
    EnabledToDisabled,
    /// B: enabled at load → still enabled; rules and arm may change.
    EnabledToEnabled,
    /// C: enabled at load and the named cgroup changed. Hooks are on the OLD one.
    CgroupPathChanged,
    /// D: disabled at load → enabled in the new config. No hooks were ever attached.
    DisabledToEnabled,
    /// E: the new config could not be loaded; nothing may move.
    FailedConfig,
    /// Both old and new configs leave egress disabled: nothing to do.
    NoChange,
}

impl EgressReloadTransition {
    pub fn classify(running_enabled: bool, fresh_enabled: bool, cgroup_path_changed: bool) -> Self {
        if !running_enabled && !fresh_enabled {
            return Self::NoChange;
        }
        if running_enabled && cgroup_path_changed {
            return Self::CgroupPathChanged;
        }
        match (running_enabled, fresh_enabled) {
            (true, false) => Self::EnabledToDisabled,
            (true, true) => Self::EnabledToEnabled,
            (false, true) => Self::DisabledToEnabled,
            (false, false) => Self::NoChange,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::EnabledToDisabled => "A enabled→disabled",
            Self::EnabledToEnabled => "B enabled→enabled",
            Self::CgroupPathChanged => "C cgroup_path changed",
            Self::DisabledToEnabled => "D disabled→enabled",
            Self::FailedConfig => "E config load failed",
            Self::NoChange => "egress unchanged",
        }
    }
}

/// What the operator is told after one reload attempt. The booleans are kernel
/// facts (write + read-back), not copies of the requested config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressReloadReport {
    pub transition: EgressReloadTransition,
    pub applied: bool,
    pub restart_required: Vec<String>,
    pub disarm_confirmed: bool,
    pub map_cleared: bool,
    pub rules: usize,
    pub generation: u32,
    pub summary: String,
}

impl EgressReloadReport {
    /// A read-only report for a reload that was rejected before any kernel
    /// write (state E, or a no-op). It describes the runtime that stayed live.
    pub fn preserved(transition: EgressReloadTransition, runtime: &EgressRuntime) -> Self {
        Self {
            transition,
            applied: false,
            restart_required: Vec::new(),
            disarm_confirmed: false,
            map_cleared: false,
            rules: runtime.policy().len(),
            generation: runtime.policy().generation(),
            summary: runtime.summary(),
        }
    }
}

fn clear_policy_raw<M: EgressPolicyMap>(map: &mut M) -> anyhow::Result<()> {
    let entries = map.entries()?;
    let keys: Vec<EgressKey> = entries
        .into_iter()
        .filter(|(_, v)| v.generation != u32::MAX)
        .map(|(k, _)| k)
        .collect();
    for key in &keys {
        map.remove(key)?;
    }
    let after: Vec<EgressKey> = map
        .entries()?
        .into_iter()
        .filter(|(_, v)| v.generation != u32::MAX)
        .map(|(k, _)| k)
        .collect();
    if !after.is_empty() {
        anyhow::bail!(
            "egress policy map still has {} non-containment entr(y/ies) after clear",
            after.len()
        );
    }
    Ok(())
}

fn disarm_and_confirm<A: EgressArmSlot>(
    arm: &mut A,
    runtime: &mut EgressRuntime,
) -> anyhow::Result<()> {
    arm.write(false)?;
    if arm.read()? {
        anyhow::bail!("egress arm read back 1 after disarm; refusing to change policy");
    }
    runtime.armed = false;
    Ok(())
}

fn restore_exact<M: EgressPolicyMap, A: EgressArmSlot>(
    map: &mut M,
    arm: &mut A,
    runtime: &mut EgressRuntime,
    old_map: &BTreeMap<EgressKey, EgressRule>,
    old_arm: bool,
    old_runtime: &EgressRuntime,
) -> anyhow::Result<()> {
    // R29-T1-02: Reconcile differentially — upsert missing/altered prior rules
    // FIRST and remove stale keys SECOND so an armed Armed->Armed rollback never
    // creates a transient fail-open empty-map window.
    let current_entries = map.entries()?;
    let live_lifelines: std::collections::BTreeSet<EgressKey> = current_entries
        .iter()
        .filter(|(_, r)| r.generation == u32::MAX)
        .map(|(k, _)| *k)
        .collect();
    for (key, rule) in old_map {
        if live_lifelines.contains(key) {
            continue;
        }
        if current_entries.get(key) != Some(rule) {
            map.insert(key, rule)?;
        }
    }
    for (key, cur_rule) in &current_entries {
        if cur_rule.generation == u32::MAX {
            continue;
        }
        if !old_map.contains_key(key) {
            map.remove(key)?;
        }
    }
    EgressPolicy::verify(map, old_map)?;

    // Restore the userspace view before touching the arm bit. If arming fails,
    // the reported state is SHADOW/false, never the old "ARMED" claim.
    *runtime.policy_mut() = old_runtime.policy.clone();
    runtime.enabled = old_runtime.enabled;
    runtime.hooks = old_runtime.hooks;
    runtime.note = old_runtime.note.clone();
    runtime.armed = false;
    arm.write(old_arm)?;
    let confirmed = arm.read()?;
    if confirmed != old_arm {
        anyhow::bail!(
            "egress arm read back {} while restoring {}",
            confirmed,
            old_arm
        );
    }
    runtime.armed = confirmed;
    Ok(())
}

fn restore_after_failure<M: EgressPolicyMap, A: EgressArmSlot>(
    map: &mut M,
    arm: &mut A,
    runtime: &mut EgressRuntime,
    old_map: &BTreeMap<EgressKey, EgressRule>,
    old_arm: bool,
    old_runtime: &EgressRuntime,
    primary: anyhow::Error,
) -> anyhow::Error {
    match restore_exact(map, arm, runtime, old_map, old_arm, old_runtime) {
        Ok(()) => anyhow::anyhow!("{primary}; old runtime preserved by rollback"),
        Err(rollback) => {
            runtime.policy_mut().ready = false;
            runtime.note = Some(
                "reload rollback INCOMPLETE: egress state DEGRADED; restart required".to_string(),
            );
            anyhow::anyhow!(
                "{primary}; rollback failed: {rollback}; egress state DEGRADED, restart required"
            )
        }
    }
}

/// Apply one classified reload to the arm slot, policy map and verified runtime
/// view. Failure never leaves a half-applied policy as "enforced": the previous
/// map contents and arm bit are restored where the kernel still permits it, and
/// an unconfirmed rollback is marked DEGRADED in the returned error and summary.
#[cfg(test)]
pub fn apply_egress_reload<M: EgressPolicyMap, A: EgressArmSlot>(
    runtime: &mut EgressRuntime,
    arm: &mut A,
    map: &mut M,
    transition: EgressReloadTransition,
    desired_arm: bool,
    denies: &[EgressDeny],
) -> anyhow::Result<EgressReloadReport> {
    apply_egress_reload_with_stats(
        runtime,
        arm,
        map,
        transition,
        desired_arm,
        denies,
        &mut NoOpStats,
    )
}

/// Production variant: additionally records a refused rule insert in the
/// shared `egress_stats` array. The no-stats wrapper exists for injectable
/// test doubles and for callers that hold no kernel counter handle.
pub fn apply_egress_reload_with_stats<
    M: EgressPolicyMap,
    A: EgressArmSlot,
    S: EgressStatsWriter,
>(
    runtime: &mut EgressRuntime,
    arm: &mut A,
    map: &mut M,
    transition: EgressReloadTransition,
    desired_arm: bool,
    denies: &[EgressDeny],
    stats: &mut S,
) -> anyhow::Result<EgressReloadReport> {
    let old_runtime = runtime.clone();
    let old_arm = arm.read()?;
    let old_map = map.entries()?;

    let mut report = EgressReloadReport::preserved(transition, &old_runtime);

    match transition {
        EgressReloadTransition::FailedConfig | EgressReloadTransition::NoChange => Ok(report),
        EgressReloadTransition::DisabledToEnabled => {
            // No hook was attached at load. Writing arm=1 here would arm a deny
            // primitive with no program reading the map — the exact false
            // protection this state machine exists to prevent.
            let reason = "enabled requested on reload but no cgroup hooks were attached at startup; restart required";
            runtime.note = Some(reason.to_string());
            report.restart_required.push(reason.to_string());
            report.summary = runtime.summary();
            Ok(report)
        }
        EgressReloadTransition::EnabledToDisabled | EgressReloadTransition::CgroupPathChanged => {
            if let Err(e) = disarm_and_confirm(arm, runtime) {
                return Err(restore_after_failure(
                    map,
                    arm,
                    runtime,
                    &old_map,
                    old_arm,
                    &old_runtime,
                    e,
                ));
            }
            report.disarm_confirmed = true;
            if let Err(e) = clear_policy_raw(map) {
                return Err(restore_after_failure(
                    map,
                    arm,
                    runtime,
                    &old_map,
                    old_arm,
                    &old_runtime,
                    e,
                ));
            }
            *runtime.policy_mut() = EgressPolicy::default();
            runtime.enabled = false;
            runtime.armed = false;
            if transition == EgressReloadTransition::CgroupPathChanged {
                runtime.cgroup_orphaned = true;
            }
            report.map_cleared = true;

            let reason = if transition == EgressReloadTransition::CgroupPathChanged {
                "cgroup_path changed; startup hooks remain on the OLD cgroup and are now disarmed/cleared; restart required"
            } else {
                "enabled→disabled applied; startup hooks remain attached but are disarmed/cleared; restart required to detach"
            };
            runtime.note = Some(reason.to_string());
            report.restart_required.push(reason.to_string());
            report.applied = true;
            report.rules = 0;
            report.generation = runtime.policy().generation();
            report.summary = runtime.summary();
            Ok(report)
        }
        EgressReloadTransition::EnabledToEnabled => {
            // WRD-17: Never drop `CFG_EGRESS_ARM` to 0 during an Armed -> Armed
            // SIGHUP reload (eliminating the Fail-Open bypass window). Only disarm
            // up front when transitioning to Shadow (`!desired_arm`).
            if !desired_arm {
                if let Err(e) = disarm_and_confirm(arm, runtime) {
                    return Err(restore_after_failure(
                        map,
                        arm,
                        runtime,
                        &old_map,
                        old_arm,
                        &old_runtime,
                        e,
                    ));
                }
                report.disarm_confirmed = true;
            }

            if let Err(e) = runtime.policy_mut().sync_with_stats(map, denies, stats) {
                return Err(restore_after_failure(
                    map,
                    arm,
                    runtime,
                    &old_map,
                    old_arm,
                    &old_runtime,
                    e,
                ));
            }
            if let Err(e) = runtime.policy().verify_map(map) {
                return Err(restore_after_failure(
                    map,
                    arm,
                    runtime,
                    &old_map,
                    old_arm,
                    &old_runtime,
                    e,
                ));
            }

            // Arm (or confirm still armed) only after the map has been read back and matched.
            // A failed arm write restores the old policy and the old arm bit.
            if desired_arm && old_arm {
                runtime.armed = true;
            } else if desired_arm {
                if let Err(e) = arm.write(true) {
                    return Err(restore_after_failure(
                        map,
                        arm,
                        runtime,
                        &old_map,
                        old_arm,
                        &old_runtime,
                        e,
                    ));
                }
                match arm.read() {
                    Ok(true) => runtime.armed = true,
                    Ok(false) => {
                        return Err(restore_after_failure(
                            map,
                            arm,
                            runtime,
                            &old_map,
                            old_arm,
                            &old_runtime,
                            anyhow::anyhow!("egress arm read back 0 after re-arm"),
                        ))
                    }
                    Err(e) => {
                        return Err(restore_after_failure(
                            map,
                            arm,
                            runtime,
                            &old_map,
                            old_arm,
                            &old_runtime,
                            e,
                        ))
                    }
                }
            } else {
                match arm.read() {
                    Ok(false) => runtime.armed = false,
                    Ok(true) => {
                        return Err(restore_after_failure(
                            map,
                            arm,
                            runtime,
                            &old_map,
                            old_arm,
                            &old_runtime,
                            anyhow::anyhow!("egress arm read back 1 for a SHADOW reload"),
                        ))
                    }
                    Err(e) => {
                        return Err(restore_after_failure(
                            map,
                            arm,
                            runtime,
                            &old_map,
                            old_arm,
                            &old_runtime,
                            e,
                        ))
                    }
                }
            }

            runtime.enabled = true;
            runtime.note = None;
            report.applied = true;
            report.rules = runtime.policy().len();
            report.generation = runtime.policy().generation();
            report.summary = runtime.summary();
            Ok(report)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone)]
    struct FakePolicyMap {
        entries: BTreeMap<EgressKey, EgressRule>,
        log: Rc<RefCell<Vec<String>>>,
        fail_insert_once: Option<EgressKey>,
        fail_remove_once: Option<EgressKey>,
        fail_entries_on: Option<usize>,
        entries_calls: Rc<RefCell<usize>>,
    }

    impl FakePolicyMap {
        fn new(entries: BTreeMap<EgressKey, EgressRule>, log: Rc<RefCell<Vec<String>>>) -> Self {
            Self {
                entries,
                log,
                fail_insert_once: None,
                fail_remove_once: None,
                fail_entries_on: None,
                entries_calls: Rc::new(RefCell::new(0)),
            }
        }
    }

    impl EgressPolicyMap for FakePolicyMap {
        fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>> {
            self.log.borrow_mut().push("map.entries".to_string());
            // `entries_calls` is interior state of a test double only; production
            // aya maps have no such switch.
            let mut calls = self.entries_calls.borrow_mut();
            *calls += 1;
            let call = *calls;
            drop(calls);
            if self.fail_entries_on == Some(call) {
                anyhow::bail!("injected egress_policy enumeration failure on call {call}");
            }
            Ok(self.entries.clone())
        }

        fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> anyhow::Result<()> {
            self.log.borrow_mut().push("map.insert".to_string());
            if self.fail_insert_once.as_ref() == Some(key) {
                self.fail_insert_once = None;
                anyhow::bail!("injected egress_policy insert failure");
            }
            self.entries.insert(*key, *value);
            Ok(())
        }

        fn remove(&mut self, key: &EgressKey) -> anyhow::Result<()> {
            self.log.borrow_mut().push("map.remove".to_string());
            if self.fail_remove_once.as_ref() == Some(key) {
                self.fail_remove_once = None;
                anyhow::bail!("injected egress_policy remove failure");
            }
            self.entries.remove(key);
            Ok(())
        }
    }

    #[derive(Clone)]
    struct FakeArm {
        on: bool,
        log: Rc<RefCell<Vec<String>>>,
        writes: Rc<RefCell<Vec<bool>>>,
        fail_write_on: Option<bool>,
        fail_consumed: bool,
    }

    impl FakeArm {
        fn new(on: bool, log: Rc<RefCell<Vec<String>>>) -> Self {
            Self {
                on,
                log,
                writes: Rc::new(RefCell::new(Vec::new())),
                fail_write_on: None,
                fail_consumed: false,
            }
        }
    }

    impl EgressArmSlot for FakeArm {
        fn write(&mut self, on: bool) -> anyhow::Result<()> {
            self.log.borrow_mut().push(format!("arm.write({on})"));
            self.writes.borrow_mut().push(on);
            if !self.fail_consumed && self.fail_write_on == Some(on) {
                self.fail_consumed = true;
                anyhow::bail!("injected CFG_EGRESS_ARM write failure");
            }
            self.on = on;
            Ok(())
        }

        fn read(&self) -> anyhow::Result<bool> {
            self.log.borrow_mut().push("arm.read".to_string());
            Ok(self.on)
        }
    }

    #[derive(Clone, Default)]
    struct FakeStats {
        full: Rc<RefCell<u64>>,
    }

    impl EgressStatsWriter for FakeStats {
        fn note_map_full(&mut self) -> anyhow::Result<()> {
            *self.full.borrow_mut() += 1;
            Ok(())
        }
    }

    fn deny(addr: &str, port: u16, protocol: EgressProtocol) -> EgressDeny {
        EgressDeny {
            address: addr.into(),
            port,
            protocol,
        }
    }

    fn runtime_with_rules(
        enabled: bool,
        armed: bool,
        rules: &[EgressDeny],
        attach_hooks: bool,
    ) -> (EgressRuntime, BTreeMap<EgressKey, EgressRule>) {
        let mut runtime = EgressRuntime::new(enabled, armed);
        if attach_hooks {
            for hook in EgressHook::ALL {
                runtime.hooks.mark(hook);
            }
        }
        let plan = EgressPolicy::plan(rules, 1).unwrap();
        *runtime.policy_mut() = EgressPolicy {
            generation: 1,
            current: plan.clone(),
            ready: true,
        };
        (runtime, plan)
    }

    fn fixture(
        enabled: bool,
        armed: bool,
        rules: &[EgressDeny],
        attach_hooks: bool,
    ) -> (
        EgressRuntime,
        FakeArm,
        FakePolicyMap,
        Rc<RefCell<Vec<String>>>,
    ) {
        let (runtime, plan) = runtime_with_rules(enabled, armed, rules, attach_hooks);
        let log = Rc::new(RefCell::new(Vec::new()));
        let arm = FakeArm::new(armed, Rc::clone(&log));
        let map = FakePolicyMap::new(plan, Rc::clone(&log));
        (runtime, arm, map, log)
    }

    fn one_rule() -> Vec<EgressDeny> {
        vec![deny("203.0.113.9", 4444, EgressProtocol::Tcp)]
    }

    #[test]
    fn key_encoding_matches_the_kernel_abi() {
        let k = deny("1.2.3.4", 443, EgressProtocol::Tcp).to_key().unwrap();
        assert_eq!(k.family, 2);
        assert_eq!(k.protocol, 6);
        assert_eq!(&k.addr[..4], &[1, 2, 3, 4]);
        assert_eq!(&k.addr[4..], &[0; 12]);
        // The stored value is the network-order port integer, which is what
        // ctx->user_port yields on this (little-endian) host.
        assert_eq!(k.port, 443u16.to_be());
        assert_eq!(k.port.to_be(), 443);

        let k6 = deny("2001:db8::1", 0, EgressProtocol::Udp)
            .to_key()
            .unwrap();
        assert_eq!(k6.family, 10);
        assert_eq!(k6.protocol, 17);
        assert_eq!(&k6.addr[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(k6.addr[15], 1);
        assert_eq!(k6.port, 0); // wildcard
    }

    #[test]
    fn f06_canonical_key_contract() {
        // Only the exact ::ffff: prefix is an IPv4 endpoint. Everything else,
        // including loopback, unspecified, NAT64 and a late ffff word, stays
        // AF_INET6.
        let cases: [(&str, u32, [u8; 4]); 8] = [
            ("192.0.2.10", 2, [192, 0, 2, 10]),
            ("::ffff:192.0.2.10", 2, [192, 0, 2, 10]),
            ("::ffff:c000:020a", 2, [192, 0, 2, 10]),
            ("2001:db8::10", 10, [0x20, 0x01, 0x0d, 0xb8]),
            ("::1", 10, [0, 0, 0, 0]),
            ("::", 10, [0, 0, 0, 0]),
            ("64:ff9b::c000:020a", 10, [0x00, 0x64, 0xff, 0x9b]),
            ("2001:db8::ffff:c000:020a", 10, [0x20, 0x01, 0x0d, 0xb8]),
        ];
        for (text, family, prefix) in cases {
            let key = deny(text, 443, EgressProtocol::Tcp).to_key().unwrap();
            assert_eq!(key.family, family, "{text}");
            assert_eq!(&key.addr[..4], &prefix, "{text}");
            if family == 2 {
                assert_eq!(&key.addr[4..], &[0u8; 12], "{text}");
            }
        }
    }

    #[test]
    fn f06_ipv4_deny_matches_equivalent_ipv4_mapped_endpoint() {
        // The cgroup/connect6 and cgroup/sendmsg6 hooks evaluate an IPv4-mapped
        // destination with a mapped address; the key compiler below is the
        // userspace half of the same ABI. An IPv4 deny must therefore produce a
        // key that the mapped spelling also resolves to. Regression for F06.
        let planned =
            EgressPolicy::plan(&[deny("192.0.2.10", 443, EgressProtocol::Tcp)], 1).unwrap();
        for endpoint in ["::ffff:192.0.2.10", "::ffff:c000:020a"] {
            let observed = deny(endpoint, 443, EgressProtocol::Tcp).to_key().unwrap();
            assert!(
                planned.contains_key(&observed),
                "IPv4-mapped endpoint key {observed:?} for {endpoint} missed the IPv4 deny policy"
            );
        }
    }

    #[test]
    fn f06_plan_is_symmetric_and_does_not_broaden_denial() {
        let ipv4 = deny("192.0.2.10", 443, EgressProtocol::Tcp);
        let mapped = deny("::ffff:192.0.2.10", 443, EgressProtocol::Tcp);
        let from_ipv4 = EgressPolicy::plan(&[ipv4], 1).unwrap();
        let from_mapped = EgressPolicy::plan(&[mapped], 1).unwrap();
        assert_eq!(from_ipv4, from_mapped);
        assert_eq!(from_ipv4.values().filter(|r| r.deny == 1).count(), 1);
        assert_eq!(from_ipv4.values().filter(|r| r.deny == 2).count(), 1); // WRD-04 port-deny hint

        let cases = [
            ("192.0.2.10", 443, EgressProtocol::Tcp, true),
            ("::ffff:192.0.2.10", 443, EgressProtocol::Tcp, true),
            ("::ffff:c000:020a", 443, EgressProtocol::Tcp, true),
            ("192.0.2.11", 443, EgressProtocol::Tcp, false),
            ("::ffff:192.0.2.11", 443, EgressProtocol::Tcp, false),
            ("2001:db8::10", 443, EgressProtocol::Tcp, false),
            ("2001:db8::ffff:c000:020a", 443, EgressProtocol::Tcp, false),
            ("::1", 443, EgressProtocol::Tcp, false),
            ("::", 443, EgressProtocol::Tcp, false),
            ("192.0.2.10", 444, EgressProtocol::Tcp, false),
            ("::ffff:192.0.2.10", 443, EgressProtocol::Udp, false),
        ];
        for (endpoint, port, protocol, expected) in cases {
            let key = deny(endpoint, port, protocol).to_key().unwrap();
            assert_eq!(
                from_ipv4.contains_key(&key),
                expected,
                "{endpoint}:{port}:{protocol:?}"
            );
        }
    }

    #[test]
    fn f06_wildcard_and_protocol_semantics_survive_canonicalization() {
        let wildcard =
            EgressPolicy::plan(&[deny("::ffff:192.0.2.10", 0, EgressProtocol::Udp)], 1).unwrap();
        assert!(
            wildcard.contains_key(&deny("192.0.2.10", 0, EgressProtocol::Udp).to_key().unwrap())
        );
        assert!(!wildcard.contains_key(
            &deny("192.0.2.10", 53, EgressProtocol::Udp)
                .to_key()
                .unwrap()
        ));

        let exact_and_wildcard = EgressPolicy::plan(
            &[
                deny("192.0.2.10", 443, EgressProtocol::Tcp),
                deny("::ffff:192.0.2.10", 0, EgressProtocol::Tcp),
            ],
            1,
        )
        .unwrap();
        assert_eq!(exact_and_wildcard.len(), 2);
        assert!(exact_and_wildcard.contains_key(
            &deny("192.0.2.10", 443, EgressProtocol::Tcp)
                .to_key()
                .unwrap()
        ));
        assert!(exact_and_wildcard
            .contains_key(&deny("192.0.2.10", 0, EgressProtocol::Tcp).to_key().unwrap()));
    }

    #[test]
    fn f06_serde_round_trip_preserves_canonical_key() {
        let original = deny("::ffff:192.0.2.10", 443, EgressProtocol::Tcp);
        let json = serde_json::to_string(&original).unwrap();
        let restored: EgressDeny = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, original);
        assert_eq!(
            restored.to_key().unwrap(),
            deny("192.0.2.10", 443, EgressProtocol::Tcp)
                .to_key()
                .unwrap()
        );
    }

    #[test]
    fn invalid_addresses_and_oversized_plans_are_refused() {
        assert!(deny("not-an-ip", 1, EgressProtocol::Tcp).to_key().is_err());
        assert!(deny("", 1, EgressProtocol::Tcp).to_key().is_err());
        let too_many: Vec<EgressDeny> = (1..=EGRESS_POLICY_MAX + 1)
            .map(|n| {
                deny(
                    &format!("10.0.0.{}", (n % 254) + 1),
                    n as u16,
                    EgressProtocol::Tcp,
                )
            })
            .collect();
        // Distinct addresses are bounded by 254 here, so add IPv6 variants to
        // force more than EGRESS_POLICY_MAX distinct keys.
        let mut many: Vec<EgressDeny> = (0..EGRESS_POLICY_MAX + 1)
            .map(|n| deny(&format!("2001:db8::{:x}", n + 1), 1, EgressProtocol::Tcp))
            .collect();
        many.extend(too_many);
        assert!(EgressPolicy::plan(&many, 1).is_err());
    }

    #[test]
    fn duplicate_rules_collapse_to_one_slot() {
        let d = deny("203.0.113.9", 4444, EgressProtocol::Tcp);
        let plan = EgressPolicy::plan(&[d.clone(), d], 7).unwrap();
        assert_eq!(plan.values().filter(|r| r.deny == 1).count(), 1);
        assert_eq!(plan.values().next().unwrap().generation, 7);
    }

    #[test]
    fn hooks_require_all_four_to_claim_coverage() {
        let mut h = EgressHooks::default();
        assert!(!h.all());
        h.mark(EgressHook::Connect4);
        h.mark(EgressHook::Connect6);
        assert_eq!(h.count(), 2);
        assert!(!h.all());
        h.mark(EgressHook::Sendmsg4);
        h.mark(EgressHook::Sendmsg6);
        assert!(h.all());
        assert_eq!(h.count(), 4);
    }

    #[test]
    fn disabled_runtime_never_claims_a_kernel_deny_program() {
        let r = EgressRuntime::new(false, true);
        let p = r.preflight();
        assert!(!p.kernel_deny_program);
        assert!(!p.hooks_attached);
        // Arming without enabling must not manufacture an enforcement claim.
        assert!(!r.summary().contains("ARMED"));
    }

    #[test]
    fn armed_runtime_still_reports_shadow_when_hooks_are_partial() {
        let mut r = EgressRuntime::new(true, true);
        r.hooks.mark(EgressHook::Connect4);
        assert!(r.summary().contains("ARMED"));
        assert!(r.summary().contains("1/4"));
        assert!(!r.preflight().hooks_attached);
    }

    #[test]
    fn stat_slots_are_distinct_and_bounded() {
        let all = [
            STAT_HIT_ALLOW,
            STAT_HIT_DENY,
            STAT_DENIED,
            STAT_MAP_FULL,
            STAT_PKT_SHADOW,
            STAT_PKT_DENIED,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for s in all {
            assert!(s < EGRESS_STATS as u32);
            assert!(seen.insert(s));
        }
        assert_eq!(seen.len(), EGRESS_STATS);
    }

    #[test]
    fn lpm_structs_match_kernel_abi_sizes_and_cidr_masking() {
        assert_eq!(std::mem::size_of::<LpmV4Data>(), 12);
        assert_eq!(std::mem::size_of::<LpmKey<LpmV4Data>>(), 16);
        assert_eq!(std::mem::size_of::<LpmV6Data>(), 24);
        assert_eq!(std::mem::size_of::<LpmKey<LpmV6Data>>(), 28);
        assert_eq!(std::mem::size_of::<LpmRule>(), 24);

        let k1 = compile_cidr_key("10.1.2.3/8", 0x1122).unwrap();
        assert_eq!(
            k1,
            CompiledLpmKey::V4(LpmV4KeySpec {
                prefix_len: 72,
                data: LpmV4Data {
                    cgroup_be: 0x1122u64.to_be_bytes(),
                    addr: [10, 0, 0, 0],
                },
            })
        );

        // IPv4-mapped IPv6 CIDR must canonicalize to AF_INET LPM_TRIE.
        let k2 = compile_cidr_key("::ffff:192.168.1.99/120", 0).unwrap();
        assert_eq!(
            k2,
            CompiledLpmKey::V4(LpmV4KeySpec {
                prefix_len: 88,
                data: LpmV4Data {
                    cgroup_be: [0u8; 8],
                    addr: [192, 168, 1, 0],
                },
            })
        );

        assert!(compile_cidr_key("not-an-ip/24", 0).is_err());
        assert!(compile_cidr_key("10.0.0.1/33", 0).is_err());
    }

    #[derive(Default)]
    struct FakeLpm4(BTreeMap<LpmV4KeySpec, LpmRule>, Option<LpmV4KeySpec>);
    impl EgressLpmV4Map for FakeLpm4 {
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
        fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()> {
            if self.1 == Some(*key) {
                self.1 = None;
                anyhow::bail!("injected LPM v4 full");
            }
            self.0.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeLpm6(BTreeMap<LpmV6KeySpec, LpmRule>);
    impl EgressLpmV6Map for FakeLpm6 {
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
        fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> anyhow::Result<()> {
            self.0.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    #[test]
    fn lpm_sync_rolls_back_and_counts_map_full_without_touching_ttl_quarantine() {
        let mut st = LpmPolicyState::new();
        let mut m4 = FakeLpm4::default();
        let mut m6 = FakeLpm6::default();
        let mut stats = FakeStats::default();

        // Simulate an active runtime TTL quarantine entry (`expires_ns != 0`)
        // that must survive static policy reloads.
        let CompiledLpmKey::V4(q_key) = compile_cidr_key("198.51.100.7/32", 0).unwrap() else {
            unreachable!()
        };
        m4.0.insert(
            q_key,
            LpmRule {
                deny: 1,
                generation: 99,
                expires_ns: 999_999,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            },
        );

        let r1 = EgressCidrRule {
            cidr: "169.254.169.254/32".into(),
            port: 80,
            protocol: CidrProto::Tcp,
            cgroup_path: None,
            allow: false,
            pkt_enforce: true,
        };
        let resolve = |_: &Path| Ok(42u64);
        assert_eq!(
            st.sync_with_stats(
                &mut m4,
                &mut m6,
                std::slice::from_ref(&r1),
                &resolve,
                &mut stats
            )
            .unwrap(),
            (1, 0)
        );
        assert!(
            m4.0.contains_key(&q_key),
            "TTL rule must survive static reload"
        );

        // Now inject failure on new rule insert; old static rule + TTL rule must be restored.
        let r2 = EgressCidrRule {
            cidr: "10.20.0.0/16".into(),
            port: 0,
            protocol: CidrProto::Any,
            cgroup_path: None,
            allow: false,
            pkt_enforce: true,
        };
        let CompiledLpmKey::V4(k2) = compile_cidr_key("10.20.0.0/16", 0).unwrap() else {
            unreachable!()
        };
        m4.1 = Some(k2);
        let err = st.sync_with_stats(&mut m4, &mut m6, &[r1, r2], &resolve, &mut stats);
        assert!(err.is_err());
        assert!(!st.ready);
        assert_eq!(*stats.full.borrow(), 1);
        assert!(m4.0.contains_key(&q_key));
        assert!(!m4.0.contains_key(&k2));
    }

    #[test]
    fn reload_transitions_are_classified_from_the_running_config() {
        use EgressReloadTransition as T;
        assert_eq!(T::classify(true, false, false), T::EnabledToDisabled);
        assert_eq!(T::classify(true, true, false), T::EnabledToEnabled);
        assert_eq!(T::classify(true, true, true), T::CgroupPathChanged);
        assert_eq!(T::classify(true, false, true), T::CgroupPathChanged);
        assert_eq!(T::classify(false, true, false), T::DisabledToEnabled);
        assert_eq!(T::classify(false, true, true), T::DisabledToEnabled);
        assert_eq!(T::classify(false, false, true), T::NoChange);
    }

    #[test]
    fn a_disabling_after_multiple_rules_clears_and_reports_attached_but_disarmed() {
        let rules = vec![
            deny("203.0.113.9", 4444, EgressProtocol::Tcp),
            deny("203.0.113.10", 4444, EgressProtocol::Tcp),
            deny("198.51.100.7", 53, EgressProtocol::Udp),
        ];
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &rules, true);
        let report = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToDisabled,
            false,
            &[],
        )
        .unwrap();

        assert!(report.applied);
        assert!(report.disarm_confirmed);
        assert!(report.map_cleared);
        assert!(!arm.on);
        assert!(map.entries().unwrap().is_empty());
        assert!(!runtime.enabled);
        assert!(!runtime.armed);
        assert_eq!(runtime.policy().generation(), 0);
        let summary = runtime.summary();
        assert!(summary.contains("DISABLED BY POLICY"), "{summary}");
        assert!(
            summary.contains("startup hooks still attached"),
            "{summary}"
        );
        assert!(
            summary.contains("no rule can deny while arm=0"),
            "{summary}"
        );
        assert!(!runtime.preflight().kernel_deny_program);
    }

    #[test]
    fn b_rule_change_while_armed_disarms_syncs_verifies_then_rearms() {
        let old = one_rule();
        let fresh = vec![
            deny("198.51.100.1", 443, EgressProtocol::Tcp),
            deny("198.51.100.2", 53, EgressProtocol::Udp),
        ];
        let (mut runtime, mut arm, mut map, log) = fixture(true, true, &old, true);
        let report = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &fresh,
        )
        .unwrap();

        // WRD-17: Armed -> Armed reload must keep CFG_EGRESS_ARM = 1 throughout
        // map sync & verification (zero Fail-Open window during SIGHUP).
        assert!(report.applied);
        assert!(!report.disarm_confirmed);
        assert_eq!(report.rules, 4); // 2 exact port rules + 2 WRD-04 port=0 fail-closed hints
        assert_eq!(report.generation, 2);
        assert!(arm.on);
        assert!(
            arm.writes.borrow().is_empty(),
            "Armed->Armed reload must never drop arm=0: {:?}",
            arm.writes.borrow()
        );
        assert_eq!(
            map.entries().unwrap(),
            EgressPolicy::plan(&fresh, 2).unwrap()
        );
        assert_eq!(runtime.policy().generation(), 2);
        assert!(runtime.summary().contains("ARMED"));
        let _ = log;
    }

    #[test]
    fn c_cgroup_path_change_clears_and_requires_a_restart() {
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &one_rule(), true);
        let report = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::CgroupPathChanged,
            false,
            &one_rule(),
        )
        .unwrap();

        assert!(report.applied);
        assert!(report.disarm_confirmed);
        assert!(report.map_cleared);
        assert!(!arm.on);
        assert!(map.entries().unwrap().is_empty());
        let summary = runtime.summary();
        assert!(summary.contains("cgroup_path changed"), "{summary}");
        assert!(summary.contains("OLD cgroup"), "{summary}");
        assert!(summary.contains("restart required"), "{summary}");
        assert_eq!(report.restart_required.len(), 1);
        assert!(!runtime.preflight().kernel_deny_program);
    }

    #[test]
    fn d_disabled_to_enabled_never_arms_or_writes_rules() {
        let (mut runtime, mut arm, mut map, _) = fixture(false, false, &[], false);
        let report = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::DisabledToEnabled,
            true,
            &one_rule(),
        )
        .unwrap();

        assert!(!report.applied);
        assert!(!report.disarm_confirmed);
        assert!(!report.map_cleared);
        assert!(
            arm.writes.borrow().is_empty(),
            "no arm write is permitted here"
        );
        assert!(!arm.on);
        assert!(map.entries().unwrap().is_empty());
        assert!(!runtime.enabled);
        assert!(!runtime.armed);
        let summary = runtime.summary();
        assert!(summary.contains("DISABLED"), "{summary}");
        assert!(summary.contains("restart required"), "{summary}");
        assert!(summary.contains("cgroup hooks not attached"), "{summary}");
        assert!(!runtime.preflight().kernel_deny_program);
    }

    #[test]
    fn e_failed_load_preserves_the_old_runtime_exactly() {
        let old = one_rule();
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &old, true);
        let before = runtime.summary();
        let report = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::FailedConfig,
            false,
            &[],
        )
        .unwrap();

        assert!(!report.applied);
        assert!(arm.writes.borrow().is_empty());
        assert!(arm.on);
        assert_eq!(map.entries().unwrap(), old_plan);
        assert_eq!(runtime.summary(), before);
        assert!(runtime.armed && runtime.enabled);
    }

    #[test]
    fn disarm_failure_rolls_back_and_preserves_old_runtime() {
        // WRD-17: Armed->Armed no longer disarms; test disarm failure on Armed->Disarmed.
        let old = one_rule();
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &old, true);
        arm.fail_write_on = Some(false);
        let err = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            false,
            &[deny("198.51.100.1", 443, EgressProtocol::Tcp)],
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("old runtime preserved by rollback"), "{err}");
        assert!(arm.on);
        assert_eq!(map.entries().unwrap(), old_plan);
        assert_eq!(runtime.policy().generation(), 1);
        assert!(runtime.armed && runtime.enabled);
    }

    #[test]
    fn insert_failure_rolls_back_the_previous_generation() {
        let old = one_rule();
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let fresh = vec![
            deny("198.51.100.1", 443, EgressProtocol::Tcp),
            deny("198.51.100.2", 443, EgressProtocol::Tcp),
        ];
        let fresh_plan = EgressPolicy::plan(&fresh, 2).unwrap();
        let fail_key = *fresh_plan.keys().last().unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &old, true);
        map.fail_insert_once = Some(fail_key);

        let err = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &fresh,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("could not insert egress rule"), "{err}");
        assert!(err.contains("old runtime preserved by rollback"), "{err}");
        assert_eq!(map.entries().unwrap(), old_plan);
        assert!(arm.on);
        assert_eq!(runtime.policy().generation(), 1);
        assert!(runtime.policy().ready());
    }

    #[test]
    fn refused_insert_records_a_single_map_full_counter() {
        let old = one_rule();
        let (mut runtime, _arm, mut map, _log) = fixture(true, true, &old, true);
        let fresh = vec![
            deny("198.51.100.1", 443, EgressProtocol::Tcp),
            deny("198.51.100.2", 443, EgressProtocol::Tcp),
        ];
        let fail_key = *EgressPolicy::plan(&fresh, 2)
            .unwrap()
            .keys()
            .last()
            .unwrap();
        map.fail_insert_once = Some(fail_key);
        let mut stats = FakeStats::default();

        assert!(runtime
            .policy_mut()
            .sync_with_stats(&mut map, &fresh, &mut stats)
            .is_err());
        assert_eq!(
            *stats.full.borrow(),
            1,
            "one refused insert, one counted failure"
        );
    }

    #[test]
    fn refused_insert_during_reload_records_a_single_map_full_counter() {
        let old = one_rule();
        let fresh = vec![
            deny("198.51.100.1", 443, EgressProtocol::Tcp),
            deny("198.51.100.2", 443, EgressProtocol::Tcp),
        ];
        let fail_key = *EgressPolicy::plan(&fresh, 2)
            .unwrap()
            .keys()
            .last()
            .unwrap();
        let (mut runtime, mut arm, mut map, _log) = fixture(true, true, &old, true);
        map.fail_insert_once = Some(fail_key);
        let mut stats = FakeStats::default();

        assert!(apply_egress_reload_with_stats(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &fresh,
            &mut stats,
        )
        .is_err());
        assert_eq!(
            *stats.full.borrow(),
            1,
            "rollback bookkeeping must not inflate the count"
        );
    }

    #[test]
    fn successful_sync_does_not_record_a_map_full_counter() {
        let (mut runtime, _arm, mut map, _log) = fixture(true, true, &[], true);
        let mut stats = FakeStats::default();
        runtime
            .policy_mut()
            .sync_with_stats(&mut map, &one_rule(), &mut stats)
            .unwrap();
        assert_eq!(*stats.full.borrow(), 0);
    }

    #[test]
    fn remove_failure_rolls_back_the_previous_generation() {
        let old = vec![
            deny("203.0.113.9", 4444, EgressProtocol::Tcp),
            deny("203.0.113.10", 4444, EgressProtocol::Tcp),
        ];
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let fresh = vec![deny("203.0.113.9", 4444, EgressProtocol::Tcp)];
        let fresh_plan = EgressPolicy::plan(&fresh, 2).unwrap();
        let fail_key = *old_plan
            .keys()
            .find(|k| !fresh_plan.contains_key(*k))
            .unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &old, true);
        map.fail_remove_once = Some(fail_key);

        let err = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &fresh,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("could not remove stale egress rule"), "{err}");
        assert!(err.contains("old runtime preserved by rollback"), "{err}");
        assert_eq!(map.entries().unwrap(), old_plan);
        assert!(arm.on);
        assert_eq!(runtime.policy().generation(), 1);
    }

    #[test]
    fn failed_rearm_restores_the_old_arm_bit_and_policy() {
        // WRD-17: Armed->Armed keeps arm bit set; test arm-write failure on Disarmed->Armed.
        let old = one_rule();
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, false, &old, true);
        arm.fail_write_on = Some(true);

        let err = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &[deny("198.51.100.1", 443, EgressProtocol::Tcp)],
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("old runtime preserved by rollback"), "{err}");
        assert!(!arm.on, "the old DISARMED bit must be restored");
        assert_eq!(map.entries().unwrap(), old_plan);
        assert_eq!(runtime.policy().generation(), 1);
        assert!(!runtime.armed && runtime.enabled);
    }

    #[test]
    fn verification_failure_restores_the_old_generation() {
        let old = one_rule();
        let old_plan = EgressPolicy::plan(&old, 1).unwrap();
        let (mut runtime, mut arm, mut map, _) = fixture(true, true, &old, true);
        // Call 1 is the pre-flight snapshot, call 2 is sync's enumeration,
        // call 3 is the post-write verification.
        map.fail_entries_on = Some(3);

        let err = apply_egress_reload(
            &mut runtime,
            &mut arm,
            &mut map,
            EgressReloadTransition::EnabledToEnabled,
            true,
            &[deny("198.51.100.1", 443, EgressProtocol::Tcp)],
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("injected egress_policy enumeration failure"),
            "{err}"
        );
        assert_eq!(map.entries().unwrap(), old_plan);
        assert!(arm.on);
        assert_eq!(runtime.policy().generation(), 1);
    }

    #[test]
    fn all_four_egress_families_have_exact_keys_and_real_hook_sections() {
        let cases = [
            (
                deny("192.0.2.10", 443, EgressProtocol::Tcp),
                2,
                6,
                EgressHook::Connect4,
                "cgroup/connect4",
            ),
            (
                deny("192.0.2.11", 53, EgressProtocol::Udp),
                2,
                17,
                EgressHook::Sendmsg4,
                "cgroup/sendmsg4",
            ),
            (
                deny("2001:db8::10", 443, EgressProtocol::Tcp),
                10,
                6,
                EgressHook::Connect6,
                "cgroup/connect6",
            ),
            (
                deny("2001:db8::11", 53, EgressProtocol::Udp),
                10,
                17,
                EgressHook::Sendmsg6,
                "cgroup/sendmsg6",
            ),
        ];
        for (rule, family, protocol, hook, section) in cases {
            let key = rule.to_key().unwrap();
            assert_eq!(key.family, family);
            assert_eq!(key.protocol, protocol);
            assert_eq!(hook.section(), section);
            assert!(EgressHook::ALL.contains(&hook));
        }
        assert_eq!(
            EgressHook::Sendmsg6.program_name(),
            "warden_egress_sendmsg6"
        );
    }

    #[test]
    fn sec_h10_ipv6_wildcard_rule_mirrors_ipv4_mapped_wildcard() {
        let rules = vec![EgressCidrRule {
            cidr: "::/0".to_string(),
            port: 0,
            protocol: CidrProto::Any,
            allow: false,
            pkt_enforce: true,
            cgroup_path: None,
        }];
        let (v4, v6) = LpmPolicyState::plan(&rules, 1, &|_| Ok(0)).expect("compile");
        assert_eq!(v6.len(), 1);
        assert_eq!(
            v4.len(),
            1,
            "::/0 must mirror 0.0.0.0/0 to prevent IPv4-mapped bypass"
        );
    }

    #[test]
    fn finding_002_static_lpm_plan_blocks_overlapping_deny_shadowing() {
        let no_cg = |_: &Path| Ok(0u64);
        // 1. Subsumed narrower DENY (10.1.0.0/16:443) under broader wildcard DENY (10.0.0.0/8)
        // is dropped so it cannot punch a port hole in the LPM trie.
        let rules_subsumed = vec![
            EgressCidrRule {
                cidr: "10.0.0.0/8".into(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
            EgressCidrRule {
                cidr: "10.1.0.0/16".into(),
                allow: false,
                protocol: CidrProto::Tcp,
                port: 443,
                cgroup_path: None,
                pkt_enforce: true,
            },
        ];
        let (v4, _) = LpmPolicyState::plan(&rules_subsumed, 1, &no_cg).unwrap();
        assert_eq!(
            v4.len(),
            1,
            "redundant narrower port-scoped DENY must be pruned so broader DENY is not shadowed"
        );

        // 2. Disjoint port-scoped overlapping DENY CIDRs (10.0.0.0/8:443 + 10.1.0.0/16:80)
        // must fail closed rather than silently punching a port-443 bypass.
        let rules_disjoint = vec![
            EgressCidrRule {
                cidr: "10.0.0.0/8".into(),
                allow: false,
                protocol: CidrProto::Tcp,
                port: 443,
                cgroup_path: None,
                pkt_enforce: true,
            },
            EgressCidrRule {
                cidr: "10.1.0.0/16".into(),
                allow: false,
                protocol: CidrProto::Tcp,
                port: 80,
                cgroup_path: None,
                pkt_enforce: true,
            },
        ];
        assert!(
            LpmPolicyState::plan(&rules_disjoint, 1, &no_cg).is_err(),
            "incompatible overlapping static DENY CIDRs must be rejected fail-closed"
        );

        // 3. Port-scoped ALLOW inside a broader DENY must fail closed.
        let rules_scoped_allow = vec![
            EgressCidrRule {
                cidr: "10.0.0.0/8".into(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
            EgressCidrRule {
                cidr: "10.1.0.0/16".into(),
                allow: true,
                protocol: CidrProto::Tcp,
                port: 443,
                cgroup_path: None,
                pkt_enforce: true,
            },
        ];
        assert!(
            LpmPolicyState::plan(&rules_scoped_allow, 1, &no_cg).is_err(),
            "port-scoped static ALLOW inside broader DENY must be rejected fail-closed"
        );
    }

    #[test]
    fn wave4_lpm_sync_preserves_u32_max_lifeline_on_collision_and_rollback() {
        let lifeline_key = LpmV4KeySpec {
            prefix_len: 96,
            data: LpmV4Data {
                cgroup_be: 0u64.to_be_bytes(),
                addr: [203, 0, 113, 10],
            },
        };
        let lifeline_rule = LpmRule {
            deny: 0,
            proto: 0,
            port: 0,
            pkt_enforce: 0,
            _pad: 0,
            generation: u32::MAX,
            expires_ns: 0,
        };
        let fail_key = LpmV4KeySpec {
            prefix_len: 88,
            data: LpmV4Data {
                cgroup_be: 0u64.to_be_bytes(),
                addr: [198, 51, 100, 0],
            },
        };

        let mut map4 = FakeLpm4(BTreeMap::new(), Some(fail_key));
        map4.0.insert(lifeline_key, lifeline_rule);
        let mut map6 = FakeLpm6(BTreeMap::new());
        let mut stats = FakeStats::default();
        let mut state = LpmPolicyState::new();
        let no_cg = |_: &Path| -> anyhow::Result<u64> { Ok(0) };

        let denies = vec![
            EgressCidrRule {
                cidr: "203.0.113.10/32".to_string(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
            EgressCidrRule {
                cidr: "198.51.100.0/24".to_string(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
        ];

        // Second rule fails insert, forcing rollback; lifeline must remain untouched.
        assert!(state
            .sync_with_stats(&mut map4, &mut map6, &denies, &no_cg, &mut stats)
            .is_err());
        let surviving = map4
            .0
            .get(&lifeline_key)
            .expect("R16-M-06: u32::MAX containment lifeline must survive collision and rollback");
        assert_eq!(surviving.deny, 0);
        assert_eq!(surviving.generation, u32::MAX);
    }

    #[test]
    fn r17_t1_01_live_u32_max_containment_rule_survives_colliding_insert_and_rollback() {
        // Place the colliding u32::MAX rule BEFORE the failing rule in BTreeMap
        // order (10.0.0.1/32 < 198.51.100.0/24) AND test both rollback and success.
        struct FakeLpm4(BTreeMap<LpmV4KeySpec, LpmRule>, Option<LpmV4KeySpec>);
        impl EgressLpmV4Map for FakeLpm4 {
            fn insert(&mut self, key: &LpmV4KeySpec, val: &LpmRule) -> anyhow::Result<()> {
                if self.1 == Some(*key) {
                    return Err(anyhow::anyhow!("E2BIG"));
                }
                self.0.insert(*key, *val);
                Ok(())
            }
            fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
                self.0.remove(key);
                Ok(())
            }
            fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
                Ok(self.0.clone())
            }
        }
        struct FakeLpm6(BTreeMap<LpmV6KeySpec, LpmRule>);
        impl EgressLpmV6Map for FakeLpm6 {
            fn insert(&mut self, key: &LpmV6KeySpec, val: &LpmRule) -> anyhow::Result<()> {
                self.0.insert(*key, *val);
                Ok(())
            }
            fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
                self.0.remove(key);
                Ok(())
            }
            fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
                Ok(self.0.clone())
            }
        }
        #[derive(Default)]
        struct FakeStats;
        impl EgressStatsWriter for FakeStats {
            fn note_map_full(&mut self) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let lifeline_key = LpmV4KeySpec {
            prefix_len: 96,
            data: LpmV4Data {
                cgroup_be: 0u64.to_be_bytes(),
                addr: [10, 0, 0, 1],
            },
        };
        let lifeline_rule = LpmRule {
            deny: 0,
            proto: 0,
            port: 0,
            pkt_enforce: 0,
            _pad: 0,
            generation: u32::MAX,
            expires_ns: 0,
        };
        let fail_key = LpmV4KeySpec {
            prefix_len: 88,
            data: LpmV4Data {
                cgroup_be: 0u64.to_be_bytes(),
                addr: [198, 51, 100, 0],
            },
        };
        let mut map4 = FakeLpm4(BTreeMap::new(), Some(fail_key));
        // Inserted directly into kernel map (out-of-band, absent from LpmPolicyState.v4)
        map4.0.insert(lifeline_key, lifeline_rule);
        let mut map6 = FakeLpm6(BTreeMap::new());
        let mut stats = FakeStats;
        let mut state = LpmPolicyState::new();
        let no_cg = |_: &Path| -> anyhow::Result<u64> { Ok(0) };

        let colliding_then_fail = vec![
            EgressCidrRule {
                cidr: "10.0.0.1/32".to_string(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
            EgressCidrRule {
                cidr: "198.51.100.0/24".to_string(),
                allow: false,
                protocol: CidrProto::Any,
                port: 0,
                cgroup_path: None,
                pkt_enforce: true,
            },
        ];

        // 1) Rollback path: colliding key visited BEFORE fail_key must remain untouched.
        assert!(state
            .sync_with_stats(
                &mut map4,
                &mut map6,
                &colliding_then_fail,
                &no_cg,
                &mut stats
            )
            .is_err());
        let after_rb = map4
            .0
            .get(&lifeline_key)
            .expect("u32::MAX rule deleted on rollback");
        assert_eq!(after_rb.deny, 0);
        assert_eq!(after_rb.generation, u32::MAX);

        // 2) Success path: colliding SIGHUP reload must NOT overwrite u32::MAX rule.
        map4.1 = None;
        assert!(state
            .sync_with_stats(
                &mut map4,
                &mut map6,
                &colliding_then_fail,
                &no_cg,
                &mut stats
            )
            .is_ok());
        let after_ok = map4
            .0
            .get(&lifeline_key)
            .expect("u32::MAX rule missing after sync");
        assert_eq!(after_ok.deny, 0);
        assert_eq!(after_ok.generation, u32::MAX);
    }
}

//! broker_fds.rs - broker map manifest, descriptor capture, and FD cursor.
//!
//! Moved mechanically from `loader.rs`; behaviour is unchanged. The wire slot
//! order in [`BROKER_MAP_SLOTS`] is the contract shared with `broker/session.rs`.

use std::os::fd::{FromRawFd, OwnedFd};

use anyhow::Context as _;
use aya::maps::MapData;
use aya::Ebpf;

/// Fixed map order for the broker FD handoff. Index is the wire slot; the
/// broker duplicates each present map before taking typed handles, and the core
/// reconstructs the same typed maps from `SCM_RIGHTS` descriptors in this order.
pub const SLOT_GUARDED_INODES: usize = 23;
pub const SLOT_GUARDED_INODE_STORAGE: usize = 24;
pub const SLOT_AUTHORIZED_EXE_STORAGE: usize = 25;
pub const SLOT_CONNECT_PENDING: usize = 26;
pub const SLOT_BIND_PENDING: usize = 27;
pub const SLOT_CRED_PENDING: usize = 28;

pub const BROKER_MAP_SLOTS: &[&str] = &[
    "events",
    "protected_pids",
    "runtime_cfg",
    "ringbuf_drops",
    "ringbuf_events",
    "net_volume",
    "net_volume_stats",
    "egress_policy",
    "egress_lpm_v4",
    "egress_lpm_v6",
    "egress_stats",
    "wire_meta_ring",
    "wire_meta_stats",
    "xdp_policy_cfg",
    "xdp_allow_v4",
    "xdp_allow_v6",
    "xdp_shun_v4",
    "xdp_shun_v6",
    "xdp_stats",
    "egress_cov_v4",
    "egress_cov_v6",
    "xdp_shun_cov_v4",
    "xdp_shun_cov_v6",
    "guarded_inodes",
    "guarded_inode_storage",
    "authorized_exe_storage",
    "connect_pending",
    "accept_pending",
    "cred_pending",
];
/// Slots 0..23 are required for any running core; the remaining guarded/stash
/// maps are optional and their presence is carried in the bit mask.
pub const BROKER_REQUIRED_MAP_COUNT: usize = 23;

/// Duplicated map descriptors ready for `SCM_RIGHTS` handoff.
#[derive(Debug)]
pub struct MapFdBundle {
    pub present_mask: u32,
    pub fds: Vec<OwnedFd>,
}

pub(super) struct FdCursor {
    next_slot: usize,
    mask: u32,
    fds: std::vec::IntoIter<OwnedFd>,
}

impl FdCursor {
    pub(super) fn new(bundle: MapFdBundle) -> Self {
        Self {
            next_slot: 0,
            mask: bundle.present_mask,
            fds: bundle.fds.into_iter(),
        }
    }

    pub(super) fn take(&mut self, slot: usize) -> anyhow::Result<Option<OwnedFd>> {
        anyhow::ensure!(
            slot == self.next_slot && slot < BROKER_MAP_SLOTS.len(),
            "broker map slot cursor out of order at slot {slot}"
        );
        self.next_slot += 1;
        if self.mask & (1u32 << slot) == 0 {
            return Ok(None);
        }
        self.fds
            .next()
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("broker response ended before map slot {slot}"))
    }

    pub(super) fn finish(mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.next_slot == BROKER_MAP_SLOTS.len(),
            "broker map cursor stopped at slot {}",
            self.next_slot
        );
        anyhow::ensure!(
            self.fds.next().is_none(),
            "broker response carried trailing descriptors"
        );
        Ok(())
    }
}

pub(super) fn required_map_fd(
    cursor: &mut FdCursor,
    slot: usize,
    name: &str,
) -> anyhow::Result<OwnedFd> {
    cursor
        .take(slot)?
        .ok_or_else(|| anyhow::anyhow!("broker response omitted required map {name}"))
}

/// R21-T3-02: Verify every broker-passed map FD against `BPF_OBJ_GET_INFO_BY_FD`
/// (kernel name truncated to 15 bytes, plus exact kernel ID and shape against
/// `expected_identity` when captured) before constructing typed handles.
pub(super) fn broker_map_data(
    fd: OwnedFd,
    name: &str,
    expected_identity: Option<&super::inspection::MapIdentitySnapshot>,
) -> anyhow::Result<MapData> {
    let data = MapData::from_fd(fd)
        .with_context(|| format!("reconstructing map {name} from broker fd"))?;
    let info = data
        .info()
        .with_context(|| format!("reading BPF_OBJ_GET_INFO_BY_FD for broker map {name}"))?;
    let expected_kname = super::inspection::kernel_bpf_obj_name(name);
    let actual_kname = info.name_as_str().unwrap_or("");
    anyhow::ensure!(
        actual_kname == expected_kname,
        "broker map slot '{name}' kernel name mismatch: expected '{expected_kname}', got '{actual_kname}'"
    );
    // R31-T3-01: Fail closed on incomplete map_identity snapshots, missing map entries,
    // or map_flags mismatch. Never accept a broker FD on 15-byte kernel name alone.
    if let Some(snap) = expected_identity {
        anyhow::ensure!(
            snap.complete,
            "broker map_identity snapshot is incomplete; refusing to verify map '{name}'"
        );
        let exp = snap
            .maps
            .iter()
            .find(|m| m.name.as_deref() == Some(expected_kname.as_str()))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "broker map '{name}' ('{expected_kname}') missing from expected map_identity snapshot"
                )
            })?;
        let actual_type = info.map_type().ok().map(|k| k as u32);
        anyhow::ensure!(
            info.id() == exp.id,
            "broker map '{name}' kernel id mismatch: expected {}, got {}",
            exp.id,
            info.id()
        );
        anyhow::ensure!(
            actual_type == exp.shape.map_type
                && info.key_size() == exp.shape.key_size
                && info.value_size() == exp.shape.value_size
                && info.max_entries() == exp.shape.max_entries
                && info.map_flags() == exp.shape.flags,
            "broker map '{name}' shape mismatch: expected {:?}, got type={:?} key={} val={} max={} flags={:#x}",
            exp.shape,
            actual_type,
            info.key_size(),
            info.value_size(),
            info.max_entries(),
            info.map_flags()
        );
    }
    Ok(data)
}

fn dup_cloexec(fd: std::os::fd::RawFd) -> anyhow::Result<OwnedFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` is a plain descriptor duplication with
    // scalar arguments; the returned descriptor is owned by the caller.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error()).context("duplicating map descriptor");
    }
    // SAFETY: `dup` is a fresh descriptor installed by the kernel for us.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

pub(super) fn export_map_fds(ebpf: &Ebpf) -> anyhow::Result<MapFdBundle> {
    if BROKER_MAP_SLOTS.len() > u32::BITS as usize {
        anyhow::bail!("broker map manifest exceeds the 32-bit presence mask");
    }
    let mut present_mask = 0u32;
    let mut fds = Vec::with_capacity(BROKER_MAP_SLOTS.len());
    for (index, name) in BROKER_MAP_SLOTS.iter().enumerate() {
        match ebpf.map(name) {
            Some(map) => {
                let dup = dup_cloexec(raw_fd_of_map(map))
                    .with_context(|| format!("capturing broker descriptor for map {name}"))?;
                present_mask |= 1u32 << index;
                fds.push(dup);
            }
            None if index < BROKER_REQUIRED_MAP_COUNT => {
                anyhow::bail!("required map {name} missing from loaded object");
            }
            None => {}
        }
    }
    Ok(MapFdBundle { present_mask, fds })
}

pub(super) fn raw_fd_of_map(map: &aya::maps::Map) -> std::os::fd::RawFd {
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

//! metadata.rs - wire encoding for the bounded state the broker returns with
//! the map descriptor handoff.
//!
//! The response carries only facts derived from the broker's own load/attach:
//! coverage states, hook warnings, the attach-time BPF inventory snapshot and
//! the map-presence bit mask. Every list has a fixed bound and every string is
//! clamped before encoding, so a hostile or corrupted frame cannot make the
//! core allocate an unbounded structure.

use super::{ProtocolError, Reader, Writer, MAX_FIELD_BYTES};
use crate::loader::{
    BpfSnapshot, CredProbe, LsmHookState, MapIdentitySnapshot, MapShape, ObservedLink, ObservedMap,
    ObservedProgram, BROKER_MAP_SLOTS, LSM_PROGRAMS,
};
use crate::net_vol::VolumeHook;
use crate::xdp::XdpAttachKind;

const MAX_METADATA_STRING: usize = MAX_FIELD_BYTES;
const MAX_WARNINGS: usize = 64;
const MAX_SNAPSHOT_ITEMS: usize = 256;
const MAX_DETACHED_LINKS: usize = 256;

fn clamp_str(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

impl Writer {
    fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    fn raw_string(&mut self, value: &str) -> Result<(), ProtocolError> {
        let value = clamp_str(value, MAX_METADATA_STRING);
        let len = u16::try_from(value.len())
            .map_err(|_| ProtocolError::InvalidPayload("metadata string too long"))?;
        self.u16(len);
        self.bytes(value.as_bytes());
        Ok(())
    }

    fn opt_string(&mut self, value: Option<&str>) -> Result<(), ProtocolError> {
        match value {
            Some(v) => {
                self.u8(1);
                self.raw_string(v)
            }
            None => {
                self.u8(0);
                Ok(())
            }
        }
    }
}

impl<'a> Reader<'a> {
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(arr))
    }

    fn raw_string(&mut self) -> Result<String, ProtocolError> {
        let len = self.u16()? as usize;
        if len > MAX_METADATA_STRING {
            return Err(ProtocolError::InvalidPayload(
                "metadata string exceeds limit",
            ));
        }
        let bytes = self.take(len)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ProtocolError::InvalidPayload("metadata string is not UTF-8"))?;
        Ok(text.to_owned())
    }

    fn opt_string(&mut self) -> Result<Option<String>, ProtocolError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.raw_string()?)),
            _ => Err(ProtocolError::InvalidPayload(
                "invalid optional metadata string tag",
            )),
        }
    }

    fn boolean(&mut self, field: &'static str) -> Result<bool, ProtocolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::InvalidPayload(field)),
        }
    }
}

fn state_code(state: LsmHookState) -> u8 {
    match state {
        LsmHookState::NotAttempted => 0,
        LsmHookState::Attaching => 1,
        LsmHookState::Attached => 2,
        LsmHookState::Failed => 3,
        LsmHookState::Detached => 4,
        LsmHookState::Unknown => 5,
    }
}

fn state_from_code(code: u8) -> Result<LsmHookState, ProtocolError> {
    match code {
        0 => Ok(LsmHookState::NotAttempted),
        1 => Ok(LsmHookState::Attaching),
        2 => Ok(LsmHookState::Attached),
        3 => Ok(LsmHookState::Failed),
        4 => Ok(LsmHookState::Detached),
        5 => Ok(LsmHookState::Unknown),
        _ => Err(ProtocolError::InvalidPayload("unknown LSM hook state")),
    }
}

fn xdp_kind_code(kind: XdpAttachKind) -> u8 {
    match kind {
        XdpAttachKind::Offload => 0,
        XdpAttachKind::NativeDrv => 1,
        XdpAttachKind::GenericSkb => 2,
    }
}

fn xdp_kind_from_code(code: u8) -> Result<XdpAttachKind, ProtocolError> {
    match code {
        0 => Ok(XdpAttachKind::Offload),
        1 => Ok(XdpAttachKind::NativeDrv),
        2 => Ok(XdpAttachKind::GenericSkb),
        _ => Err(ProtocolError::InvalidPayload("unknown XDP attach kind")),
    }
}

fn validate_map_present_mask(mask: u32) -> Result<(), ProtocolError> {
    let known = if BROKER_MAP_SLOTS.len() >= u32::BITS as usize {
        u32::MAX
    } else {
        (1u32 << BROKER_MAP_SLOTS.len()) - 1
    };
    if mask & !known != 0 {
        return Err(ProtocolError::InvalidPayload(
            "map presence mask names unknown slots",
        ));
    }
    Ok(())
}

/// Attach-time metadata sent alongside the map descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerAttachMeta {
    pub map_present_mask: u32,
    pub ring_capacity_bytes: Option<u32>,
    pub on_exit_attached: bool,
    pub lsm_attached: bool,
    pub wire_tap_attached: bool,
    pub wire_tap_any_attached: bool,
    /// One state per `LSM_PROGRAMS` entry, in declaration order.
    pub lsm_states: Vec<LsmHookState>,
    pub lsm_reason: Option<String>,
    /// connect_start, connect_result, accept_start, accept_flow.
    pub network_states: [LsmHookState; 4],
    /// One entry per `VolumeHook::ALL` - (live, abi rejection reason).
    pub volume_states: Vec<(bool, Option<String>)>,
    /// One entry per `CredProbe::ALL` - (attached, failure reason).
    pub cred_states: Vec<(bool, Option<String>)>,
    pub egress_enabled: bool,
    pub egress_armed: bool,
    /// connect4, connect6, sendmsg4, sendmsg6.
    pub egress_hooks: [bool; 4],
    pub egress_pkt_attached: bool,
    pub egress_attached_cgroups: usize,
    pub xdp_attached: Vec<(String, XdpAttachKind)>,
    pub optional_hook_warnings: Vec<String>,
    pub expected_bpf: BpfSnapshot,
}

fn write_map_shape(w: &mut Writer, shape: &MapShape) -> Result<(), ProtocolError> {
    match shape.map_type {
        Some(kind) => {
            w.u8(1);
            w.u32(kind);
        }
        None => w.u8(0),
    }
    w.u32(shape.key_size);
    w.u32(shape.value_size);
    w.u32(shape.max_entries);
    w.u32(shape.flags);
    Ok(())
}

fn read_map_shape(r: &mut Reader<'_>) -> Result<MapShape, ProtocolError> {
    let map_type = match r.u8()? {
        0 => None,
        1 => Some(r.u32()?),
        _ => return Err(ProtocolError::InvalidPayload("invalid map type tag")),
    };
    Ok(MapShape {
        map_type,
        key_size: r.u32()?,
        value_size: r.u32()?,
        max_entries: r.u32()?,
        flags: r.u32()?,
    })
}

fn write_observed_map(w: &mut Writer, map: &ObservedMap) -> Result<(), ProtocolError> {
    w.u32(map.id);
    w.opt_string(map.name.as_deref())?;
    write_map_shape(w, &map.shape)
}

fn read_observed_map(r: &mut Reader<'_>) -> Result<ObservedMap, ProtocolError> {
    Ok(ObservedMap {
        id: r.u32()?,
        name: r.opt_string()?,
        shape: read_map_shape(r)?,
    })
}

fn write_observed_map_list(w: &mut Writer, maps: &[ObservedMap]) -> Result<(), ProtocolError> {
    if maps.len() > MAX_SNAPSHOT_ITEMS {
        return Err(ProtocolError::InvalidPayload("too many metadata maps"));
    }
    w.u16(maps.len() as u16);
    for map in maps {
        write_observed_map(w, map)?;
    }
    Ok(())
}

fn read_observed_map_list(r: &mut Reader<'_>) -> Result<Vec<ObservedMap>, ProtocolError> {
    let count = r.u16()? as usize;
    if count > MAX_SNAPSHOT_ITEMS {
        return Err(ProtocolError::InvalidPayload("too many metadata maps"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_observed_map(r)?);
    }
    Ok(out)
}

impl BrokerAttachMeta {
    /// Encode into the response data section.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::default();
        validate_map_present_mask(self.map_present_mask)?;
        w.u32(self.map_present_mask);
        match self.ring_capacity_bytes {
            Some(cap) => {
                w.u8(1);
                w.u32(cap);
            }
            None => w.u8(0),
        }
        w.u8(u8::from(self.on_exit_attached));
        w.u8(u8::from(self.lsm_attached));
        w.u8(u8::from(self.wire_tap_attached));
        w.u8(u8::from(self.wire_tap_any_attached));

        if self.lsm_states.len() != LSM_PROGRAMS.len() {
            return Err(ProtocolError::InvalidPayload("wrong LSM state count"));
        }
        for state in &self.lsm_states {
            w.u8(state_code(*state));
        }
        w.opt_string(self.lsm_reason.as_deref())?;

        for state in self.network_states {
            w.u8(state_code(state));
        }

        if self.volume_states.len() != VolumeHook::ALL.len() {
            return Err(ProtocolError::InvalidPayload("wrong volume state count"));
        }
        for &(live, ref reason) in &self.volume_states {
            w.u8(u8::from(live));
            w.opt_string(reason.as_deref())?;
        }

        if self.cred_states.len() != CredProbe::ALL.len() {
            return Err(ProtocolError::InvalidPayload(
                "wrong credential state count",
            ));
        }
        for &(attached, ref reason) in &self.cred_states {
            w.u8(u8::from(attached));
            w.opt_string(reason.as_deref())?;
        }

        w.u8(u8::from(self.egress_enabled));
        w.u8(u8::from(self.egress_armed));
        for hook in self.egress_hooks {
            w.u8(u8::from(hook));
        }
        w.u8(u8::from(self.egress_pkt_attached));
        w.u32(
            u32::try_from(self.egress_attached_cgroups)
                .map_err(|_| ProtocolError::InvalidPayload("too many attached cgroups"))?,
        );

        if self.xdp_attached.len() > 64 {
            return Err(ProtocolError::InvalidPayload("too many XDP interfaces"));
        }
        w.u16(self.xdp_attached.len() as u16);
        for (iface, kind) in &self.xdp_attached {
            w.raw_string(iface)?;
            w.u8(xdp_kind_code(*kind));
        }

        if self.optional_hook_warnings.len() > MAX_WARNINGS {
            return Err(ProtocolError::InvalidPayload("too many hook warnings"));
        }
        w.u16(self.optional_hook_warnings.len() as u16);
        for warning in &self.optional_hook_warnings {
            w.raw_string(warning)?;
        }

        let snap = &self.expected_bpf;
        if snap.programs.len() > MAX_SNAPSHOT_ITEMS
            || snap.links.len() > MAX_SNAPSHOT_ITEMS
            || snap.detached_cgroup_links.len() > MAX_DETACHED_LINKS
            || snap.map_identity.maps.len() > MAX_SNAPSHOT_ITEMS
        {
            return Err(ProtocolError::InvalidPayload(
                "expected snapshot exceeds limit",
            ));
        }
        w.u16(snap.programs.len() as u16);
        for program in &snap.programs {
            w.u32(program.id);
            w.opt_string(program.name.as_deref())?;
        }
        w.u16(snap.links.len() as u16);
        for link in &snap.links {
            w.u32(link.id);
            w.u32(link.prog_id);
        }
        write_observed_map_list(&mut w, &snap.maps)?;
        w.u64(snap.programs_omitted_at_least);
        w.u64(snap.links_omitted_at_least);
        w.u64(snap.maps_omitted_at_least);
        let mut snap_flags = 0u8;
        if snap.program_iteration_failed {
            snap_flags |= 1;
        }
        if snap.link_iteration_failed {
            snap_flags |= 2;
        }
        if snap.map_iteration_failed {
            snap_flags |= 4;
        }
        if snap.map_definition_failed {
            snap_flags |= 8;
        }
        w.u8(snap_flags);
        w.u16(snap.detached_cgroup_links.len() as u16);
        for id in &snap.detached_cgroup_links {
            w.u32(*id);
        }
        write_observed_map_list(&mut w, &snap.map_identity.maps)?;
        w.u8(u8::from(snap.map_identity.complete));
        Ok(w.buf)
    }

    /// Decode and validate response metadata. Counts, flags and masks are all
    /// bounded before allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let map_present_mask = r.u32()?;
        validate_map_present_mask(map_present_mask)?;
        let ring_capacity_bytes = match r.u8()? {
            0 => None,
            1 => Some(r.u32()?),
            _ => return Err(ProtocolError::InvalidPayload("invalid ring capacity tag")),
        };
        let on_exit_attached = r.boolean("invalid on_exit flag")?;
        let lsm_attached = r.boolean("invalid lsm flag")?;
        let wire_tap_attached = r.boolean("invalid wire_tap flag")?;
        let wire_tap_any_attached = r.boolean("invalid wire_tap_any flag")?;

        let mut lsm_states = Vec::with_capacity(LSM_PROGRAMS.len());
        for _ in 0..LSM_PROGRAMS.len() {
            lsm_states.push(state_from_code(r.u8()?)?);
        }
        let lsm_reason = r.opt_string()?;

        let network_states = [
            state_from_code(r.u8()?)?,
            state_from_code(r.u8()?)?,
            state_from_code(r.u8()?)?,
            state_from_code(r.u8()?)?,
        ];

        let mut volume_states = Vec::with_capacity(VolumeHook::ALL.len());
        for _ in 0..VolumeHook::ALL.len() {
            let live = r.boolean("invalid volume flag")?;
            let reason = r.opt_string()?;
            volume_states.push((live, reason));
        }

        let mut cred_states = Vec::with_capacity(CredProbe::ALL.len());
        for _ in 0..CredProbe::ALL.len() {
            let attached = r.boolean("invalid credential flag")?;
            let reason = r.opt_string()?;
            cred_states.push((attached, reason));
        }

        let egress_enabled = r.boolean("invalid egress flag")?;
        let egress_armed = r.boolean("invalid egress armed flag")?;
        let egress_hooks = [
            r.boolean("invalid egress hook flag")?,
            r.boolean("invalid egress hook flag")?,
            r.boolean("invalid egress hook flag")?,
            r.boolean("invalid egress hook flag")?,
        ];
        let egress_pkt_attached = r.boolean("invalid egress pkt flag")?;
        let egress_attached_cgroups = r.u32()? as usize;

        let xdp_count = r.u16()? as usize;
        if xdp_count > 64 {
            return Err(ProtocolError::InvalidPayload("too many XDP interfaces"));
        }
        let mut xdp_attached = Vec::with_capacity(xdp_count);
        for _ in 0..xdp_count {
            let iface = r.raw_string()?;
            let kind = xdp_kind_from_code(r.u8()?)?;
            xdp_attached.push((iface, kind));
        }

        let warning_count = r.u16()? as usize;
        if warning_count > MAX_WARNINGS {
            return Err(ProtocolError::InvalidPayload("too many hook warnings"));
        }
        let mut optional_hook_warnings = Vec::with_capacity(warning_count);
        for _ in 0..warning_count {
            optional_hook_warnings.push(r.raw_string()?);
        }

        let program_count = r.u16()? as usize;
        if program_count > MAX_SNAPSHOT_ITEMS {
            return Err(ProtocolError::InvalidPayload("too many snapshot programs"));
        }
        let mut programs = Vec::with_capacity(program_count);
        for _ in 0..program_count {
            programs.push(ObservedProgram {
                id: r.u32()?,
                name: r.opt_string()?,
            });
        }
        let link_count = r.u16()? as usize;
        if link_count > MAX_SNAPSHOT_ITEMS {
            return Err(ProtocolError::InvalidPayload("too many snapshot links"));
        }
        let mut links = Vec::with_capacity(link_count);
        for _ in 0..link_count {
            links.push(ObservedLink {
                id: r.u32()?,
                prog_id: r.u32()?,
            });
        }
        let maps = read_observed_map_list(&mut r)?;
        let programs_omitted_at_least = r.u64()?;
        let links_omitted_at_least = r.u64()?;
        let maps_omitted_at_least = r.u64()?;
        let snap_flags = r.u8()?;
        if snap_flags & !0x0f != 0 {
            return Err(ProtocolError::InvalidPayload("unknown snapshot flag bits"));
        }
        let detached_count = r.u16()? as usize;
        if detached_count > MAX_DETACHED_LINKS {
            return Err(ProtocolError::InvalidPayload("too many detached links"));
        }
        let mut detached_cgroup_links = Vec::with_capacity(detached_count);
        for _ in 0..detached_count {
            detached_cgroup_links.push(r.u32()?);
        }
        let identity_maps = read_observed_map_list(&mut r)?;
        let identity_complete = r.boolean("invalid map identity flag")?;
        if !r.is_empty() {
            return Err(ProtocolError::InvalidPayload("trailing metadata bytes"));
        }
        Ok(Self {
            map_present_mask,
            ring_capacity_bytes,
            on_exit_attached,
            lsm_attached,
            wire_tap_attached,
            wire_tap_any_attached,
            lsm_states,
            lsm_reason,
            network_states,
            volume_states,
            cred_states,
            egress_enabled,
            egress_armed,
            egress_hooks,
            egress_pkt_attached,
            egress_attached_cgroups,
            xdp_attached,
            optional_hook_warnings,
            expected_bpf: BpfSnapshot {
                programs,
                links,
                maps,
                programs_omitted_at_least,
                links_omitted_at_least,
                maps_omitted_at_least,
                program_iteration_failed: snap_flags & 1 != 0,
                link_iteration_failed: snap_flags & 2 != 0,
                map_iteration_failed: snap_flags & 4 != 0,
                map_definition_failed: snap_flags & 8 != 0,
                detached_cgroup_links,
                map_identity: MapIdentitySnapshot {
                    maps: identity_maps,
                    complete: identity_complete,
                },
            },
        })
    }
}

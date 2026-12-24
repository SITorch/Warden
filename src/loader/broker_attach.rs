//! broker_attach.rs - core-side broker metadata, liveness and map reconstruction.
//!
//! Moved mechanically from `loader.rs`; behaviour is unchanged. All methods
//! remain inherent methods on `Loaded`.

use super::*;

impl Loaded {
    /// Liveness of the broker connection that owns the attached programs and
    /// links. `None` means this process attached locally (no broker session).
    /// `Some(false)` means the broker session is gone or violated the protocol,
    /// so the core is no longer receiving events and must say so.
    pub fn broker_alive(&self) -> Option<bool> {
        self._broker_conn
            .as_ref()
            .map(|conn| crate::broker::peer_connection_alive(conn.as_fd()))
    }

    /// Snapshot all attach-time facts the core needs to rebuild its handles.
    pub fn broker_metadata(&self, map_present_mask: u32) -> crate::broker::BrokerAttachMeta {
        crate::broker::BrokerAttachMeta {
            map_present_mask,
            ring_capacity_bytes: self.ring_capacity_bytes,
            on_exit_attached: self.on_exit_attached,
            lsm_attached: self.lsm_attached,
            wire_tap_attached: self.wire_tap_attached,
            wire_tap_any_attached: self.wire_tap_any_attached,
            lsm_states: LSM_PROGRAMS
                .iter()
                .map(|(prog, _)| self.lsm_hooks.state(prog))
                .collect(),
            lsm_reason: self.lsm_hooks.reason().map(str::to_owned),
            network_states: [
                "connect_start",
                "connect_result",
                "accept_start",
                "accept_flow",
            ]
            .map(|slot| self.network_hooks.state(slot)),
            volume_states: crate::net_vol::VolumeHook::ALL
                .iter()
                .map(|hook| {
                    (
                        self.volume_hooks.is_live(*hook),
                        self.volume_hooks.abi_reason(*hook).map(str::to_owned),
                    )
                })
                .collect(),
            cred_states: CredProbe::ALL
                .iter()
                .map(|probe| {
                    (
                        self.cred_hooks.is_attached(*probe),
                        self.cred_hooks.failure_reason(*probe).map(str::to_owned),
                    )
                })
                .collect(),
            egress_enabled: self.egress_runtime.enabled,
            egress_armed: self.egress_runtime.armed,
            egress_hooks: [
                self.egress_runtime.hooks.connect4,
                self.egress_runtime.hooks.connect6,
                self.egress_runtime.hooks.sendmsg4,
                self.egress_runtime.hooks.sendmsg6,
            ],
            egress_pkt_attached: self.egress_runtime.pkt_attached,
            egress_attached_cgroups: self.egress_runtime.attached_cgroups,
            xdp_attached: self.xdp_attached.clone(),
            optional_hook_warnings: self.optional_hook_warnings.clone(),
            expected_bpf: self.expected_bpf.clone(),
        }
    }

    /// Rebuild the core's map handles from broker-passed descriptors and the
    /// metadata returned with them. Program/link lifetime stays in the broker;
    /// closing `broker_conn` makes the broker drop its loaded object and detach.
    pub fn from_broker(
        meta: crate::broker::BrokerAttachMeta,
        bundle: MapFdBundle,
        broker_conn: OwnedFd,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            bundle.present_mask == meta.map_present_mask,
            "broker map presence mask {} disagrees with metadata mask {}",
            bundle.present_mask,
            meta.map_present_mask
        );
        let expected_fds = meta.map_present_mask.count_ones() as usize;
        anyhow::ensure!(
            bundle.fds.len() == expected_fds,
            "broker passed {} descriptors but mask declares {expected_fds}",
            bundle.fds.len()
        );
        let required_mask = if BROKER_REQUIRED_MAP_COUNT == 32 {
            u32::MAX
        } else {
            (1u32 << BROKER_REQUIRED_MAP_COUNT) - 1
        };
        anyhow::ensure!(
            meta.map_present_mask & required_mask == required_mask,
            "broker response omitted required map slots"
        );

        let lsm_hooks = LsmCoverage::restore(&meta.lsm_states, meta.lsm_reason.clone())
            .ok_or_else(|| anyhow::anyhow!("broker metadata carried an invalid LSM state list"))?;
        anyhow::ensure!(
            meta.lsm_attached == lsm_hooks.complete(),
            "broker metadata lsm_attached disagrees with per-hook states"
        );

        let mut cursor = FdCursor::new(bundle);
        let events = RingBuf::try_from(Map::RingBuf(broker_map_data(
            required_map_fd(&mut cursor, 0, "events")?,
            "events",
        )?))?;
        let protected_pids = HashMap::try_from(Map::HashMap(broker_map_data(
            required_map_fd(&mut cursor, 1, "protected_pids")?,
            "protected_pids",
        )?))?;
        let runtime_cfg = Array::try_from(Map::Array(broker_map_data(
            required_map_fd(&mut cursor, 2, "runtime_cfg")?,
            "runtime_cfg",
        )?))?;
        let ringbuf_drops = PerCpuArray::try_from(Map::PerCpuArray(broker_map_data(
            required_map_fd(&mut cursor, 3, "ringbuf_drops")?,
            "ringbuf_drops",
        )?))?;
        let ringbuf_events = PerCpuArray::try_from(Map::PerCpuArray(broker_map_data(
            required_map_fd(&mut cursor, 4, "ringbuf_events")?,
            "ringbuf_events",
        )?))?;
        let net_volume = HashMap::try_from(Map::HashMap(broker_map_data(
            required_map_fd(&mut cursor, 5, "net_volume")?,
            "net_volume",
        )?))?;
        let net_volume_stats = PerCpuArray::try_from(Map::PerCpuArray(broker_map_data(
            required_map_fd(&mut cursor, 6, "net_volume_stats")?,
            "net_volume_stats",
        )?))?;
        let egress_policy = HashMap::try_from(Map::HashMap(broker_map_data(
            required_map_fd(&mut cursor, 7, "egress_policy")?,
            "egress_policy",
        )?))?;
        let egress_lpm_v4 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 8, "egress_lpm_v4")?,
            "egress_lpm_v4",
        )?))?;
        let egress_lpm_v6 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 9, "egress_lpm_v6")?,
            "egress_lpm_v6",
        )?))?;
        let egress_stats = Array::try_from(Map::Array(broker_map_data(
            required_map_fd(&mut cursor, 10, "egress_stats")?,
            "egress_stats",
        )?))?;
        let wire_meta_ring = RingBuf::try_from(Map::RingBuf(broker_map_data(
            required_map_fd(&mut cursor, 11, "wire_meta_ring")?,
            "wire_meta_ring",
        )?))?;
        let wire_meta_stats = PerCpuArray::try_from(Map::PerCpuArray(broker_map_data(
            required_map_fd(&mut cursor, 12, "wire_meta_stats")?,
            "wire_meta_stats",
        )?))?;
        let xdp_policy_cfg = Array::try_from(Map::Array(broker_map_data(
            required_map_fd(&mut cursor, 13, "xdp_policy_cfg")?,
            "xdp_policy_cfg",
        )?))?;
        let xdp_allow_v4 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 14, "xdp_allow_v4")?,
            "xdp_allow_v4",
        )?))?;
        let xdp_allow_v6 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 15, "xdp_allow_v6")?,
            "xdp_allow_v6",
        )?))?;
        let xdp_shun_v4 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 16, "xdp_shun_v4")?,
            "xdp_shun_v4",
        )?))?;
        let xdp_shun_v6 = LpmTrie::try_from(Map::LpmTrie(broker_map_data(
            required_map_fd(&mut cursor, 17, "xdp_shun_v6")?,
            "xdp_shun_v6",
        )?))?;
        let xdp_stats = PerCpuArray::try_from(Map::PerCpuArray(broker_map_data(
            required_map_fd(&mut cursor, 18, "xdp_stats")?,
            "xdp_stats",
        )?))?;

        let guarded_inodes = if meta.lsm_attached {
            match cursor.take(19)? {
                Some(fd) => Some(HashMap::try_from(Map::HashMap(broker_map_data(
                    fd,
                    "guarded_inodes",
                )?))?),
                None => {
                    log::warn!(
                        "broker: LSM programs attached but map guarded_inodes was not handed off; \
                         no files can be guarded this run"
                    );
                    None
                }
            }
        } else {
            let _ = cursor.take(19)?;
            None
        };
        let guarded_inode_storage = if meta.lsm_attached {
            cursor
                .take(20)?
                .map(|fd| broker_map_data(fd, "guarded_inode_storage").map(Map::Unsupported))
                .transpose()?
        } else {
            let _ = cursor.take(20)?;
            None
        };
        let authorized_exe_storage = if meta.lsm_attached {
            cursor
                .take(21)?
                .map(|fd| broker_map_data(fd, "authorized_exe_storage").map(Map::Unsupported))
                .transpose()?
        } else {
            let _ = cursor.take(21)?;
            None
        };
        let connect_pending = cursor
            .take(22)?
            .map(|fd| {
                HashMap::<MapData, u64, [u8; 28]>::try_from(Map::HashMap(broker_map_data(
                    fd,
                    "connect_pending",
                )?))
                .map_err(anyhow::Error::from)
            })
            .transpose()?;
        let accept_pending = cursor
            .take(23)?
            .map(|fd| {
                HashMap::<MapData, u64, [u8; 8]>::try_from(Map::HashMap(broker_map_data(
                    fd,
                    "accept_pending",
                )?))
                .map_err(anyhow::Error::from)
            })
            .transpose()?;
        let cred_pending = cursor
            .take(24)?
            .map(|fd| {
                HashMap::<MapData, u64, [u8; 64]>::try_from(Map::HashMap(broker_map_data(
                    fd,
                    "cred_pending",
                )?))
                .map_err(anyhow::Error::from)
            })
            .transpose()?;
        cursor.finish()?;

        let mut volume_hooks = net_vol::VolumeHooks::default();
        for (hook, &(live, ref reason)) in crate::net_vol::VolumeHook::ALL
            .iter()
            .zip(meta.volume_states.iter())
        {
            if live {
                volume_hooks.attach(*hook);
            } else if let Some(reason) = reason {
                volume_hooks.reject_abi(*hook, reason.clone());
            }
        }
        let mut cred_hooks = CredHookCoverage::default();
        for (probe, &(attached, ref reason)) in CredProbe::ALL.iter().zip(meta.cred_states.iter()) {
            if attached {
                cred_hooks.attach(*probe);
            } else if let Some(reason) = reason {
                cred_hooks.fail(*probe, reason.clone());
            }
        }
        let mut network_hooks = NetworkHookCoverage::default();
        for (slot, state) in [
            "connect_start",
            "connect_result",
            "accept_start",
            "accept_flow",
        ]
        .into_iter()
        .zip(meta.network_states)
        {
            network_hooks.set(slot, state);
        }
        let mut egress_runtime = EgressRuntime::new(meta.egress_enabled, meta.egress_armed);
        egress_runtime.hooks = crate::egress::EgressHooks {
            connect4: meta.egress_hooks[0],
            connect6: meta.egress_hooks[1],
            sendmsg4: meta.egress_hooks[2],
            sendmsg6: meta.egress_hooks[3],
        };
        egress_runtime.pkt_attached = meta.egress_pkt_attached;
        egress_runtime.attached_cgroups = meta.egress_attached_cgroups;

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
            synced_guarded_storage_paths: BTreeSet::new(),
            synced_authorized_storage_paths: BTreeSet::new(),
            guarded_path_identities: BTreeMap::new(),
            overmount_retained_keys: BTreeSet::new(),
            net_volume_emit_applied: false,
            cred_state_emit_applied: false,
            cred_attempt_emit_applied: false,
            wire_tap_emit_applied: false,
            containment_arm_applied: false,
            xdp_mode_applied: XdpMode::Disabled,
            xdp_synproxy_arm_applied: false,
            optional_hook_warnings: meta.optional_hook_warnings,
            lsm_attached: meta.lsm_attached,
            lsm_hooks,
            network_hooks,
            egress_runtime,
            egress_policy,
            egress_lpm_v4,
            egress_lpm_v6,
            egress_stats,
            wire_meta_ring,
            wire_meta_stats,
            wire_tap_attached: meta.wire_tap_attached,
            wire_tap_any_attached: meta.wire_tap_any_attached,
            xdp_attached: meta.xdp_attached,
            xdp_policy_cfg,
            xdp_allow_v4,
            xdp_allow_v6,
            xdp_shun_v4,
            xdp_shun_v6,
            xdp_stats,
            xdp_allow_state: XdpAllowState::default(),
            xdp_shun_state: XdpShunState::default(),
            ring_capacity_bytes: meta.ring_capacity_bytes,
            expected_bpf: meta.expected_bpf,
            on_exit_attached: meta.on_exit_attached,
            connect_pending,
            accept_pending,
            cred_pending,
            _ebpf: None,
            _broker_conn: Some(broker_conn),
        })
    }
}

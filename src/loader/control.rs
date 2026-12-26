//! control.rs - runtime control-map setters and enforcement/egress posture.
//!
//! Moved mechanically from `loader.rs`; behaviour is unchanged. All methods
//! remain inherent methods on `Loaded`.

use super::*;

impl Loaded {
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
        // R46-T1-02: Refuse to arm CFG_CONTAINMENT_ARM when neither XDP nor
        // usable cgroup egress hooks are attached (disarm always allowed).
        if on && !self.xdp_effective() && !self.egress_containment_usable() {
            anyhow::bail!(
                "refusing to arm CFG_CONTAINMENT_ARM: neither XDP nor usable cgroup egress hooks are attached"
            );
        }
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
    /// R21-T3-06: Fail closed when enabling Shadow/Armed if no XDP program is attached.
    pub fn set_xdp_mode(&mut self, mode: XdpMode) -> anyhow::Result<()> {
        if mode != XdpMode::Disabled && !self.xdp_effective() {
            anyhow::bail!(
                "refusing to set XDP mode {:?}: no XDP program is attached",
                mode
            );
        }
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
    /// R21-T3-06: Fail closed when arming SYNPROXY if no XDP program is attached.
    pub fn set_xdp_synproxy_arm(&mut self, on: bool) -> anyhow::Result<()> {
        if on && !self.xdp_effective() {
            anyhow::bail!("refusing to arm XDP SYNPROXY: no XDP program is attached");
        }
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
            if cfg.rate_pps < cpus {
                log::warn!(
                    "xdp: configured rate_pps={} is below online CPU count ({}); per-CPU floor of 1 pps yields aggregate floor of {} pps",
                    cfg.rate_pps,
                    cpus,
                    cpus
                );
            }
            cfg.rate_pps = (cfg.rate_pps / cpus).max(1);
        }
        if cfg.burst_pkts > 0 {
            if cfg.burst_pkts < cpus {
                log::warn!(
                    "xdp: configured burst_pkts={} is below online CPU count ({}); per-CPU floor of 1 pkt yields aggregate floor of {} pkts",
                    cfg.burst_pkts,
                    cpus,
                    cpus
                );
            }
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
        let mut report = apply_egress_reload_facts(
            &mut self.egress_runtime,
            &mut self.runtime_cfg,
            &mut self.egress_policy,
            transition,
            desired_arm,
            denies,
            &mut self.egress_stats,
        )?;
        // R25-T1-01: The core disarm/clear transition is already committed above.
        // Never discard it with `?` if secondary pkt-arm or LPM cleanup fails;
        // record structured warnings on `report` so daemon.rs still runs LPM
        // cleanup and never falsely claims "old runtime preserved".
        if matches!(
            transition,
            EgressReloadTransition::EnabledToDisabled | EgressReloadTransition::CgroupPathChanged
        ) {
            if let Err(e) = self.set_egress_pkt_arm(false) {
                log::error!("egress reload: failed to disarm CFG_EGRESS_PKT_ARM: {e:#}");
                report.restart_required.push(format!(
                    "failed to disarm CFG_EGRESS_PKT_ARM during reload: {e}"
                ));
            } else {
                self.egress_runtime.pkt_armed = false;
            }
            if transition == EgressReloadTransition::CgroupPathChanged {
                self.egress_runtime.pkt_attached = false;
            }
            let resolve_cg = |p: &Path| -> anyhow::Result<u64> {
                let f = open_validated_cgroup(p)?;
                Ok(file_identity(&f)?.1)
            };
            match self.egress_runtime.lpm_policy_mut().sync_with_stats(
                &mut self.egress_lpm_v4,
                &mut self.egress_lpm_v6,
                &[],
                &resolve_cg,
                &mut self.egress_stats,
            ) {
                Ok(_) => {
                    self.egress_runtime.lpm_v4_rules = 0;
                    self.egress_runtime.lpm_v6_rules = 0;
                }
                Err(e) => {
                    log::error!("egress reload: failed to clear LPM maps on disable: {e:#}");
                    report.restart_required.push(format!(
                        "failed to clear egress LPM maps during reload: {e}"
                    ));
                }
            }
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
}

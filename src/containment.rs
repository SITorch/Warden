//! containment.rs — Phase 1 Host Network Containment & Anti-Lockout Controller.
//!
//! Provides CrowdStrike-style host isolation (`ContainHost` / `LiftContainment`)
//! using Warden's existing kernel enforcement planes:
//!   1. Egress (`cgroup/connect4|6`, `cgroup/sendmsg4|6`, `cgroup_skb/egress`):
//!      seeds explicit anti-lockout lifeline allows (loopback, WardenCloud
//!      control-plane `(ip, port)`, DNS port 53, and optional operator CIDRs),
//!      then installs `0.0.0.0/0` + `::/0` catch-all `DENY` (`pkt_enforce = 1`)
//!      and arms `CFG_EGRESS_ARM` + `CFG_EGRESS_PKT_ARM`.
//!   2. Ingress (`xdp`): adds the same lifeline IPs/CIDRs into `xdp_allow_v4|v6`,
//!      inserts `0.0.0.0/0` + `::/0` (`SHUN_REASON_CONTAINMENT`) into
//!      `xdp_shun_v4|v6`, and arms `CFG_XDP_MODE = Armed`.
//!   3. Durability & Fail-Safe: persists `cloud_containment.json` atomically (`0600`)
//!      so containment survives agent restarts & `SIGHUP`, while supporting a
//!      bounded `auto_lift_secs` recovery deadline and clean `LiftContainment` /
//!      `EmergencyDisarm` restoration of previous kernel gate state.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::blind_spots::{
    atomic_write_0600_nofollow_strict, read_state_file_strict, StateLoadError,
    DEFAULT_STATE_FILE_MAX_BYTES,
};
use crate::egress::{
    compile_cidr_key, CompiledLpmKey, EgressKey, EgressLpmV4Map, EgressLpmV6Map, EgressPolicyMap,
    EgressRule, LpmRule, LpmV4Data, LpmV4KeySpec, LpmV6Data, LpmV6KeySpec,
};
use crate::loader::Loaded;
use crate::secure_fs::{ensure_secure_parent_dir, remove_file_strict, TrustPolicy};
use crate::xdp::{canonicalize_ip, parse_cidr, CidrNet, XdpMode};

fn write_degraded_lock_next_to(path: &Path) {
    if let Some(dir) = path.parent() {
        let lock_path = dir.join("state_degraded.lock");
        if ensure_secure_parent_dir(&lock_path, TrustPolicy::spool()).is_ok() {
            let _ = atomic_write_0600_nofollow_strict(&lock_path, b"degraded\n");
        }
    }
}

pub const CLOUD_CONTAINMENT_FILE: &str = "cloud_containment.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainmentState {
    pub contained: bool,
    pub command_id: String,
    pub reason: String,
    pub engaged_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_lift_at_unix: Option<i64>,
    #[serde(default)]
    pub lifeline_cidrs: Vec<String>,
    #[serde(default)]
    pub prev_egress_arm: Option<bool>,
    #[serde(default)]
    pub prev_egress_pkt_arm: Option<bool>,
    #[serde(default)]
    pub prev_xdp_mode: Option<u32>,
    /// RC7-270: Prior `CFG_XDP_SYNPROXY_ARM` state captured before containment.
    #[serde(default)]
    pub prev_xdp_synproxy_arm: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentLifeline {
    pub cloud_endpoints: Vec<(IpAddr, u16)>,
    pub dns_servers: Vec<IpAddr>,
    pub extra_cidrs: Vec<String>,
}

#[derive(Debug, Default)]
struct InstalledKernelHandles {
    exact_keys: Vec<(EgressKey, Option<EgressRule>)>,
    lpm_v4_keys: Vec<(LpmV4KeySpec, Option<LpmRule>)>,
    lpm_v6_keys: Vec<(LpmV6KeySpec, Option<LpmRule>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentApplySummary {
    pub egress_armed: bool,
    pub xdp_armed: bool,
    pub lifeline_entries: usize,
    pub auto_lift_at_unix: Option<i64>,
}

/// Manages host network containment state, disk persistence, and exact
/// rollback of containment-only kernel map mutations.
#[derive(Debug, Default)]
pub struct ContainmentController {
    state_path: Option<PathBuf>,
    state: Option<ContainmentState>,
    handles: InstalledKernelHandles,
    /// RASA-046 + MH-07: Monotonic in-process deadline on `CLOCK_BOOTTIME`
    /// nanoseconds. `CLOCK_BOOTTIME` includes suspend time and is unaffected by
    /// wall-clock/NTP jumps, so a paused or suspended host still auto-lifts on
    /// schedule instead of stretching the interval indefinitely.
    auto_lift_deadline: Option<u64>,
    /// RC7-118: Fail-closed flag set when persisted containment state on disk
    /// is corrupt/unreadable so callers refuse silent lift or posture downgrade.
    pub degraded_reason: Option<String>,
}

impl ContainmentController {
    pub fn with_state_dir(state_dir: Option<&Path>) -> Self {
        let state_path = state_dir.map(|d| d.join(CLOUD_CONTAINMENT_FILE));
        let mut ctrl = Self {
            state_path,
            state: None,
            handles: InstalledKernelHandles::default(),
            auto_lift_deadline: None,
            degraded_reason: None,
        };
        ctrl.load_from_disk();
        ctrl
    }

    pub fn is_contained(&self) -> bool {
        self.degraded_reason.is_some() || self.state.as_ref().is_some_and(|s| s.contained)
    }

    /// RC7-256: Compute remaining auto-lift seconds from the monotonic
    /// deadline when present, falling back to `auto_lift_at_unix` only after restart.
    pub fn remaining_auto_lift_secs(&self, now_unix: i64) -> u64 {
        if let Some(deadline) = self.auto_lift_deadline {
            if let Some(now) = crate::events::clock_ns(libc::CLOCK_BOOTTIME) {
                return remaining_secs_from_deadline(now, deadline);
            }
        }
        self.state
            .as_ref()
            .and_then(|s| s.auto_lift_at_unix)
            .map(|exp| exp.saturating_sub(now_unix).max(0) as u64)
            .unwrap_or(0)
    }

    pub fn active_state(&self) -> Option<&ContainmentState> {
        self.state.as_ref().filter(|s| s.contained)
    }

    pub fn status_summary(&self) -> String {
        if let Some(ref reason) = self.degraded_reason {
            return format!("degraded_contained(reason={reason})");
        }
        match &self.state {
            Some(st) if st.contained => {
                let ttl_part = match st.auto_lift_at_unix {
                    Some(exp) => format!("auto_lift_at={exp}"),
                    None => "auto_lift=manual".to_string(),
                };
                format!("contained(reason={}, {ttl_part})", st.reason)
            }
            _ => "normal".to_string(),
        }
    }

    pub fn load_from_disk(&mut self) {
        let Some(ref path) = self.state_path else {
            return;
        };
        match read_state_file_strict(path, DEFAULT_STATE_FILE_MAX_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<ContainmentState>(&bytes) {
                Ok(st) if st.contained => {
                    self.state = Some(st);
                    self.degraded_reason = None;
                }
                Ok(_) => {
                    self.state = None;
                    self.degraded_reason = None;
                }
                Err(e) => {
                    let msg = format!(
                        "containment: corrupt {} ({e}); failing closed into emergency containment",
                        path.display()
                    );
                    log::error!("{msg}");
                    self.state = Some(ContainmentState {
                        contained: true,
                        command_id: "corrupt_state_fail_closed".to_string(),
                        reason: "corrupt_state_fail_closed".to_string(),
                        engaged_at_unix: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0),
                        auto_lift_at_unix: None,
                        lifeline_cidrs: Vec::new(),
                        prev_egress_arm: None,
                        prev_egress_pkt_arm: None,
                        prev_xdp_mode: None,
                        prev_xdp_synproxy_arm: None,
                    });
                    self.degraded_reason = Some(msg);
                    write_degraded_lock_next_to(path);
                }
            },
            Err(StateLoadError::NotFoundFirstRun) => {
                self.state = None;
                self.degraded_reason = None;
            }
            Err(e) => {
                let msg = format!(
                    "containment: failed reading {} ({e}); failing closed into emergency containment",
                    path.display()
                );
                log::error!("{msg}");
                self.state = Some(ContainmentState {
                    contained: true,
                    command_id: "unreadable_state_fail_closed".to_string(),
                    reason: "unreadable_state_fail_closed".to_string(),
                    engaged_at_unix: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    auto_lift_at_unix: None,
                    lifeline_cidrs: Vec::new(),
                    prev_egress_arm: None,
                    prev_egress_pkt_arm: None,
                    prev_xdp_mode: None,
                    prev_xdp_synproxy_arm: None,
                });
                self.degraded_reason = Some(msg);
                write_degraded_lock_next_to(path);
            }
        }
    }

    fn persist_state(&self) -> Result<()> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        match &self.state {
            Some(st) if st.contained => {
                ensure_secure_parent_dir(path, TrustPolicy::spool())?;
                let bytes = serde_json::to_vec(st)?;
                atomic_write_0600_nofollow_strict(path, &bytes)
                    .map_err(|e| anyhow::anyhow!("persisting {}: {e}", path.display()))?;
            }
            _ => {
                // RC7-118: Remove containment file via validated parent dirfd + parent fsync.
                remove_file_strict(path, TrustPolicy::spool())?;
            }
        }
        Ok(())
    }

    /// Engage host-wide network containment across kernel maps (`egress` + `xdp`),
    /// preserving any previous gate state for clean restoration on `lift`.
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    pub fn engage_on_maps(
        &mut self,
        egress_pol: Option<&mut dyn EgressPolicyMap>,
        lpm_v4: Option<&mut dyn EgressLpmV4Map>,
        lpm_v6: Option<&mut dyn EgressLpmV6Map>,
        lifeline: &ContainmentLifeline,
        command_id: &str,
        reason: &str,
        now_unix: i64,
        mono_now_ns: u64,
        auto_lift_secs: u64,
        prev_gates: (Option<bool>, Option<bool>, Option<u32>),
    ) -> Result<usize> {
        self.engage_on_maps_inner(
            egress_pol,
            lpm_v4,
            lpm_v6,
            lifeline,
            command_id,
            reason,
            now_unix,
            mono_now_ns,
            auto_lift_secs,
            prev_gates,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn engage_on_maps_inner(
        &mut self,
        mut egress_pol: Option<&mut dyn EgressPolicyMap>,
        mut lpm_v4: Option<&mut dyn EgressLpmV4Map>,
        mut lpm_v6: Option<&mut dyn EgressLpmV6Map>,
        lifeline: &ContainmentLifeline,
        command_id: &str,
        reason: &str,
        now_unix: i64,
        mono_now_ns: u64,
        auto_lift_secs: u64,
        prev_gates: (Option<bool>, Option<bool>, Option<u32>),
        persist: bool,
    ) -> Result<usize> {
        let exp_mono = if auto_lift_secs > 0 {
            mono_now_ns.saturating_add(auto_lift_secs.saturating_mul(1_000_000_000))
        } else {
            0
        };
        let mut lifeline_count = 0usize;

        // R22-T1-01: Snapshot live maps BEFORE mutating or restoring prior handles so
        // any map read failure during SIGHUP rehydration never strips active containment.
        let mut exact_keys = Vec::new();
        let mut v4_keys = Vec::new();
        let mut v6_keys = Vec::new();

        if let (Some(pol), Some(m4), Some(m6)) = (
            egress_pol.as_deref_mut(),
            lpm_v4.as_deref_mut(),
            lpm_v6.as_deref_mut(),
        ) {
            // Probe readability before touching any live handle.
            let _ = pol.entries()?;
            let _ = m4.entries()?;
            let _ = m6.entries()?;
            // R37-T1-04: Do not tear down existing containment rules before installing
            // replacement rules on re-engagement; preserve pre-containment originals so
            // replacement happens atomically with zero open window.
            let mut existing_exact = pol.entries()?;
            let mut existing_v4 = m4.entries()?;
            let mut existing_v6 = m6.entries()?;
            for (k, orig) in &self.handles.exact_keys {
                match orig {
                    Some(r) => {
                        existing_exact.insert(*k, *r);
                    }
                    None => {
                        existing_exact.remove(k);
                    }
                }
            }
            for (k, orig) in &self.handles.lpm_v4_keys {
                match orig {
                    Some(r) => {
                        existing_v4.insert(*k, *r);
                    }
                    None => {
                        existing_v4.remove(k);
                    }
                }
            }
            for (k, orig) in &self.handles.lpm_v6_keys {
                match orig {
                    Some(r) => {
                        existing_v6.insert(*k, *r);
                    }
                    None => {
                        existing_v6.remove(k);
                    }
                }
            }

            let rollback = |pol_m: &mut dyn EgressPolicyMap,
                            m4_m: &mut dyn EgressLpmV4Map,
                            m6_m: &mut dyn EgressLpmV6Map,
                            ek: &[(EgressKey, Option<EgressRule>)],
                            k4: &[(LpmV4KeySpec, Option<LpmRule>)],
                            k6: &[(LpmV6KeySpec, Option<LpmRule>)]| {
                for (k, prev) in ek.iter().rev() {
                    match prev {
                        Some(r) => {
                            let _ = pol_m.insert(k, r);
                        }
                        None => {
                            let _ = pol_m.remove(k);
                        }
                    }
                }
                for (k, prev) in k4.iter().rev() {
                    match prev {
                        Some(r) => {
                            let _ = m4_m.insert(k, r);
                        }
                        None => {
                            let _ = m4_m.remove(k);
                        }
                    }
                }
                for (k, prev) in k6.iter().rev() {
                    match prev {
                        Some(r) => {
                            let _ = m6_m.insert(k, r);
                        }
                        None => {
                            let _ = m6_m.remove(k);
                        }
                    }
                }
            };

            let allow_exact = EgressRule {
                deny: 0,
                generation: u32::MAX,
            };
            let allow_lpm = |port_be: u16, proto: u8| LpmRule {
                deny: 0,
                generation: u32::MAX,
                expires_ns: exp_mono,
                port: port_be,
                proto,
                pkt_enforce: 0,
                _pad: 0,
            };

            // 1. Seed mandatory loopback allow rules (`127.0.0.0/8`, `::1/128`).
            for cidr in ["127.0.0.0/8", "::1/128"] {
                if let Err(e) = insert_lpm_cidr(
                    cidr,
                    allow_lpm(0, 0),
                    m4,
                    m6,
                    &existing_v4,
                    &existing_v6,
                    &mut v4_keys,
                    &mut v6_keys,
                ) {
                    rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                    return Err(e);
                }
                lifeline_count += 1;
            }

            // 2. Seed WardenCloud endpoint `(ip, port)` TCP lifeline allows.
            // 2. Seed WardenCloud endpoint exact (ip, TCP, port) allows (`egress_policy`
            //    exact table is checked before LPM, so no `/32` LPM entry is needed —
            //    RASA-098: avoids clobbering/shadowing LPM DENY rules on shared IPs).
            for &(raw_ip, port) in &lifeline.cloud_endpoints {
                let ip = canonicalize_ip(raw_ip);
                let ek = build_exact_key(ip, libc::IPPROTO_TCP as u32, port);
                if let Err(e) = insert_exact(pol, ek, allow_exact, &existing_exact, &mut exact_keys)
                {
                    rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                    return Err(e);
                }
                lifeline_count += 1;
            }

            // 3. Seed DNS resolver port-53 exact (ip, UDP|TCP, 53) allows (RASA-098).
            for &raw_ip in &lifeline.dns_servers {
                let ip = canonicalize_ip(raw_ip);
                for proto in [libc::IPPROTO_UDP as u32, libc::IPPROTO_TCP as u32] {
                    let ek = build_exact_key(ip, proto, 53);
                    if let Err(e) =
                        insert_exact(pol, ek, allow_exact, &existing_exact, &mut exact_keys)
                    {
                        rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                        return Err(e);
                    }
                }
                lifeline_count += 1;
            }

            // 4. Seed optional operator lifeline CIDRs (rejecting split /1../7 v4, /1../31 v6, and broad v4-mapped v6).
            if lifeline.extra_cidrs.len() > MAX_LIFELINE_EXTRA_CIDRS {
                rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                bail!(
                    "refusing containment lifeline with {} extra CIDRs (max {MAX_LIFELINE_EXTRA_CIDRS})",
                    lifeline.extra_cidrs.len()
                );
            }
            for raw_cidr in &lifeline.extra_cidrs {
                if let Err(e) = validate_lifeline_cidr(raw_cidr) {
                    rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                    return Err(e);
                }
                if let Err(e) = insert_lpm_cidr(
                    raw_cidr,
                    allow_lpm(0, 0),
                    m4,
                    m6,
                    &existing_v4,
                    &existing_v6,
                    &mut v4_keys,
                    &mut v6_keys,
                ) {
                    rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                    return Err(e);
                }
                lifeline_count += 1;
            }

            // 5. Install catch-all DENY (`0.0.0.0/0` & `::/0`, `pkt_enforce = 1`) LAST so
            // lifeline rules are already in place before packets can drop.
            let deny_all = LpmRule {
                deny: 1,
                generation: u32::MAX,
                expires_ns: exp_mono,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            };
            for catch_all in ["0.0.0.0/0", "::/0"] {
                if let Err(e) = insert_lpm_cidr(
                    catch_all,
                    deny_all,
                    m4,
                    m6,
                    &existing_v4,
                    &existing_v6,
                    &mut v4_keys,
                    &mut v6_keys,
                ) {
                    rollback(pol, m4, m6, &exact_keys, &v4_keys, &v6_keys);
                    return Err(e);
                }
            }
        }

        // R37-T1-04: Prune only stale handles from the previous engagement that are
        // not part of the newly installed containment rule set.
        if let (Some(pol), Some(m4), Some(m6)) = (
            egress_pol.as_deref_mut(),
            lpm_v4.as_deref_mut(),
            lpm_v6.as_deref_mut(),
        ) {
            let new_exact: std::collections::BTreeSet<EgressKey> =
                exact_keys.iter().map(|(k, _)| *k).collect();
            let new_v4: std::collections::BTreeSet<LpmV4KeySpec> =
                v4_keys.iter().map(|(k, _)| *k).collect();
            let new_v6: std::collections::BTreeSet<LpmV6KeySpec> =
                v6_keys.iter().map(|(k, _)| *k).collect();
            // R39-T1-04: Log errors during stale containment handle pruning instead of discarding them.
            for (k, orig) in self.handles.exact_keys.iter().rev() {
                if !new_exact.contains(k) {
                    let res = match orig {
                        Some(r) => pol.insert(k, r),
                        None => pol.remove(k),
                    };
                    if let Err(e) = res {
                        log::warn!("containment: re-engage stale exact-key prune failed: {e}");
                    }
                }
            }
            for (k, orig) in self.handles.lpm_v4_keys.iter().rev() {
                if !new_v4.contains(k) {
                    let res = match orig {
                        Some(r) => m4.insert(k, r),
                        None => m4.remove(k),
                    };
                    if let Err(e) = res {
                        log::warn!("containment: re-engage stale LPMv4 prune failed: {e}");
                    }
                }
            }
            for (k, orig) in self.handles.lpm_v6_keys.iter().rev() {
                if !new_v6.contains(k) {
                    let res = match orig {
                        Some(r) => m6.insert(k, r),
                        None => m6.remove(k),
                    };
                    if let Err(e) = res {
                        log::warn!("containment: re-engage stale LPMv6 prune failed: {e}");
                    }
                }
            }
        }
        let prev_handles = std::mem::replace(
            &mut self.handles,
            InstalledKernelHandles {
                exact_keys: exact_keys.clone(),
                lpm_v4_keys: v4_keys.clone(),
                lpm_v6_keys: v6_keys.clone(),
            },
        );
        let auto_lift_at_unix = if auto_lift_secs > 0 {
            Some(now_unix.saturating_add(auto_lift_secs as i64))
        } else {
            None
        };
        let prev_state = self.state.replace(ContainmentState {
            contained: true,
            command_id: command_id.to_string(),
            reason: reason.to_string(),
            engaged_at_unix: now_unix,
            auto_lift_at_unix,
            lifeline_cidrs: lifeline.extra_cidrs.clone(),
            prev_egress_arm: prev_gates.0,
            prev_egress_pkt_arm: prev_gates.1,
            prev_xdp_mode: prev_gates.2,
            prev_xdp_synproxy_arm: None,
        });
        if persist {
            if let Err(e) = self.persist_state() {
                if let (Some(pol), Some(m4), Some(m6)) = (egress_pol, lpm_v4, lpm_v6) {
                    self.restore_handles(pol, m4, m6);
                }
                self.handles = prev_handles;
                self.state = prev_state;
                let _ = self.persist_state();
                return Err(e);
            }
        }
        self.auto_lift_deadline = if auto_lift_secs > 0 {
            crate::events::clock_ns(libc::CLOCK_BOOTTIME)
                .map(|now| deadline_from_now(now, auto_lift_secs))
        } else {
            None
        };
        Ok(lifeline_count)
    }

    fn restore_handles(
        &mut self,
        pol: &mut dyn EgressPolicyMap,
        m4: &mut dyn EgressLpmV4Map,
        m6: &mut dyn EgressLpmV6Map,
    ) -> Vec<String> {
        // R40-T1-01: Retain failed handle restorations for retry and report all
        // BPF map errors to the caller instead of silently draining them.
        let mut errs = Vec::new();
        let mut failed_exact = Vec::new();
        for (k, prev) in self.handles.exact_keys.drain(..).rev() {
            let res = match &prev {
                Some(r) => pol.insert(&k, r),
                None => pol.remove(&k),
            };
            if let Err(e) = res {
                errs.push(format!("restore exact egress key {k:?}: {e}"));
                failed_exact.push((k, prev));
            }
        }
        failed_exact.reverse();
        self.handles.exact_keys = failed_exact;

        let mut failed_v4 = Vec::new();
        for (k, prev) in self.handles.lpm_v4_keys.drain(..).rev() {
            let res = match &prev {
                Some(r) => m4.insert(&k, r),
                None => m4.remove(&k),
            };
            if let Err(e) = res {
                errs.push(format!("restore lpm_v4 key {k:?}: {e}"));
                failed_v4.push((k, prev));
            }
        }
        failed_v4.reverse();
        self.handles.lpm_v4_keys = failed_v4;

        let mut failed_v6 = Vec::new();
        for (k, prev) in self.handles.lpm_v6_keys.drain(..).rev() {
            let res = match &prev {
                Some(r) => m6.insert(&k, r),
                None => m6.remove(&k),
            };
            if let Err(e) = res {
                errs.push(format!("restore lpm_v6 key {k:?}: {e}"));
                failed_v6.push((k, prev));
            }
        }
        failed_v6.reverse();
        self.handles.lpm_v6_keys = failed_v6;

        errs
    }

    pub fn lift_on_maps(
        &mut self,
        egress_pol: Option<&mut dyn EgressPolicyMap>,
        lpm_v4: Option<&mut dyn EgressLpmV4Map>,
        lpm_v6: Option<&mut dyn EgressLpmV6Map>,
    ) -> Option<ContainmentState> {
        let (prev, _) = self.lift_on_maps_checked(egress_pol, lpm_v4, lpm_v6);
        prev
    }

    fn lift_on_maps_checked(
        &mut self,
        egress_pol: Option<&mut dyn EgressPolicyMap>,
        lpm_v4: Option<&mut dyn EgressLpmV4Map>,
        lpm_v6: Option<&mut dyn EgressLpmV6Map>,
    ) -> (Option<ContainmentState>, Result<()>) {
        self.auto_lift_deadline = None;
        if let (Some(pol), Some(m4), Some(m6)) = (egress_pol, lpm_v4, lpm_v6) {
            self.restore_handles(pol, m4, m6);
            // Defensive cleanup of catch-all /0 keys even after agent restart where
            // in-memory handle list was empty.
            let k4_zero = LpmV4KeySpec {
                prefix_len: 64,
                data: LpmV4Data {
                    cgroup_be: [0u8; 8],
                    addr: [0u8; 4],
                },
            };
            let k6_zero = LpmV6KeySpec {
                prefix_len: 64,
                data: LpmV6Data {
                    cgroup_be: [0u8; 8],
                    addr: [0u8; 16],
                },
            };
            let _ = m4.remove(&k4_zero);
            let _ = m6.remove(&k6_zero);
        } else {
            self.handles = InstalledKernelHandles::default();
        }
        let prev = self.state.take();
        let res = self.persist_state();
        (prev, res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn engage_loaded(
        &mut self,
        loaded: &mut Loaded,
        lifeline: &ContainmentLifeline,
        command_id: &str,
        reason: &str,
        now_unix: i64,
        mono_now_ns: u64,
        auto_lift_secs: u64,
    ) -> Result<ContainmentApplySummary> {
        self.engage_loaded_inner(
            loaded,
            lifeline,
            command_id,
            reason,
            now_unix,
            mono_now_ns,
            auto_lift_secs,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn engage_loaded_inner(
        &mut self,
        loaded: &mut Loaded,
        lifeline: &ContainmentLifeline,
        command_id: &str,
        reason: &str,
        now_unix: i64,
        mono_now_ns: u64,
        auto_lift_secs: u64,
        is_rehydrate: bool,
    ) -> Result<ContainmentApplySummary> {
        let has_egress = loaded.egress_containment_usable();
        let has_xdp = loaded.xdp_effective();
        if !has_egress && !has_xdp {
            bail!("containment refused: zero usable kernel network hooks attached (neither active cgroup egress nor XDP)");
        }

        // R45-T2-01: Pre-validate XDP allow sets / extra_cidrs BEFORE mutating any
        // kernel maps, gates, or persisted state.
        let prevalidated_xdp = if has_xdp {
            Some(build_xdp_allow_sets(lifeline)?)
        } else {
            None
        };
        // R45-T2-01: Any re-engagement while containment is already active must
        // preserve active containment on failure rather than tearing it down.
        let preserve_existing = is_rehydrate || self.is_contained();

        let prev_state_snapshot = self.state.clone();
        let prev_deadline_snapshot = self.auto_lift_deadline;

        let prev_egress_arm = if has_egress {
            Some(loaded.egress_armed().unwrap_or(false))
        } else {
            None
        };
        let prev_egress_pkt_arm = if has_egress {
            Some(loaded.egress_pkt_armed().unwrap_or(false))
        } else {
            None
        };
        let prev_xdp_mode = if has_xdp {
            Some(loaded.xdp_mode().unwrap_or(XdpMode::Disabled).as_u32())
        } else {
            None
        };
        let prev_xdp_synproxy_arm = if has_xdp {
            Some(loaded.xdp_synproxy_armed().unwrap_or(false))
        } else {
            None
        };

        let exp_mono = if auto_lift_secs > 0 {
            mono_now_ns.saturating_add(auto_lift_secs.saturating_mul(1_000_000_000))
        } else {
            0
        };

        // Preserve any prior state on re-engagement so `lift_containment` always
        // restores the ORIGINAL pre-containment gates.
        let preserved_gates = match self.state.as_ref().filter(|s| s.contained) {
            Some(prev) => (
                prev.prev_egress_arm.or(prev_egress_arm),
                prev.prev_egress_pkt_arm.or(prev_egress_pkt_arm),
                prev.prev_xdp_mode.or(prev_xdp_mode),
            ),
            None => (prev_egress_arm, prev_egress_pkt_arm, prev_xdp_mode),
        };
        let preserved_synproxy = self
            .state
            .as_ref()
            .filter(|s| s.contained)
            .and_then(|s| s.prev_xdp_synproxy_arm)
            .or(prev_xdp_synproxy_arm);

        // R19-T2-02: During rehydration of already-active containment, NEVER tear down
        // active containment or remove `cloud_containment.json` on failure; preserve
        // fail-closed state and record `degraded_reason` instead.
        macro_rules! rollback_or_preserve {
            ($stage:expr, $err:expr) => {{
                if preserve_existing {
                    self.state = prev_state_snapshot;
                    self.auto_lift_deadline = prev_deadline_snapshot;
                    self.degraded_reason = Some(format!(
                        "containment update/rehydration failed during {}: {}",
                        $stage, $err
                    ));
                    log::error!(
                        "containment: endpoint:self_degraded: containment update failed during {} ({}); preserving active containment state",
                        $stage, $err
                    );
                    return Err($err);
                } else {
                    let disarm_res = loaded.set_containment_arm(false);
                    let lifted = self.lift_loaded(loaded, false);
                    if let Err(de) = disarm_res {
                        log::error!(
                            "containment: rollback set_containment_arm(false) FAILED after {} error ({}): {}",
                            $stage, $err, de
                        );
                        return Err($err.context(format!(
                            "containment rollback set_containment_arm(false) failed: {de}"
                        )));
                    }
                    if !lifted {
                        log::error!(
                            "containment: rollback lift_loaded FAILED after {} error: {}",
                            $stage, $err
                        );
                        return Err($err.context("containment rollback lift_loaded failed"));
                    }
                    return Err($err);
                }
            }};
        }

        // RASA-004 + RC7-REG-04: Install egress & XDP containment maps, arm
        // `CFG_CONTAINMENT_ARM = 1` on BOTH egress and XDP-only hosts, and roll back cleanly on failure.
        let lifeline_entries = if has_egress {
            let (pol, m4, m6) = loaded.egress_policy_and_lpm_ungated();
            let count = match self.engage_on_maps_inner(
                Some(pol),
                Some(m4),
                Some(m6),
                lifeline,
                command_id,
                reason,
                now_unix,
                mono_now_ns,
                auto_lift_secs,
                preserved_gates,
                false,
            ) {
                Ok(c) => c,
                Err(e) => {
                    rollback_or_preserve!("egress map sync", e);
                }
            };
            if let Err(e) = loaded
                .set_egress_arm(true)
                .and_then(|()| loaded.set_egress_pkt_arm(true))
                .and_then(|()| loaded.set_containment_arm(true))
            {
                rollback_or_preserve!("egress arm", e);
            }
            count
        } else {
            let count = self.engage_on_maps_inner(
                None,
                None,
                None,
                lifeline,
                command_id,
                reason,
                now_unix,
                mono_now_ns,
                auto_lift_secs,
                preserved_gates,
                false,
            )?;
            if let Err(e) = loaded.set_containment_arm(true) {
                rollback_or_preserve!("containment arm", e);
            }
            count
        };
        if let Some(ref mut st) = self.state {
            st.prev_xdp_synproxy_arm = preserved_synproxy;
            if let Err(e) = self.persist_state() {
                rollback_or_preserve!("state persist", e);
            }
        }
        // RC7-118: Only clear `degraded_reason` when an explicit operator command
        // engages containment; preserve degraded status during fail-closed boot
        // recovery from a corrupt or unreadable containment state file.
        let is_boot_failsafe = matches!(
            self.state.as_ref().map(|s| s.command_id.as_str()),
            Some("corrupt_state_fail_closed" | "unreadable_state_fail_closed")
        );
        if !is_boot_failsafe {
            self.degraded_reason = None;
        }

        if let Some((xv4, xv6)) = prevalidated_xdp {
            let xdp_res = (|| -> Result<()> {
                loaded.xdp_set_containment_allow(xv4, xv6)?;
                loaded.xdp_engage_containment(exp_mono)?;
                loaded.set_xdp_synproxy_arm(false)?;
                loaded.set_xdp_mode(XdpMode::Armed)?;
                Ok(())
            })();
            if let Err(e) = xdp_res {
                rollback_or_preserve!("XDP engage", e);
            }
        }

        Ok(ContainmentApplySummary {
            egress_armed: has_egress,
            xdp_armed: has_xdp,
            lifeline_entries,
            auto_lift_at_unix: self.state.as_ref().and_then(|s| s.auto_lift_at_unix),
        })
    }

    /// RC7-256 + R19-T2-02: Re-apply containment maps after SIGHUP without resetting
    /// `engaged_at_unix`, `auto_lift_at_unix`, or the monotonic `auto_lift_deadline`,
    /// and without tearing down active containment if rehydration fails.
    pub fn rehydrate_loaded(
        &mut self,
        loaded: &mut Loaded,
        lifeline: &ContainmentLifeline,
        now_unix: i64,
        mono_now_ns: u64,
    ) -> Result<ContainmentApplySummary> {
        let Some(orig) = self.active_state().cloned() else {
            bail!("containment is not active");
        };
        let orig_deadline = self.auto_lift_deadline;
        let rem_secs = self.remaining_auto_lift_secs(now_unix);
        let summary = self.engage_loaded_inner(
            loaded,
            lifeline,
            &orig.command_id,
            &orig.reason,
            now_unix,
            mono_now_ns,
            rem_secs,
            true,
        )?;
        if let Some(ref mut st) = self.state {
            let needs_persist = st.engaged_at_unix != orig.engaged_at_unix
                || st.auto_lift_at_unix != orig.auto_lift_at_unix;
            st.engaged_at_unix = orig.engaged_at_unix;
            st.auto_lift_at_unix = orig.auto_lift_at_unix;
            if needs_persist {
                let _ = self.persist_state();
            }
        }
        if orig_deadline.is_some() {
            self.auto_lift_deadline = orig_deadline;
        }
        Ok(summary)
    }

    pub fn lift_loaded(&mut self, loaded: &mut Loaded, force_disarm: bool) -> bool {
        self.lift_loaded_checked(loaded, force_disarm)
            .unwrap_or(false)
    }

    /// R19-T2-03: Checked containment lift that propagates both kernel disarm
    /// failures and persisted-state removal failures to the caller so cloud
    /// commands never report `ok = true` on a partial or failed lift.
    pub fn lift_loaded_checked(&mut self, loaded: &mut Loaded, force_disarm: bool) -> Result<bool> {
        let had = self.is_contained();
        if let Err(e) = loaded.set_containment_arm(false) {
            // MH-01: keep the containment state, lifeline and catch-all maps
            // intact if the arm gate could not be cleared. Removing the
            // lifelines while enforcement stays armed would lock the host out
            // of its own management and cloud paths; the next tick or lift can
            // retry once the gate write succeeds.
            log::error!(
                "containment: endpoint:self_degraded: clearing CFG_CONTAINMENT_ARM during lift failed ({e}); retaining lifeline and containment maps"
            );
            return Err(e.context("clearing CFG_CONTAINMENT_ARM during containment lift failed"));
        }
        self.degraded_reason = None;
        // NEW-1: Always clean up BPF containment maps (`u32::MAX` lifelines and `/0`
        // deny rules) and restore egress arming state even if `cgroup_orphaned` flipped
        // true while contained.
        // R37-T1-05: Keep `self.state` intact until all post-map kernel restoration
        // calls succeed so a partial lift never clears containment state prematurely.
        let prev = self.state.clone();
        let prev_deadline = self.auto_lift_deadline;
        // R22-T1-03 / R40-T1-01: Track kernel teardown errors including failed
        // handle restorations so partial lifts stay degraded and retryable.
        let mut kernel_errs: Vec<String> = Vec::new();
        {
            let (pol, m4, m6) = loaded.egress_policy_and_lpm_ungated();
            let handle_errs = self.restore_handles(pol, m4, m6);
            for he in handle_errs {
                log::error!("containment: endpoint:self_degraded: {he}");
                kernel_errs.push(he);
            }
        }

        let removed_xdp_shun = loaded.xdp_clear_containment();
        log::debug!("containment: cleared {removed_xdp_shun} XDP containment shun entries");
        if let Err(e) = loaded.xdp_clear_containment_allow() {
            log::error!(
                "containment: endpoint:self_degraded: clearing XDP containment lifeline allowlist failed ({e})"
            );
            kernel_errs.push(format!("xdp_clear_containment_allow: {e}"));
        }

        if let Some(st) = prev {
            let restore_egress = loaded.egress_runtime().enabled && !force_disarm;
            let arm = if restore_egress {
                st.prev_egress_arm.unwrap_or(false)
            } else {
                false
            };
            let pkt = if restore_egress {
                st.prev_egress_pkt_arm.unwrap_or(false)
            } else {
                false
            };
            if let Err(e) = loaded.set_egress_arm(arm) {
                kernel_errs.push(format!("set_egress_arm({arm}): {e}"));
            }
            if let Err(e) = loaded.set_egress_pkt_arm(pkt) {
                kernel_errs.push(format!("set_egress_pkt_arm({pkt}): {e}"));
            }
            if loaded.xdp_effective() {
                let xmode = if force_disarm {
                    XdpMode::Disabled
                } else {
                    XdpMode::from_u32(st.prev_xdp_mode.unwrap_or(0))
                };
                let prev_synproxy = if force_disarm || xmode != XdpMode::Armed {
                    false
                } else {
                    st.prev_xdp_synproxy_arm.unwrap_or(false)
                };
                if let Err(e) = loaded.set_xdp_synproxy_arm(prev_synproxy) {
                    kernel_errs.push(format!("set_xdp_synproxy_arm({prev_synproxy}): {e}"));
                }
                if let Err(e) = loaded.set_xdp_mode(xmode) {
                    kernel_errs.push(format!("set_xdp_mode({xmode:?}): {e}"));
                }
            }
        }
        if !kernel_errs.is_empty() {
            let err_summary = kernel_errs.join("; ");
            self.auto_lift_deadline = prev_deadline;
            // R39-T1-04: Surface partial-lift degraded state so health checks distinguish
            // a partial lift awaiting retry from normal active containment.
            self.degraded_reason = Some(format!("partial_lift: {err_summary}"));
            anyhow::bail!("containment lift encountered kernel restoration errors: {err_summary}");
        }
        self.state = None;
        self.auto_lift_deadline = None;
        self.persist_state()
            .context("removing persisted containment state failed")?;
        Ok(had)
    }

    pub fn reconcile_auto_lift(&mut self, loaded: &mut Loaded, now_unix: i64) -> bool {
        let expired = self.state.as_ref().is_some_and(|s| {
            if !s.contained {
                return false;
            }
            match self.auto_lift_deadline {
                Some(deadline) => match crate::events::clock_ns(libc::CLOCK_BOOTTIME) {
                    Some(now) => now >= deadline,
                    None => s.auto_lift_at_unix.is_some_and(|exp| now_unix >= exp),
                },
                None => s.auto_lift_at_unix.is_some_and(|exp| now_unix >= exp),
            }
        });
        if expired {
            self.lift_loaded(loaded, false)
        } else {
            false
        }
    }
}

fn deadline_from_now(now_ns: u64, secs: u64) -> u64 {
    now_ns.saturating_add(secs.saturating_mul(1_000_000_000))
}

fn remaining_secs_from_deadline(now_ns: u64, deadline_ns: u64) -> u64 {
    if deadline_ns <= now_ns {
        return 0;
    }
    deadline_ns
        .saturating_sub(now_ns)
        .div_euclid(1_000_000_000)
        .max(1)
}

fn build_exact_key(ip: IpAddr, protocol: u32, port: u16) -> EgressKey {
    let mut addr = [0u8; 16];
    let family = match ip {
        IpAddr::V4(v4) => {
            addr[..4].copy_from_slice(&v4.octets());
            libc::AF_INET as u32
        }
        IpAddr::V6(v6) => {
            addr.copy_from_slice(&v6.octets());
            libc::AF_INET6 as u32
        }
    };
    EgressKey {
        family,
        protocol,
        addr,
        port: port.to_be(),
        _pad: 0,
    }
}

fn insert_exact(
    pol: &mut dyn EgressPolicyMap,
    key: EgressKey,
    rule: EgressRule,
    existing: &std::collections::BTreeMap<EgressKey, EgressRule>,
    recorded: &mut Vec<(EgressKey, Option<EgressRule>)>,
) -> Result<()> {
    let prev = existing.get(&key).copied();
    pol.insert(&key, &rule)?;
    recorded.push((key, prev));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_lpm_cidr(
    cidr: &str,
    rule: LpmRule,
    m4: &mut dyn EgressLpmV4Map,
    m6: &mut dyn EgressLpmV6Map,
    ex4: &std::collections::BTreeMap<LpmV4KeySpec, LpmRule>,
    ex6: &std::collections::BTreeMap<LpmV6KeySpec, LpmRule>,
    rec4: &mut Vec<(LpmV4KeySpec, Option<LpmRule>)>,
    rec6: &mut Vec<(LpmV6KeySpec, Option<LpmRule>)>,
) -> Result<()> {
    match compile_cidr_key(cidr, 0)? {
        CompiledLpmKey::V4(k4) => {
            let prev = ex4.get(&k4).copied();
            m4.insert(&k4, &rule)?;
            rec4.push((k4, prev));
        }
        CompiledLpmKey::V6(k6) => {
            let prev = ex6.get(&k6).copied();
            m6.insert(&k6, &rule)?;
            rec6.push((k6, prev));
        }
    }
    Ok(())
}

type XdpAllowPrefixSets = (HashSet<([u8; 4], u32)>, HashSet<([u8; 16], u32)>);

const MAX_LIFELINE_EXTRA_CIDRS: usize = 16;

fn v6_overlaps_v4_mapped(octets: [u8; 16], prefix: u32) -> bool {
    const V4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    let check_bits = prefix.min(96) as usize;
    let full_bytes = check_bits / 8;
    let rem_bits = check_bits % 8;
    if octets[..full_bytes] != V4_MAPPED_PREFIX[..full_bytes] {
        return false;
    }
    if rem_bits > 0 && full_bytes < 12 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (octets[full_bytes] & mask) != (V4_MAPPED_PREFIX[full_bytes] & mask) {
            return false;
        }
    }
    true
}

fn validate_lifeline_cidr(raw: &str) -> Result<CidrNet> {
    let net = parse_cidr(raw)?;
    match net {
        CidrNet::V4(_, p) if p < 8 => {
            bail!(
                "refusing overly broad IPv4 containment lifeline CIDR {raw:?} (prefix /{p} < /8)"
            );
        }
        CidrNet::V6(octets, p) if p < 96 && v6_overlaps_v4_mapped(octets, p) => {
            bail!(
                "refusing IPv6 containment lifeline CIDR {raw:?} overlapping ::ffff:0:0/96 with prefix /{p} < /96"
            );
        }
        CidrNet::V6(_, p) if p < 32 => {
            bail!(
                "refusing overly broad IPv6 containment lifeline CIDR {raw:?} (prefix /{p} < /32)"
            );
        }
        other => Ok(other),
    }
}

/// Validate a containment lifeline CIDR against minimum prefix bounds.
#[allow(dead_code)]
pub fn validate_lifeline_cidr_policy(raw: &str) -> Result<()> {
    validate_lifeline_cidr(raw).map(|_| ())
}

fn build_xdp_allow_sets(lifeline: &ContainmentLifeline) -> Result<XdpAllowPrefixSets> {
    let mut v4 = HashSet::new();
    let mut v6 = HashSet::new();
    for &(ip, _) in &lifeline.cloud_endpoints {
        match canonicalize_ip(ip) {
            IpAddr::V4(a) => {
                v4.insert((a.octets(), 32));
            }
            IpAddr::V6(a) => {
                v6.insert((a.octets(), 128));
            }
        }
    }
    for &ip in &lifeline.dns_servers {
        match canonicalize_ip(ip) {
            IpAddr::V4(a) => {
                v4.insert((a.octets(), 32));
            }
            IpAddr::V6(a) => {
                v6.insert((a.octets(), 128));
            }
        }
    }
    if lifeline.extra_cidrs.len() > MAX_LIFELINE_EXTRA_CIDRS {
        bail!(
            "refusing containment lifeline with {} extra CIDRs (max {MAX_LIFELINE_EXTRA_CIDRS})",
            lifeline.extra_cidrs.len()
        );
    }
    for raw in &lifeline.extra_cidrs {
        match validate_lifeline_cidr(raw)? {
            CidrNet::V4(a, p) => {
                if p == 0 {
                    bail!("refusing 0.0.0.0/0 as containment lifeline allowlist");
                }
                v4.insert((a, p));
            }
            CidrNet::V6(a, p) => {
                if p == 0 {
                    bail!("refusing ::/0 as containment lifeline allowlist");
                }
                v6.insert((a, p));
            }
        }
    }
    Ok((v4, v6))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MockEgressPol {
        map: BTreeMap<EgressKey, EgressRule>,
    }
    impl EgressPolicyMap for MockEgressPol {
        fn entries(&self) -> Result<BTreeMap<EgressKey, EgressRule>> {
            Ok(self.map.clone())
        }
        fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> Result<()> {
            self.map.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &EgressKey) -> Result<()> {
            self.map.remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockLpmV4 {
        map: BTreeMap<LpmV4KeySpec, LpmRule>,
    }
    impl EgressLpmV4Map for MockLpmV4 {
        fn entries(&self) -> Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
            Ok(self.map.clone())
        }
        fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> Result<()> {
            self.map.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV4KeySpec) -> Result<()> {
            self.map.remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockLpmV6 {
        map: BTreeMap<LpmV6KeySpec, LpmRule>,
    }
    impl EgressLpmV6Map for MockLpmV6 {
        fn entries(&self) -> Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
            Ok(self.map.clone())
        }
        fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> Result<()> {
            self.map.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV6KeySpec) -> Result<()> {
            self.map.remove(key);
            Ok(())
        }
    }

    #[test]
    fn containment_engages_lifeline_and_catch_all_then_lifts_cleanly_without_clobbering_static() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "warden_contain_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut pol = MockEgressPol::default();
        let mut m4 = MockLpmV4::default();
        let mut m6 = MockLpmV6::default();

        // Pre-existing static rule must survive engage -> lift unchanged.
        let static_k = match compile_cidr_key("198.51.100.10/32", 0).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        let static_r = LpmRule {
            deny: 1,
            generation: 7,
            expires_ns: 0,
            port: 4444u16.to_be(),
            proto: 6,
            pkt_enforce: 1,
            _pad: 0,
        };
        m4.insert(&static_k, &static_r).unwrap();

        let lifeline = ContainmentLifeline {
            cloud_endpoints: vec![("203.0.113.50".parse().unwrap(), 8443)],
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            extra_cidrs: vec!["10.99.0.0/24".into()],
        };

        let mut ctrl = ContainmentController::with_state_dir(Some(&dir));
        let entries = ctrl
            .engage_on_maps(
                Some(&mut pol),
                Some(&mut m4),
                Some(&mut m6),
                &lifeline,
                "cmd-1",
                "active_c2_detected",
                1_700_000_000,
                5_000_000_000,
                600,
                (Some(false), Some(false), Some(1)),
            )
            .expect("engage containment");
        assert!(entries >= 5);
        assert!(ctrl.is_contained());

        // Catch-all 0.0.0.0/0 & ::/0 must exist with deny=1, pkt_enforce=1.
        let k4_zero = LpmV4KeySpec {
            prefix_len: 64,
            data: LpmV4Data {
                cgroup_be: [0u8; 8],
                addr: [0u8; 4],
            },
        };
        let catch4 = m4.map.get(&k4_zero).expect("0.0.0.0/0 rule present");
        assert_eq!(catch4.deny, 1);
        assert_eq!(catch4.pkt_enforce, 1);

        // Cloud IP exact allow rule exists.
        let cloud_exact = build_exact_key(
            "203.0.113.50".parse().unwrap(),
            libc::IPPROTO_TCP as u32,
            8443,
        );
        assert_eq!(pol.map.get(&cloud_exact).map(|r| r.deny), Some(0));

        // State persisted to 0600 JSON file and survives reload.
        let reloaded = ContainmentController::with_state_dir(Some(&dir));
        assert!(reloaded.is_contained());
        assert_eq!(
            reloaded.active_state().unwrap().reason,
            "active_c2_detected"
        );

        // Lift removes only containment keys and preserves static rule.
        let prev = ctrl
            .lift_on_maps(Some(&mut pol), Some(&mut m4), Some(&mut m6))
            .expect("previous state");
        assert_eq!(prev.prev_xdp_mode, Some(1));
        assert!(!ctrl.is_contained());
        assert!(pol.map.is_empty());
        assert_eq!(m4.map.len(), 1);
        assert_eq!(m4.map.get(&static_k), Some(&static_r));
        assert!(m6.map.is_empty());
        assert!(!dir.join(CLOUD_CONTAINMENT_FILE).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdp_allow_builder_rejects_zero_prefix_lifeline() {
        let bad = ContainmentLifeline {
            cloud_endpoints: vec![],
            dns_servers: vec![],
            extra_cidrs: vec!["0.0.0.0/0".into()],
        };
        assert!(build_xdp_allow_sets(&bad).is_err());
    }

    #[test]
    fn rasa_004_098_reengage_cleans_prior_handles_and_does_not_clobber_lpm_on_dns_ip() {
        let dir =
            std::env::temp_dir().join(format!("warden-rasa-004-098-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut pol = MockEgressPol::default();
        let mut m4 = MockLpmV4::default();
        let mut m6 = MockLpmV6::default();

        // Pre-existing non-53 quarantine/deny on resolver IP 1.1.1.1:4444 in LPM.
        let dns_lpm_k = LpmV4KeySpec {
            prefix_len: 96,
            data: LpmV4Data {
                cgroup_be: [0u8; 8],
                addr: [1, 1, 1, 1],
            },
        };
        let existing_dns_deny = LpmRule {
            deny: 1,
            generation: 5,
            expires_ns: 0,
            port: 4444u16.to_be(),
            proto: 6,
            pkt_enforce: 1,
            _pad: 0,
        };
        m4.insert(&dns_lpm_k, &existing_dns_deny).unwrap();

        let lifeline1 = ContainmentLifeline {
            cloud_endpoints: vec![("203.0.113.50".parse().unwrap(), 8443)],
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            extra_cidrs: vec!["10.10.0.0/24".into()],
        };
        let mut ctrl = ContainmentController::with_state_dir(Some(&dir));
        ctrl.engage_on_maps(
            Some(&mut pol),
            Some(&mut m4),
            Some(&mut m6),
            &lifeline1,
            "cmd-1",
            "reason-1",
            1_700_000_000,
            1_000_000_000,
            300,
            (Some(false), Some(false), Some(0)),
        )
        .unwrap();
        // RASA-098: exact allow exists for 1.1.1.1:53 while LPM DENY for 1.1.1.1:4444 stayed intact.
        assert_eq!(m4.map.get(&dns_lpm_k), Some(&existing_dns_deny));

        // RASA-004: re-engaging with a different extra_cidr must cleanly remove 10.10.0.0/24
        // and still preserve `existing_dns_deny` after final lift.
        let lifeline2 = ContainmentLifeline {
            cloud_endpoints: vec![("203.0.113.51".parse().unwrap(), 8443)],
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            extra_cidrs: vec!["10.20.0.0/24".into()],
        };
        ctrl.engage_on_maps(
            Some(&mut pol),
            Some(&mut m4),
            Some(&mut m6),
            &lifeline2,
            "cmd-2",
            "reason-2",
            1_700_000_010,
            2_000_000_000,
            300,
            (Some(false), Some(false), Some(0)),
        )
        .unwrap();

        let old_extra_k = LpmV4KeySpec {
            prefix_len: 88,
            data: LpmV4Data {
                cgroup_be: [0u8; 8],
                addr: [10, 10, 0, 0],
            },
        };
        assert!(!m4.map.contains_key(&old_extra_k));
        let old_cloud_exact = build_exact_key(
            "203.0.113.50".parse().unwrap(),
            libc::IPPROTO_TCP as u32,
            8443,
        );
        assert!(!pol.map.contains_key(&old_cloud_exact));

        ctrl.lift_on_maps(Some(&mut pol), Some(&mut m4), Some(&mut m6))
            .unwrap();
        assert!(pol.map.is_empty());
        assert_eq!(m4.map.len(), 1);
        assert_eq!(m4.map.get(&dns_lpm_k), Some(&existing_dns_deny));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mh01_lift_loaded_returns_before_cleanup_when_disarm_write_fails() {
        let src = include_str!("containment.rs");
        let fail_branch = src
            .find("if let Err(e) = loaded.set_containment_arm(false)")
            .expect("disarm failure branch");
        let after = &src[fail_branch..];
        let return_false = after
            .find("return false;")
            .expect("early fail-closed return");
        let cleanup = after
            .find("self.lift_on_maps(")
            .expect("map cleanup after successful disarm");
        assert!(
            return_false < cleanup,
            "MH-01: lift_loaded must fail closed before touching containment maps"
        );
    }

    #[test]
    fn mh07_auto_lift_deadline_uses_boottime_nanoseconds() {
        assert_eq!(deadline_from_now(5_000_000_000, 600), 605_000_000_000);
        assert_eq!(
            remaining_secs_from_deadline(5_000_000_000, 605_000_000_000),
            600
        );
        assert_eq!(
            remaining_secs_from_deadline(605_000_000_000, 605_000_000_000),
            0
        );
        assert_eq!(
            remaining_secs_from_deadline(604_500_000_000, 605_000_000_000),
            1
        );
        assert_eq!(
            remaining_secs_from_deadline(700_000_000_000, 605_000_000_000),
            0
        );
        assert!(
            crate::events::clock_ns(libc::CLOCK_BOOTTIME).is_some(),
            "CLOCK_BOOTTIME must be readable on Linux"
        );
    }
}

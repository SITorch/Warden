//! quarantine.rs — Closed-loop, TTL-bounded, anti-self-lockout egress
//! quarantine controller aligned with `src/egress.rs` (`egress_policy`).
//!
//! Design invariants:
//! * **Shadow by default:** `QuarantineMode::Shadow` tracks, rate-limits,
//!   deduplicates, and expires quarantine decisions without mutating any
//!   kernel BPF map unless an operator explicitly arms `QuarantineMode::Armed`.
//! * **Anti-self-lockout:** refuses loopback, link-local, multicast,
//!   unspecified, RFC1918/ULA, and any operator-protected IP (such as the
//!   WardenCloud bridge endpoint or DNS resolver).
//! * **Bounded & rate-limited:** hard cap of `MAX_ACTIVE_ENTRIES` (256) and
//!   `MAX_ADMISSIONS_PER_MIN` (16) so an alert storm cannot exhaust BPF map
//!   capacity or isolate the host.
//! * **Automatic TTL expiration & emergency disarm:** `reconcile_expired()`
//!   and `emergency_disarm_all()` keep kernel enforcement reversible.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::Serialize;

use crate::egress::{
    compile_cidr_key, CompiledLpmKey, EgressKey, EgressLpmV4Map, EgressLpmV6Map, EgressPolicyMap,
    EgressRule, LpmRule,
};
use crate::net_defense::ContainmentProposal;

/// Active quarantine entries are bounded below the 256-slot `egress_policy` BPF
/// map capacity so static `[egress].deny` rules and dynamic quarantines coexist.
const MAX_ACTIVE_ENTRIES: usize = 256;
/// Maximum new admissions allowed per 60-second sliding window.
const MAX_ADMISSIONS_PER_MIN: usize = 16;
const ONE_MINUTE_NS: u64 = 60_000_000_000;
/// Minimum and maximum permitted quarantine TTLs (60s .. 24h).
const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 86_400;

/// Canonicalize an `IpAddr`: unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into
/// `IpAddr::V4` so userspace keys and allowlists match the kernel's
/// `egress_decide_v6` canonicalization byte-for-byte.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Operating mode of the closed-loop quarantine controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineMode {
    /// Audit and track quarantine lifecycle without mutating kernel maps.
    Shadow,
    /// Actively insert/remove exact-destination DENY keys in `egress_policy`.
    #[allow(dead_code)]
    Armed,
}

/// Structured audit outcome returned on every admission evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuarantineDecision {
    pub status: &'static str,
    pub mode: QuarantineMode,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub ttl_secs: u64,
    pub active_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct ActiveQuarantine {
    key: EgressKey,
    #[allow(dead_code)]
    dest_ip: String,
    #[allow(dead_code)]
    dest_port: Option<u16>,
    expires_at_ns: u64,
    #[allow(dead_code)]
    reason: &'static str,
}

/// Build an exact-destination `EgressKey` (matching `bpf/warden.bpf.c`
/// network-byte-order + IPv4-mapped IPv6 canonicalization contract) from an IP
/// literal, port, and protocol.
pub fn egress_key_for(dest_ip: &str, dest_port: Option<u16>, protocol: u32) -> Option<EgressKey> {
    let ip: IpAddr = canonical_ip(dest_ip.trim().parse().ok()?);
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
    Some(EgressKey {
        family,
        protocol,
        addr,
        port: dest_port.unwrap_or(0).to_be(),
        _pad: 0,
    })
}

/// Bounded, TTL-expiring, anti-self-lockout egress quarantine controller.
#[derive(Debug)]
pub struct QuarantineController {
    mode: QuarantineMode,
    generation: u32,
    protected_ips: HashSet<IpAddr>,
    protected_raw: HashSet<String>,
    active: BTreeMap<EgressKey, ActiveQuarantine>,
    recent_admissions_ns: VecDeque<u64>,
}

impl Default for QuarantineController {
    fn default() -> Self {
        Self::new(QuarantineMode::Shadow)
    }
}

impl QuarantineController {
    pub fn new(mode: QuarantineMode) -> Self {
        Self {
            mode,
            generation: 1,
            protected_ips: HashSet::new(),
            protected_raw: HashSet::new(),
            active: BTreeMap::new(),
            recent_admissions_ns: VecDeque::new(),
        }
    }

    /// Register an IP literal (e.g., WardenCloud bridge or management bastion)
    /// that the quarantine controller must NEVER block. Canonicalizes IPv6
    /// spellings and `::ffff:` mapped forms.
    #[allow(dead_code)]
    pub fn protect_ip(&mut self, ip: impl Into<String>) {
        let raw = ip.into();
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(parsed) = trimmed.parse::<IpAddr>() {
            self.protected_ips.insert(canonical_ip(parsed));
        } else if !trimmed.is_empty() {
            self.protected_raw.insert(trimmed.to_ascii_lowercase());
        }
    }

    fn is_protected_dest(&self, dest: &str) -> bool {
        let trimmed = dest.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(parsed) = trimmed.parse::<IpAddr>() {
            return self.protected_ips.contains(&canonical_ip(parsed));
        }
        self.protected_raw.contains(&trimmed.to_ascii_lowercase())
    }

    #[allow(dead_code)]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Return current quarantine mode (`Shadow` vs `Armed`).
    pub fn mode(&self) -> QuarantineMode {
        self.mode
    }

    /// Update operating mode (e.g., on SIGHUP reload when egress arming changes).
    pub fn set_mode(&mut self, mode: QuarantineMode) {
        self.mode = mode;
    }

    /// Re-push all active non-expired quarantine entries into `egress_policy`
    /// when `Armed` (e.g. after a `Shadow -> Armed` transition or `SIGHUP` static
    /// egress reload that cleared dynamic keys).
    pub fn sync_active_to_map(&mut self, mut map: Option<&mut dyn EgressPolicyMap>) -> usize {
        if self.mode != QuarantineMode::Armed {
            return 0;
        }
        let Some(ref mut policy_map) = map else {
            return 0;
        };
        let rule = EgressRule {
            deny: 1,
            generation: self.generation,
        };
        let mut pushed = 0usize;
        for key in self.active.keys() {
            if policy_map.insert(key, &rule).is_ok() {
                pushed += 1;
            }
        }
        pushed
    }

    /// Extract a `containment_proposal` from a live `Finding.detail` JSON object
    /// and execute it against the quarantine controller (enforcing directly in
    /// the kernel `egress_policy` BPF map when `mode == QuarantineMode::Armed`).
    pub fn evaluate_finding_detail(
        &mut self,
        detail: &serde_json::Value,
        now_ns: u64,
        map: Option<&mut dyn EgressPolicyMap>,
    ) -> Option<QuarantineDecision> {
        let prop = detail.get("containment_proposal")?.as_object()?;
        let dest_ip = prop.get("dest_ip")?.as_str()?;
        let dest_port = prop
            .get("dest_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok());
        let ttl = prop
            .get("recommended_ttl_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(900);
        let proto = match detail
            .get("protocol")
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("udp") => libc::IPPROTO_UDP as u32,
            _ => libc::IPPROTO_TCP as u32,
        };
        let proposal =
            crate::net_defense::propose_egress_containment(dest_ip, dest_port, "live_finding", ttl);
        Some(self.evaluate_proposal_with_proto(&proposal, proto, now_ns, map))
    }

    /// Evaluate a [`ContainmentProposal`] in Shadow or Armed mode.
    /// When `map` is `Some` AND `self.mode == QuarantineMode::Armed`, inserts
    /// the exact-destination DENY rule directly into `egress_policy`.
    pub fn evaluate_proposal(
        &mut self,
        proposal: &ContainmentProposal,
        now_ns: u64,
        map: Option<&mut dyn EgressPolicyMap>,
    ) -> QuarantineDecision {
        self.evaluate_proposal_with_proto(proposal, libc::IPPROTO_TCP as u32, now_ns, map)
    }

    pub fn evaluate_proposal_with_proto(
        &mut self,
        proposal: &ContainmentProposal,
        protocol: u32,
        now_ns: u64,
        mut map: Option<&mut dyn EgressPolicyMap>,
    ) -> QuarantineDecision {
        // First expire any stale entries in-memory (kernel reconciliation happens
        // on `reconcile_expired` when a map handle is available).
        self.prune_expired_in_memory(now_ns);

        let ttl_secs = proposal
            .recommended_ttl_secs
            .clamp(MIN_TTL_SECS, MAX_TTL_SECS);

        if !proposal.safe_to_arm {
            return QuarantineDecision {
                status: "refused_by_safety_guard",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: proposal.safety_guard_note,
            };
        }

        if self.is_protected_dest(&proposal.dest_ip) {
            return QuarantineDecision {
                status: "refused_protected_ip",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: Some("destination is in the operator protected_ips allowlist"),
            };
        }

        let Some(key) = egress_key_for(&proposal.dest_ip, proposal.dest_port, protocol) else {
            return QuarantineDecision {
                status: "refused_invalid_ip",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: Some("destination could not be encoded as an EgressKey"),
            };
        };

        let expires_at_ns = now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000));

        // Deduplicate: refresh TTL if already quarantined, and ensure Armed map
        // contains the key (handles Shadow->Armed promotion or SIGHUP flush).
        if let Some(existing) = self.active.get_mut(&key) {
            existing.expires_at_ns = existing.expires_at_ns.max(expires_at_ns);
            if self.mode == QuarantineMode::Armed {
                if let Some(ref mut policy_map) = map {
                    let rule = EgressRule {
                        deny: 1,
                        generation: self.generation,
                    };
                    if policy_map.insert(&key, &rule).is_err() {
                        return QuarantineDecision {
                            status: "kernel_map_insert_failed",
                            mode: self.mode,
                            dest_ip: proposal.dest_ip.clone(),
                            dest_port: proposal.dest_port,
                            ttl_secs,
                            active_count: self.active.len(),
                            note: Some("egress_policy BPF map rejected re-insert"),
                        };
                    }
                }
            }
            return QuarantineDecision {
                status: "already_quarantined_ttl_refreshed",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: None,
            };
        }

        // Capacity ceiling check.
        if self.active.len() >= MAX_ACTIVE_ENTRIES {
            return QuarantineDecision {
                status: "refused_capacity_full",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: Some("active quarantine table reached hard capacity ceiling (256)"),
            };
        }

        // Sliding 1-minute admission rate-limit check.
        if now_ns > 0 {
            while let Some(&front) = self.recent_admissions_ns.front() {
                if now_ns.saturating_sub(front) > ONE_MINUTE_NS {
                    self.recent_admissions_ns.pop_front();
                } else {
                    break;
                }
            }
            if self.recent_admissions_ns.len() >= MAX_ADMISSIONS_PER_MIN {
                return QuarantineDecision {
                    status: "rate_limited",
                    mode: self.mode,
                    dest_ip: proposal.dest_ip.clone(),
                    dest_port: proposal.dest_port,
                    ttl_secs,
                    active_count: self.active.len(),
                    note: Some("per-minute quarantine admission ceiling (16/min) reached"),
                };
            }
        }

        if self.mode == QuarantineMode::Armed {
            if let Some(policy_map) = map {
                let rule = EgressRule {
                    deny: 1,
                    generation: self.generation,
                };
                if policy_map.insert(&key, &rule).is_err() {
                    return QuarantineDecision {
                        status: "kernel_map_insert_failed",
                        mode: self.mode,
                        dest_ip: proposal.dest_ip.clone(),
                        dest_port: proposal.dest_port,
                        ttl_secs,
                        active_count: self.active.len(),
                        note: Some("egress_policy BPF map rejected insert"),
                    };
                }
            }
        }

        self.active.insert(
            key,
            ActiveQuarantine {
                key,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                expires_at_ns,
                reason: proposal.reason,
            },
        );
        if now_ns > 0 {
            self.recent_admissions_ns.push_back(now_ns);
        }

        QuarantineDecision {
            status: match self.mode {
                QuarantineMode::Shadow => "shadow_admitted",
                QuarantineMode::Armed => "armed_enforced",
            },
            mode: self.mode,
            dest_ip: proposal.dest_ip.clone(),
            dest_port: proposal.dest_port,
            ttl_secs,
            active_count: self.active.len(),
            note: None,
        }
    }

    /// Expire all entries whose TTL has elapsed, removing them from the kernel
    /// `egress_policy` map whenever a map handle is supplied (including after an
    /// `Armed -> Shadow` transition so previously armed rules are still reaped).
    /// Keeps an entry in `self.active` if kernel `remove` fails so the next tick
    /// retries rather than orphaning a live deny rule.
    #[allow(dead_code)]
    pub fn reconcile_expired(
        &mut self,
        now_ns: u64,
        mut map: Option<&mut dyn EgressPolicyMap>,
    ) -> usize {
        if now_ns == 0 {
            return 0;
        }
        let expired: Vec<EgressKey> = self
            .active
            .values()
            .filter(|e| e.expires_at_ns > 0 && now_ns >= e.expires_at_ns)
            .map(|e| e.key)
            .collect();
        let mut removed = 0usize;
        for key in &expired {
            if let Some(ref mut policy_map) = map {
                if let Err(e) = policy_map.remove(key) {
                    log::warn!(
                        "quarantine: failed to remove expired kernel rule ({e}); will retry"
                    );
                    continue;
                }
            }
            self.active.remove(key);
            removed += 1;
        }
        removed
    }

    /// Emergency kill-switch: immediately disarm and flush every active
    /// quarantine entry from both memory and the kernel map.
    #[allow(dead_code)]
    pub fn emergency_disarm_all(&mut self, mut map: Option<&mut dyn EgressPolicyMap>) -> usize {
        let keys: Vec<EgressKey> = self.active.keys().copied().collect();
        let mut flushed = 0usize;
        for key in &keys {
            if let Some(ref mut policy_map) = map {
                if let Err(e) = policy_map.remove(key) {
                    log::warn!("quarantine: emergency disarm failed to remove rule ({e})");
                    continue;
                }
            }
            self.active.remove(key);
            flushed += 1;
        }
        self.mode = QuarantineMode::Shadow;
        self.generation = self.generation.saturating_add(1);
        flushed
    }

    /// Remove all active quarantine rules matching `dest_ip` from memory and the kernel map.
    pub fn remove_ip(&mut self, dest_ip: &str, mut map: Option<&mut dyn EgressPolicyMap>) -> usize {
        let canonical = |raw: &str| -> Option<IpAddr> {
            let host = raw.trim().split('%').next()?;
            host.parse::<IpAddr>().ok().map(canonical_ip)
        };
        let Some(target_ip) = canonical(dest_ip) else {
            return 0;
        };
        let keys: Vec<EgressKey> = self
            .active
            .values()
            .filter(|e| canonical(&e.dest_ip) == Some(target_ip))
            .map(|e| e.key)
            .collect();
        let mut removed = 0usize;
        for key in &keys {
            if let Some(ref mut policy_map) = map {
                if let Err(e) = policy_map.remove(key) {
                    log::warn!("quarantine: unquarantine {target_ip} failed ({e})");
                    continue;
                }
            }
            self.active.remove(key);
            removed += 1;
        }
        removed
    }

    fn prune_expired_in_memory(&mut self, now_ns: u64) {
        if now_ns == 0 || self.mode == QuarantineMode::Armed {
            // Armed entries must be expired via `reconcile_expired` with the map handle.
            return;
        }
        self.active
            .retain(|_, e| e.expires_at_ns == 0 || now_ns < e.expires_at_ns);
    }

    /// Mirror a runtime quarantine entry into `egress_lpm_v4|v6` with hardware-enforced
    /// monotonic `expires_ns` and `pkt_enforce = 1` so `cgroup_skb/egress` immediately cuts
    /// off already-established connections when `pkt_arm` is enabled.
    pub fn insert_quarantine_lpm(
        &self,
        dest_ip: &str,
        dest_port: Option<u16>,
        expires_at_ns: u64,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) {
        if self.mode != QuarantineMode::Armed || self.is_protected_dest(dest_ip) {
            return;
        }
        let Some((map4, map6)) = maps else {
            return;
        };
        let Ok(compiled) = compile_cidr_key(dest_ip, 0) else {
            return;
        };
        let rule = LpmRule {
            deny: 1,
            generation: self.generation,
            expires_ns: expires_at_ns.max(1),
            port: dest_port.unwrap_or(0).to_be(),
            proto: 0,
            pkt_enforce: 1,
            _pad: 0,
        };
        match compiled {
            CompiledLpmKey::V4(k) => {
                if let Err(e) = map4.insert(&k, &rule) {
                    log::warn!("quarantine: LPM v4 insert failed ({e})");
                }
            }
            CompiledLpmKey::V6(k) => {
                if let Err(e) = map6.insert(&k, &rule) {
                    log::warn!("quarantine: LPM v6 insert failed ({e})");
                }
            }
        }
    }

    /// Re-sync all active quarantine entries to `egress_lpm_v4|v6` after reload.
    pub fn sync_ttl_lpm(
        &self,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        if self.mode != QuarantineMode::Armed {
            return 0;
        }
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let mut count = 0usize;
        for entry in self.active.values() {
            if let Ok(compiled) = compile_cidr_key(&entry.dest_ip, 0) {
                let rule = LpmRule {
                    deny: 1,
                    generation: self.generation,
                    expires_ns: entry.expires_at_ns.max(1),
                    port: entry.dest_port.unwrap_or(0).to_be(),
                    proto: 0,
                    pkt_enforce: 1,
                    _pad: 0,
                };
                let ok = match compiled {
                    CompiledLpmKey::V4(k) => map4.insert(&k, &rule).is_ok(),
                    CompiledLpmKey::V6(k) => map6.insert(&k, &rule).is_ok(),
                };
                if ok {
                    count += 1;
                }
            }
        }
        count
    }

    /// Remove expired dynamic TTL rules (`expires_ns > 0 && now_ns >= expires_ns`) from `egress_lpm_v4|v6`.
    pub fn purge_expired_lpm(
        &self,
        now_ns: u64,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        if now_ns == 0 {
            return 0;
        }
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let mut removed = 0usize;
        if let Ok(entries4) = map4.entries() {
            for (k, v) in entries4 {
                if v.expires_ns > 0 && now_ns >= v.expires_ns && map4.remove(&k).is_ok() {
                    removed += 1;
                }
            }
        }
        if let Ok(entries6) = map6.entries() {
            for (k, v) in entries6 {
                if v.expires_ns > 0 && now_ns >= v.expires_ns && map6.remove(&k).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Remove any LPM quarantine entry matching `dest_ip`.
    pub fn remove_ip_lpm(
        &self,
        dest_ip: &str,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let Ok(compiled) = compile_cidr_key(dest_ip, 0) else {
            return 0;
        };
        match compiled {
            CompiledLpmKey::V4(k) => usize::from(map4.remove(&k).is_ok()),
            CompiledLpmKey::V6(k) => usize::from(map6.remove(&k).is_ok()),
        }
    }

    /// Flush all dynamic TTL quarantine rules (`expires_ns > 0`) from `egress_lpm_v4|v6`.
    pub fn emergency_disarm_lpm(
        &self,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let mut flushed = 0usize;
        if let Ok(entries4) = map4.entries() {
            for (k, v) in entries4 {
                if v.expires_ns > 0 && map4.remove(&k).is_ok() {
                    flushed += 1;
                }
            }
        }
        if let Ok(entries6) = map6.entries() {
            for (k, v) in entries6 {
                if v.expires_ns > 0 && map6.remove(&k).is_ok() {
                    flushed += 1;
                }
            }
        }
        flushed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_defense::propose_egress_containment;

    #[derive(Default)]
    struct MockPolicyMap {
        entries: BTreeMap<EgressKey, EgressRule>,
    }

    impl EgressPolicyMap for MockPolicyMap {
        fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>> {
            Ok(self.entries.clone())
        }
        fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> anyhow::Result<()> {
            self.entries.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &EgressKey) -> anyhow::Result<()> {
            self.entries.remove(key);
            Ok(())
        }
    }

    #[test]
    fn armed_quarantine_enforces_expires_and_supports_emergency_disarm() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Armed);
        ctrl.protect_ip("203.0.113.254");
        let mut map = MockPolicyMap::default();

        // Protected bridge IP is always refused.
        let p_bridge = propose_egress_containment("203.0.113.254", Some(443), "c2", 300);
        let d_bridge = ctrl.evaluate_proposal(&p_bridge, 1_000_000_000, Some(&mut map));
        assert_eq!(d_bridge.status, "refused_protected_ip");
        assert!(map.entries.is_empty());

        // Public C2 IP is inserted into the BPF map.
        let p_c2 = propose_egress_containment("198.51.100.44", Some(443), "c2_beacon", 120);
        let d_c2 = ctrl.evaluate_proposal(&p_c2, 10_000_000_000, Some(&mut map));
        assert_eq!(d_c2.status, "armed_enforced");
        assert_eq!(map.entries.len(), 1);

        // After 125 seconds, TTL expires and removes the entry from the BPF map.
        let expired = ctrl.reconcile_expired(135_000_000_000, Some(&mut map));
        assert_eq!(expired, 1);
        assert!(map.entries.is_empty());

        // Emergency disarm flushes active entries and reverts mode to Shadow.
        let _ = ctrl.evaluate_proposal(&p_c2, 200_000_000_000, Some(&mut map));
        assert_eq!(map.entries.len(), 1);
        let flushed = ctrl.emergency_disarm_all(Some(&mut map));
        assert_eq!(flushed, 1);
        assert!(map.entries.is_empty());
    }

    #[test]
    fn rate_limit_protects_against_alert_storm() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Shadow);
        for i in 1..=20u8 {
            let p = propose_egress_containment(&format!("198.51.100.{i}"), Some(443), "scan", 300);
            let d = ctrl.evaluate_proposal(&p, 1_000_000_000 + u64::from(i), None);
            if usize::from(i) <= MAX_ADMISSIONS_PER_MIN {
                assert_eq!(d.status, "shadow_admitted");
            } else {
                assert_eq!(d.status, "rate_limited");
            }
        }
        assert_eq!(ctrl.active_count(), MAX_ADMISSIONS_PER_MIN);
    }
}

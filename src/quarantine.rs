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
    compile_cidr_key, lpm_v4_key_covers, lpm_v6_key_covers, CompiledLpmKey, EgressKey,
    EgressLpmV4Map, EgressLpmV6Map, EgressPolicyMap, EgressRule, LpmRule,
};
use crate::net_defense::ContainmentProposal;

/// Active quarantine entries are bounded below the 256-slot `egress_policy` BPF
/// map capacity so static `[egress].deny` rules and dynamic quarantines coexist.
const MAX_ACTIVE_ENTRIES: usize = 256;
/// Maximum new admissions allowed per 60-second sliding window (non-critical).
const MAX_ADMISSIONS_PER_MIN: usize = 16;
/// R43-T2-02: Dedicated per-minute admission ceiling reserved for Critical
/// proposals (`ioc_ip_match`, `c2_beaconing`, `exfiltration_from_tainted_lineage`)
/// so lower-priority recon/high-risk bursts cannot starve C2/IoC containment.
const MAX_CRITICAL_ADMISSIONS_PER_MIN: usize = 16;

/// R43-T2-02: Normalize proposal reason into a canonical static label.
fn canonical_proposal_reason(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("ioc") {
        "ioc_ip_match"
    } else if lower.contains("c2") || lower.contains("beacon") {
        "c2_beaconing"
    } else if lower.contains("exfil") {
        "exfiltration_from_tainted_lineage"
    } else if lower.contains("ransom") {
        "ransomware_exfil"
    } else if lower.contains("remote") {
        "remote_quarantine"
    } else if lower.contains("high_risk") {
        "high_risk_endpoint"
    } else if lower.contains("recon") {
        "recon_signal"
    } else {
        "live_finding"
    }
}

/// R43-T2-02: Priority tier for quarantine proposals (higher = more urgent).
pub fn proposal_priority(reason: &str) -> u8 {
    match canonical_proposal_reason(reason) {
        "ioc_ip_match"
        | "c2_beaconing"
        | "exfiltration_from_tainted_lineage"
        | "ransomware_exfil" => 3,
        "remote_quarantine" | "high_risk_endpoint" => 2,
        _ => 1,
    }
}

/// R43-T2-02: Extract priority tier from a `Finding.detail` JSON object.
pub fn proposal_priority_from_detail(detail: &serde_json::Value) -> u8 {
    let raw = detail
        .get("containment_proposal")
        .and_then(|p| p.get("reason"))
        .and_then(|v| v.as_str())
        .or_else(|| detail.get("reason").and_then(|v| v.as_str()))
        .unwrap_or("live_finding");
    proposal_priority(raw)
}
const ONE_MINUTE_NS: u64 = 60_000_000_000;
/// Minimum and maximum permitted quarantine TTLs (60s .. 24h).
const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 86_400;

/// Canonicalize an `IpAddr`: unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into
/// `IpAddr::V4` so userspace keys and allowlists match the kernel's
/// `egress_decide_v6` canonicalization byte-for-byte.
#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    crate::net_canon::canonicalize_ip(ip)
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
    /// BUG-01: True if this entry was written into the kernel `egress_policy`
    /// map and has not yet been removed via `reconcile_expired` / `remove_ip` /
    /// `emergency_disarm_all`. Prevents `prune_expired_in_memory` from dropping
    /// a kernel-resident rule after an `Armed -> Shadow` mode transition.
    kernel_synced: bool,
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
    /// WRD-02: Static `egress_policy` keys that dynamic quarantine must never
    /// overwrite or delete on TTL expiry / disarm / unquarantine.
    static_keys: std::collections::BTreeSet<EgressKey>,
    active: BTreeMap<EgressKey, ActiveQuarantine>,
    recent_admissions_ns: VecDeque<u64>,
    /// R43-T2-02: Separate sliding window for priority-3 (IoC/C2/exfil) admissions.
    recent_critical_admissions_ns: VecDeque<u64>,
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
            static_keys: std::collections::BTreeSet::new(),
            active: BTreeMap::new(),
            recent_admissions_ns: VecDeque::new(),
            recent_critical_admissions_ns: VecDeque::new(),
        }
    }

    /// WRD-02: Register static `egress_policy` keys so dynamic quarantine never
    /// overwrites them or deletes them upon TTL expiry / disarm.
    pub fn set_static_keys<I: IntoIterator<Item = EgressKey>>(&mut self, keys: I) {
        self.static_keys = keys.into_iter().collect();
        // WARDEN-V6-14: Prune any pre-existing dynamic entry that now collides
        // with a static egress_policy key so later expiry/disarm cannot delete it.
        self.active.retain(|k, _| !self.static_keys.contains(k));
    }

    /// Register an IP literal (e.g., WardenCloud bridge or management bastion)
    /// that the quarantine controller must NEVER block. Canonicalizes IPv6
    /// spellings and `::ffff:` mapped forms.
    /// R25-T1-03: Clear dynamically registered infrastructure IPs before re-populating
    /// on SIGHUP reload so removed endpoints do not remain permanently exempt.
    pub fn clear_protected_ips(&mut self) {
        self.protected_ips.clear();
        self.protected_raw.clear();
    }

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

    /// RC7-258: Prune expired entries in memory and return active `(ip, expires_at_ns)`
    /// targets for XDP synchronization on `Shadow -> Armed` or `SIGHUP`.
    pub fn prune_and_collect_shun_targets(&mut self, now_ns: u64) -> Vec<(IpAddr, u64)> {
        // H-04: Do not drop an entry that may still live in the kernel maps
        // until reconcile_expired/remove_ip/emergency_disarm_all has actually
        // removed it with a live map handle.
        self.active
            .retain(|_, e| e.kernel_synced || e.expires_at_ns > now_ns);
        let mut out = Vec::new();
        for entry in self.active.values() {
            if entry.expires_at_ns <= now_ns || self.is_protected_dest(&entry.dest_ip) {
                continue;
            }
            if let Ok(ip) = entry.dest_ip.trim().parse::<IpAddr>() {
                out.push((canonical_ip(ip), entry.expires_at_ns));
            }
        }
        out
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
        // R27-T1-02: Fail closed on transient map-read error rather than risking
        // overwriting `u32::MAX` containment lifelines in `egress_policy`.
        let live_entries = match policy_map.entries() {
            Ok(e) => e,
            Err(err) => {
                log::warn!(
                    "quarantine: aborting sync_active_to_map due to map-read error (preserving lifelines): {err}"
                );
                return 0;
            }
        };
        let rule = EgressRule {
            deny: 1,
            generation: self.generation,
        };
        let mut pushed = 0usize;
        let protected_ips = &self.protected_ips;
        let protected_raw = &self.protected_raw;
        let static_keys = &self.static_keys;
        for (key, entry) in self.active.iter_mut() {
            if static_keys.contains(key)
                || live_entries
                    .get(key)
                    .is_some_and(|lv| lv.generation == u32::MAX)
            {
                continue;
            }
            let trimmed = entry
                .dest_ip
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            let is_prot = if let Ok(p) = trimmed.parse::<IpAddr>() {
                protected_ips.contains(&canonical_ip(p))
            } else {
                protected_raw.contains(&trimmed.to_ascii_lowercase())
            };
            if is_prot {
                continue;
            }
            if policy_map.insert(key, &rule).is_ok() {
                entry.kernel_synced = true;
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
        let reason_raw = prop
            .get("reason")
            .and_then(|v| v.as_str())
            .or_else(|| detail.get("reason").and_then(|v| v.as_str()))
            .unwrap_or("live_finding");
        let reason_label = canonical_proposal_reason(reason_raw);
        let proposal =
            crate::net_defense::propose_egress_containment(dest_ip, dest_port, reason_label, ttl);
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

        // WRD-02: Never overwrite or adopt a static `egress_policy` DENY key
        // into dynamic quarantine (otherwise TTL expiry or disarm would delete it).
        if self.static_keys.contains(&key) {
            return QuarantineDecision {
                status: "covered_by_static_policy",
                mode: self.mode,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                ttl_secs,
                active_count: self.active.len(),
                note: Some("destination key is already enforced by static egress_policy"),
            };
        }

        let expires_at_ns = now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000));

        // Deduplicate: refresh TTL if already quarantined, and ensure Armed map
        // contains the key (handles Shadow->Armed promotion or SIGHUP flush).
        if let Some(existing) = self.active.get_mut(&key) {
            existing.expires_at_ns = existing.expires_at_ns.max(expires_at_ns);
            if proposal_priority(proposal.reason) > proposal_priority(existing.reason) {
                existing.reason = canonical_proposal_reason(proposal.reason);
            }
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
                    // BUG-001: Mark kernel_synced=true so a subsequent Armed->Shadow
                    // transition still reconciles and removes this kernel DENY rule.
                    existing.kernel_synced = true;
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

        let incoming_prio = proposal_priority(proposal.reason);
        let is_critical_prio = incoming_prio >= 3;

        // R43-T2-02: Sliding 1-minute admission rate-limit check BEFORE capacity
        // eviction, using a dedicated critical window so low-priority bursts
        // cannot starve IoC/C2/exfil proposals.
        if now_ns > 0 {
            let (window, limit) = if is_critical_prio {
                (
                    &mut self.recent_critical_admissions_ns,
                    MAX_CRITICAL_ADMISSIONS_PER_MIN,
                )
            } else {
                (&mut self.recent_admissions_ns, MAX_ADMISSIONS_PER_MIN)
            };
            while let Some(&front) = window.front() {
                if now_ns.saturating_sub(front) > ONE_MINUTE_NS {
                    window.pop_front();
                } else {
                    break;
                }
            }
            if window.len() >= limit {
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

        // R43-T2-02: Capacity ceiling check with priority-based eviction so
        // higher-priority C2/IoC proposals displace lower-priority active entries.
        if self.active.len() >= MAX_ACTIVE_ENTRIES {
            let victim_key = self
                .active
                .iter()
                .filter(|(_, e)| proposal_priority(e.reason) < incoming_prio)
                .min_by_key(|(_, e)| (proposal_priority(e.reason), e.expires_at_ns))
                .map(|(k, _)| *k);
            if let Some(vk) = victim_key {
                if let Some(evicted) = self.active.remove(&vk) {
                    if evicted.kernel_synced && !self.static_keys.contains(&vk) {
                        if let Some(ref mut policy_map) = map {
                            let _ = policy_map.remove(&vk);
                        }
                    }
                }
            } else {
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
        }

        let mut kernel_synced = false;
        if self.mode == QuarantineMode::Armed {
            let Some(policy_map) = map else {
                // W8-M11: Never claim "armed_enforced" when no egress_policy map handle is available.
                return QuarantineDecision {
                    status: "armed_map_unavailable",
                    mode: self.mode,
                    dest_ip: proposal.dest_ip.clone(),
                    dest_port: proposal.dest_port,
                    ttl_secs,
                    active_count: self.active.len(),
                    note: Some("egress_policy BPF map handle unavailable while armed"),
                };
            };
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
            kernel_synced = true;
        }

        self.active.insert(
            key,
            ActiveQuarantine {
                key,
                dest_ip: proposal.dest_ip.clone(),
                dest_port: proposal.dest_port,
                expires_at_ns,
                reason: proposal.reason,
                kernel_synced,
            },
        );
        if now_ns > 0 {
            if is_critical_prio {
                self.recent_critical_admissions_ns.push_back(now_ns);
            } else {
                self.recent_admissions_ns.push_back(now_ns);
            }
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
            let synced = self.active.get(key).is_some_and(|e| e.kernel_synced);
            if synced && !self.static_keys.contains(key) {
                // H-04: A kernel-synced rule can only be dropped from memory
                // after the kernel map confirms removal. With no map handle we
                // must retain it so a later tick cannot orphan a live deny.
                let Some(policy_map) = map.as_deref_mut() else {
                    log::warn!(
                        "quarantine: no map handle to remove expired kernel rule; retaining for retry"
                    );
                    continue;
                };
                if let Err(e) = policy_map.remove(key) {
                    let msg = e.to_string().to_ascii_lowercase();
                    if !msg.contains("no such file")
                        && !msg.contains("not found")
                        && !msg.contains("enoent")
                    {
                        log::warn!(
                            "quarantine: failed to remove expired kernel rule ({e}); will retry"
                        );
                        continue;
                    }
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
            let synced = self.active.get(key).is_some_and(|e| e.kernel_synced);
            if synced && !self.static_keys.contains(key) {
                let Some(policy_map) = map.as_deref_mut() else {
                    log::warn!(
                        "quarantine: emergency disarm has no map handle; retaining kernel-synced rule"
                    );
                    continue;
                };
                if let Err(e) = policy_map.remove(key) {
                    let msg = e.to_string().to_ascii_lowercase();
                    if !msg.contains("no such file")
                        && !msg.contains("not found")
                        && !msg.contains("enoent")
                    {
                        log::warn!("quarantine: emergency disarm failed to remove rule ({e})");
                        continue;
                    }
                }
            }
            self.active.remove(key);
            flushed += 1;
        }
        self.mode = QuarantineMode::Shadow;
        // Keep QuarantineController generation strictly below DNS_PIN_GENERATION_BASE
        // so emergency_disarm_lpm can distinguish quarantine vs DNS-pin vs containment rules.
        let next_gen = self.generation.saturating_add(1);
        self.generation = if next_gen >= crate::wire_tap::DNS_PIN_GENERATION_BASE {
            1
        } else {
            next_gen.max(1)
        };
        flushed
    }

    /// Remove all active quarantine rules matching `dest_ip` from memory and the kernel map.
    pub fn remove_ip(&mut self, dest_ip: &str, mut map: Option<&mut dyn EgressPolicyMap>) -> usize {
        let canonical = |raw: &str| -> Option<IpAddr> {
            // R22-T2-09: Strip surrounding `[` / `]` brackets for IPv6 literals.
            let unbracketed = raw.trim().trim_start_matches('[').trim_end_matches(']');
            let host = unbracketed.split('%').next()?;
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
            let synced = self.active.get(key).is_some_and(|e| e.kernel_synced);
            if synced && !self.static_keys.contains(key) {
                let Some(policy_map) = map.as_deref_mut() else {
                    log::warn!(
                        "quarantine: unquarantine {target_ip} has no map handle; retaining kernel-synced rule"
                    );
                    continue;
                };
                if let Err(e) = policy_map.remove(key) {
                    let msg = e.to_string().to_ascii_lowercase();
                    if !msg.contains("no such file")
                        && !msg.contains("not found")
                        && !msg.contains("enoent")
                    {
                        log::warn!("quarantine: unquarantine {target_ip} failed ({e})");
                        continue;
                    }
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
        // BUG-01: Never drop an entry that is still present in the kernel map
        // (e.g. after an Armed -> Shadow transition); `reconcile_expired` must
        // remove it from the kernel map first.
        self.active
            .retain(|_, e| e.kernel_synced || e.expires_at_ns == 0 || now_ns < e.expires_at_ns);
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
        // SEC-03: Refuse to insert a timed or port-scoped /32 (/128) rule when
        // a covering permanent wildcard DENY CIDR already exists in the trie;
        // otherwise LPM longest-prefix lookup would match this narrower rule and
        // punch an allow-hole on non-matching ports or after TTL expiry.
        match compiled {
            CompiledLpmKey::V4(k) => {
                let mut merged = rule;
                let entries = match map4.entries() {
                    Ok(e) => e,
                    Err(e) => {
                        log::warn!("quarantine: aborting LPM v4 insert for {dest_ip} after map read error ({e})");
                        return;
                    }
                };
                {
                    for (ek, ev) in &entries {
                        // W8-M14: Never overwrite a covering permanent static ALLOW carve-out.
                        if ev.deny == 0 && ev.expires_ns == 0 && lpm_v4_key_covers(ek, &k, false) {
                            log::debug!(
                                "quarantine: skipping LPM v4 insert for {dest_ip} (protected by permanent static ALLOW)"
                            );
                            return;
                        }
                        if ev.deny == 1 && lpm_v4_key_covers(ek, &k, false) {
                            // V9-L04: Only elide when permanent DENY covers the candidate's
                            // protocol AND port scope (never elide port B when permanent DENY is port A).
                            if ev.expires_ns == 0
                                && (ev.proto == 0 || ev.proto == merged.proto)
                                && (ev.port == 0 || ev.port == merged.port)
                            {
                                log::debug!(
                                    "quarantine: skipping LPM v4 insert for {dest_ip} (already covered by permanent CIDR DENY)"
                                );
                                return;
                            }
                            // WRD-16 / V9-L04 / RASA-003: Merge overlapping DENY rules —
                            // preserve max TTL (only inheriting permanence on exact-prefix static
                            // rules so covering-CIDR v9_l04 keeps its timed /32) and widen
                            // differing port/proto to wildcard (0).
                            if ev.expires_ns == 0 && ek.prefix_len == k.prefix_len {
                                merged.expires_ns = 0;
                            } else if merged.expires_ns != 0 && ev.expires_ns != 0 {
                                merged.expires_ns = merged.expires_ns.max(ev.expires_ns);
                            }
                            if ev.port == 0 || merged.port == 0 || ev.port != merged.port {
                                merged.port = 0;
                            }
                            if ev.proto == 0 || merged.proto == 0 || ev.proto != merged.proto {
                                merged.proto = 0;
                            }
                            // R44-T1-01: Preserve higher-precedence DNS-pin / containment generation.
                            merged.generation = merged.generation.max(ev.generation);
                        }
                    }
                }
                if let Err(e) = map4.insert(&k, &merged) {
                    log::warn!("quarantine: LPM v4 insert failed ({e})");
                }
            }
            CompiledLpmKey::V6(k) => {
                let mut merged = rule;
                let entries = match map6.entries() {
                    Ok(e) => e,
                    Err(e) => {
                        log::warn!("quarantine: aborting LPM v6 insert for {dest_ip} after map read error ({e})");
                        return;
                    }
                };
                {
                    for (ek, ev) in &entries {
                        // W8-M14: Never overwrite a covering permanent static ALLOW carve-out.
                        if ev.deny == 0 && ev.expires_ns == 0 && lpm_v6_key_covers(ek, &k, false) {
                            log::debug!(
                                "quarantine: skipping LPM v6 insert for {dest_ip} (protected by permanent static ALLOW)"
                            );
                            return;
                        }
                        if ev.deny == 1 && lpm_v6_key_covers(ek, &k, false) {
                            // V9-L04: Only elide when permanent DENY covers the candidate's
                            // protocol AND port scope.
                            if ev.expires_ns == 0
                                && (ev.proto == 0 || ev.proto == merged.proto)
                                && (ev.port == 0 || ev.port == merged.port)
                            {
                                log::debug!(
                                    "quarantine: skipping LPM v6 insert for {dest_ip} (already covered by permanent CIDR DENY)"
                                );
                                return;
                            }
                            // WRD-16 / V9-L04 / RASA-003: Merge overlapping IPv6 DENY rules —
                            // preserve max TTL and widen differing port AND proto to wildcard (0).
                            if ev.expires_ns == 0 && ek.prefix_len == k.prefix_len {
                                merged.expires_ns = 0;
                            } else if merged.expires_ns != 0 && ev.expires_ns != 0 {
                                merged.expires_ns = merged.expires_ns.max(ev.expires_ns);
                            }
                            if ev.port == 0 || merged.port == 0 || ev.port != merged.port {
                                merged.port = 0;
                            }
                            if ev.proto == 0 || merged.proto == 0 || ev.proto != merged.proto {
                                merged.proto = 0;
                            }
                            // R44-T1-01: Preserve higher-precedence DNS-pin / containment generation.
                            merged.generation = merged.generation.max(ev.generation);
                        }
                    }
                }
                if let Err(e) = map6.insert(&k, &merged) {
                    log::warn!("quarantine: LPM v6 insert failed ({e})");
                }
            }
        }
    }

    /// Re-sync all active quarantine entries to `egress_lpm_v4|v6` after reload.
    /// WARDEN-V6-14: Aggregates multiple active entries targeting the same IP
    /// (preserving maximum `expires_ns` and widening differing ports to `0`) and
    /// merges with any existing timed LPM rule so narrower/shorter entries never
    /// overwrite broader/longer ones.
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
        // R27-T1-03: Fail closed per address family on map read errors so permanent
        // ALLOW/DENY merge checks are never bypassed.
        let existing_v4_opt = match map4.entries() {
            Ok(e) => Some(e),
            Err(e) => {
                log::warn!("quarantine: skipping LPM v4 sync after map read error ({e})");
                None
            }
        };
        let existing_v6_opt = match map6.entries() {
            Ok(e) => Some(e),
            Err(e) => {
                log::warn!("quarantine: skipping LPM v6 sync after map read error ({e})");
                None
            }
        };
        let mut agg_v4: Vec<(crate::egress::LpmV4KeySpec, LpmRule)> = Vec::new();
        let mut agg_v6: Vec<(crate::egress::LpmV6KeySpec, LpmRule)> = Vec::new();
        for entry in self.active.values() {
            if self.is_protected_dest(&entry.dest_ip) {
                continue;
            }
            if let Ok(compiled) = compile_cidr_key(&entry.dest_ip, 0) {
                let cand = LpmRule {
                    deny: 1,
                    generation: self.generation,
                    expires_ns: entry.expires_at_ns.max(1),
                    port: entry.dest_port.unwrap_or(0).to_be(),
                    proto: 0,
                    pkt_enforce: 1,
                    _pad: 0,
                };
                match compiled {
                    CompiledLpmKey::V4(k) => {
                        if let Some((_, existing)) = agg_v4.iter_mut().find(|(ek, _)| {
                            ek.prefix_len == k.prefix_len && ek.data.addr == k.data.addr
                        }) {
                            existing.expires_ns = existing.expires_ns.max(cand.expires_ns);
                            if existing.port != cand.port {
                                existing.port = 0;
                            }
                        } else {
                            agg_v4.push((k, cand));
                        }
                    }
                    CompiledLpmKey::V6(k) => {
                        if let Some((_, existing)) = agg_v6.iter_mut().find(|(ek, _)| {
                            ek.prefix_len == k.prefix_len && ek.data.addr == k.data.addr
                        }) {
                            existing.expires_ns = existing.expires_ns.max(cand.expires_ns);
                            if existing.port != cand.port {
                                existing.port = 0;
                            }
                        } else {
                            agg_v6.push((k, cand));
                        }
                    }
                }
            }
        }
        let mut count = 0usize;
        if let Some(ref existing_v4) = existing_v4_opt {
            for (k, mut rule) in agg_v4 {
                let covered = existing_v4.iter().any(|(ek, ev)| {
                    ev.expires_ns == 0
                        && lpm_v4_key_covers(ek, &k, false)
                        && (ev.deny == 0
                            || (ev.deny == 1
                                && (ev.proto == 0 || ev.proto == rule.proto)
                                && (ev.port == 0 || ev.port == rule.port)))
                });
                if covered {
                    continue;
                }
                for (ek, ev) in existing_v4 {
                    if ev.deny == 1 && lpm_v4_key_covers(ek, &k, false) {
                        if ev.expires_ns == 0 && ek.prefix_len == k.prefix_len {
                            rule.expires_ns = 0;
                        } else if rule.expires_ns != 0 && ev.expires_ns != 0 {
                            rule.expires_ns = rule.expires_ns.max(ev.expires_ns);
                        }
                        if ev.port == 0 || rule.port == 0 || ev.port != rule.port {
                            rule.port = 0;
                        }
                        if ev.proto == 0 || rule.proto == 0 || ev.proto != rule.proto {
                            rule.proto = 0;
                        }
                        // R44-T1-01: Preserve higher-precedence DNS-pin / containment generation.
                        rule.generation = rule.generation.max(ev.generation);
                    }
                }
                if map4.insert(&k, &rule).is_ok() {
                    count += 1;
                }
            }
        }
        if let Some(ref existing_v6) = existing_v6_opt {
            for (k, mut rule) in agg_v6 {
                let covered = existing_v6.iter().any(|(ek, ev)| {
                    ev.expires_ns == 0
                        && lpm_v6_key_covers(ek, &k, false)
                        && (ev.deny == 0
                            || (ev.deny == 1
                                && (ev.proto == 0 || ev.proto == rule.proto)
                                && (ev.port == 0 || ev.port == rule.port)))
                });
                if covered {
                    continue;
                }
                for (ek, ev) in existing_v6 {
                    if ev.deny == 1 && lpm_v6_key_covers(ek, &k, false) {
                        if ev.expires_ns == 0 && ek.prefix_len == k.prefix_len {
                            rule.expires_ns = 0;
                        } else if rule.expires_ns != 0 && ev.expires_ns != 0 {
                            rule.expires_ns = rule.expires_ns.max(ev.expires_ns);
                        }
                        if ev.port == 0 || rule.port == 0 || ev.port != rule.port {
                            rule.port = 0;
                        }
                        if ev.proto == 0 || rule.proto == 0 || ev.proto != rule.proto {
                            rule.proto = 0;
                        }
                        // R44-T1-01: Preserve higher-precedence DNS-pin / containment generation.
                        rule.generation = rule.generation.max(ev.generation);
                    }
                }
                if map6.insert(&k, &rule).is_ok() {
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
        match map4.entries() {
            Ok(entries4) => {
                for (k, v) in entries4 {
                    if v.expires_ns > 0 && now_ns >= v.expires_ns {
                        match map4.remove(&k) {
                            Ok(()) => removed += 1,
                            Err(e) => log::warn!(
                                "quarantine: failed to remove expired IPv4 LPM entry: {e}"
                            ),
                        }
                    }
                }
            }
            Err(e) => {
                log::warn!("quarantine: failed to iterate IPv4 LPM map during expiry purge: {e}")
            }
        }
        match map6.entries() {
            Ok(entries6) => {
                for (k, v) in entries6 {
                    if v.expires_ns > 0 && now_ns >= v.expires_ns {
                        match map6.remove(&k) {
                            Ok(()) => removed += 1,
                            Err(e) => log::warn!(
                                "quarantine: failed to remove expired IPv6 LPM entry: {e}"
                            ),
                        }
                    }
                }
            }
            Err(e) => {
                log::warn!("quarantine: failed to iterate IPv6 LPM map during expiry purge: {e}")
            }
        }
        removed
    }

    /// Remove any dynamic TTL LPM quarantine entry (`expires_ns > 0`) matching
    /// single-host `dest_ip`. Never deletes permanent static CIDR rules (`expires_ns == 0`)
    /// and never accepts arbitrary CIDR prefixes.
    pub fn remove_ip_lpm(
        &self,
        dest_ip: &str,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let host = dest_ip
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split('%')
            .next()
            .unwrap_or("");
        let Ok(parsed) = host.parse::<IpAddr>() else {
            return 0;
        };
        let canonical = canonical_ip(parsed).to_string();
        let Ok(compiled) = compile_cidr_key(&canonical, 0) else {
            return 0;
        };
        match compiled {
            CompiledLpmKey::V4(k) => {
                let is_dynamic = map4
                    .entries()
                    .ok()
                    .and_then(|e| e.get(&k).copied())
                    // R44-T1-02: Only delete dynamic quarantine rules, preserving DNS-pin
                    // (>= DNS_PIN_GENERATION_BASE) and containment (u32::MAX) entries.
                    .is_some_and(|r| {
                        r.expires_ns > 0
                            && r.generation > 0
                            && r.generation < crate::wire_tap::DNS_PIN_GENERATION_BASE
                    });
                if is_dynamic {
                    usize::from(map4.remove(&k).is_ok())
                } else {
                    0
                }
            }
            CompiledLpmKey::V6(k) => {
                let is_dynamic = map6
                    .entries()
                    .ok()
                    .and_then(|e| e.get(&k).copied())
                    // R44-T1-02: Only delete dynamic quarantine rules, preserving DNS-pin
                    // (>= DNS_PIN_GENERATION_BASE) and containment (u32::MAX) entries.
                    .is_some_and(|r| {
                        r.expires_ns > 0
                            && r.generation > 0
                            && r.generation < crate::wire_tap::DNS_PIN_GENERATION_BASE
                    });
                if is_dynamic {
                    usize::from(map6.remove(&k).is_ok())
                } else {
                    0
                }
            }
        }
    }

    /// Flush dynamic TTL quarantine rules (`1 <= generation < DNS_PIN_GENERATION_BASE`)
    /// from `egress_lpm_v4|v6`, preserving host-containment rules (`u32::MAX`) and
    /// DNS-pinned rules (`>= DNS_PIN_GENERATION_BASE`) across `Armed -> Shadow` (RASA-104).
    pub fn emergency_disarm_lpm(
        &self,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        self.flush_lpm_matching(maps, |v| {
            v.expires_ns > 0
                && v.generation > 0
                && v.generation < crate::wire_tap::DNS_PIN_GENERATION_BASE
        })
    }

    /// Flush ALL timed dynamic LPM rules (`expires_ns > 0`, including DNS pins and
    /// timed containment catch-alls) on `EmergencyDisarm` or egress shutdown.
    pub fn emergency_disarm_lpm_all(
        &self,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> usize {
        self.flush_lpm_matching(maps, |v| v.expires_ns > 0)
    }

    fn flush_lpm_matching<F>(
        &self,
        maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
        pred: F,
    ) -> usize
    where
        F: Fn(&LpmRule) -> bool,
    {
        let Some((map4, map6)) = maps else {
            return 0;
        };
        let mut flushed = 0usize;
        match map4.entries() {
            Ok(entries4) => {
                for (k, v) in entries4 {
                    if pred(&v) {
                        match map4.remove(&k) {
                            Ok(()) => flushed += 1,
                            Err(e) => {
                                log::error!("quarantine: failed to flush IPv4 LPM entry: {e}")
                            }
                        }
                    }
                }
            }
            Err(e) => log::error!("quarantine: failed to iterate IPv4 LPM map during flush: {e}"),
        }
        match map6.entries() {
            Ok(entries6) => {
                for (k, v) in entries6 {
                    if pred(&v) {
                        match map6.remove(&k) {
                            Ok(()) => flushed += 1,
                            Err(e) => {
                                log::error!("quarantine: failed to flush IPv6 LPM entry: {e}")
                            }
                        }
                    }
                }
            }
            Err(e) => log::error!("quarantine: failed to iterate IPv6 LPM map during flush: {e}"),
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

    #[derive(Default)]
    struct MockLpm4(BTreeMap<crate::egress::LpmV4KeySpec, LpmRule>);
    impl EgressLpmV4Map for MockLpm4 {
        fn entries(&self) -> anyhow::Result<BTreeMap<crate::egress::LpmV4KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
        fn insert(
            &mut self,
            key: &crate::egress::LpmV4KeySpec,
            value: &LpmRule,
        ) -> anyhow::Result<()> {
            self.0.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &crate::egress::LpmV4KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockLpm6(BTreeMap<crate::egress::LpmV6KeySpec, LpmRule>);
    impl EgressLpmV6Map for MockLpm6 {
        fn entries(&self) -> anyhow::Result<BTreeMap<crate::egress::LpmV6KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
        fn insert(
            &mut self,
            key: &crate::egress::LpmV6KeySpec,
            value: &LpmRule,
        ) -> anyhow::Result<()> {
            self.0.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &crate::egress::LpmV6KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    #[test]
    fn sec_03_quarantine_lpm_refuses_to_shadow_permanent_cidr_deny() {
        let ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut m4 = MockLpm4::default();
        let mut m6 = MockLpm6::default();

        // Seed a permanent broad CIDR DENY (203.0.113.0/24, all ports/protos).
        let CompiledLpmKey::V4(broad_k) = compile_cidr_key("203.0.113.0/24", 0).unwrap() else {
            panic!("expected v4");
        };
        m4.0.insert(
            broad_k,
            LpmRule {
                deny: 1,
                generation: 1,
                expires_ns: 0,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            },
        );

        // Attempt to insert a port-scoped, TTL-bounded /32 inside 203.0.113.0/24.
        ctrl.insert_quarantine_lpm(
            "203.0.113.55",
            Some(443),
            99_000_000_000,
            Some((&mut m4, &mut m6)),
        );
        assert_eq!(
            m4.0.len(),
            1,
            "must NOT insert /32 that would shadow permanent /24 DENY"
        );

        // Uncovered IP must still be inserted normally.
        ctrl.insert_quarantine_lpm(
            "198.51.100.77",
            Some(443),
            99_000_000_000,
            Some((&mut m4, &mut m6)),
        );
        assert_eq!(
            m4.0.len(),
            2,
            "uncovered IP must still be quarantined in LPM"
        );
    }

    #[test]
    fn bug_01_armed_to_shadow_transition_does_not_orphan_expired_kernel_rules() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut map = MockPolicyMap::default();
        let p1 = propose_egress_containment("198.51.100.44", Some(443), "c2", 60);
        let d1 = ctrl.evaluate_proposal(&p1, 10_000_000_000, Some(&mut map));
        assert_eq!(d1.status, "armed_enforced");
        assert_eq!(map.entries.len(), 1);

        // Transition Armed -> Shadow without flushing, then evaluate another proposal after TTL expiry.
        ctrl.set_mode(QuarantineMode::Shadow);
        let p2 = propose_egress_containment("198.51.100.45", Some(80), "c2", 60);
        let _ = ctrl.evaluate_proposal(&p2, 200_000_000_000, None);

        // Reconcile must still see the kernel-synced expired rule and remove it from `map`!
        let removed = ctrl.reconcile_expired(200_000_000_000, Some(&mut map));
        assert_eq!(
            removed, 1,
            "expired kernel-synced rule must be reaped after Armed->Shadow"
        );
        assert!(
            map.entries.is_empty(),
            "kernel egress_policy map must not retain orphaned expired rule"
        );
    }

    #[test]
    fn bug_001_shadow_admitted_then_armed_refresh_reaps_on_armed_to_shadow() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Shadow);
        let mut map = MockPolicyMap::default();
        let p = propose_egress_containment("198.51.100.77", Some(443), "c2", 120);

        // 1. Admit in Shadow mode -> kernel_synced == false, not in kernel map.
        let d1 = ctrl.evaluate_proposal(&p, 1_000_000_000, None);
        assert_eq!(d1.status, "shadow_admitted");
        assert!(map.entries.is_empty());

        // 2. Transition to Armed and refresh same proposal -> writes to kernel map AND sets kernel_synced=true.
        ctrl.set_mode(QuarantineMode::Armed);
        let d2 = ctrl.evaluate_proposal(&p, 2_000_000_000, Some(&mut map));
        assert_eq!(d2.status, "already_quarantined_ttl_refreshed");
        assert_eq!(map.entries.len(), 1);

        // 3. Transition back to Shadow, then advance past expiry and admit another proposal
        // (triggers prune_expired_in_memory). Entry MUST remain tracked because kernel_synced==true.
        ctrl.set_mode(QuarantineMode::Shadow);
        let after_exp = 200_000_000_000u64;
        let other = propose_egress_containment("198.51.100.88", Some(443), "c2", 120);
        let _ = ctrl.evaluate_proposal(&other, after_exp, None);
        assert_eq!(
            ctrl.active_count(),
            2,
            "expired kernel_synced entry must NOT be silently pruned before reconcile_expired"
        );

        // 4. reconcile_expired removes the kernel map rule cleanly.
        let reaped = ctrl.reconcile_expired(after_exp, Some(&mut map));
        assert_eq!(reaped, 1);
        assert!(
            map.entries.is_empty(),
            "kernel DENY rule must not be orphaned after Shadow->Armed(refresh)->Shadow"
        );
    }

    #[test]
    fn finding_002_and_p2_01_lpm_protects_port_scoped_perm_deny_and_static_unquarantine() {
        let ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut map4 = MockLpm4::default();
        let mut map6 = MockLpm6::default();

        // Install a permanent port-443 DENY CIDR on 198.51.100.0/24.
        let perm_cidr = match compile_cidr_key("198.51.100.0/24", 0).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        map4.0.insert(
            perm_cidr,
            LpmRule {
                deny: 1,
                generation: 1,
                expires_ns: 0,
                port: 443u16.to_be(),
                proto: 6,
                pkt_enforce: 1,
                _pad: 0,
            },
        );

        // FINDING-002 / V9-L04: Timed quarantine on 198.51.100.55:80 over a permanent
        // port-443 DENY CIDR must widen to port=0 (all ports) so port 80 is quarantined
        // without shadowing/allowing the permanent port-443 DENY.
        ctrl.insert_quarantine_lpm(
            "198.51.100.55",
            Some(80),
            999_000_000_000,
            Some((&mut map4, &mut map6)),
        );
        assert_eq!(map4.0.len(), 2);
        assert!(
            map4.0
                .values()
                .any(|r| r.expires_ns > 0 && r.port == 0 && r.proto == 0),
            "timed /32 quarantine over different-port permanent DENY must widen to port=0/proto=0"
        );

        // P2-01: Install a permanent static /32 rule and a dynamic /32 rule.
        let perm_host = match compile_cidr_key("203.0.113.10/32", 0).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        map4.0.insert(
            perm_host,
            LpmRule {
                deny: 1,
                generation: 1,
                expires_ns: 0,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            },
        );
        ctrl.insert_quarantine_lpm(
            "203.0.113.20",
            None,
            999_000_000_000,
            Some((&mut map4, &mut map6)),
        );
        assert_eq!(map4.0.len(), 4);

        // remove_ip_lpm must refuse CIDR strings and refuse deleting permanent static /32 rules.
        assert_eq!(
            ctrl.remove_ip_lpm("198.51.100.0/24", Some((&mut map4, &mut map6))),
            0
        );
        assert_eq!(
            ctrl.remove_ip_lpm("203.0.113.10", Some((&mut map4, &mut map6))),
            0
        );
        assert!(map4.0.contains_key(&perm_cidr));
        assert!(map4.0.contains_key(&perm_host));

        // remove_ip_lpm still removes dynamic timed /32 entries cleanly.
        assert_eq!(
            ctrl.remove_ip_lpm("203.0.113.20", Some((&mut map4, &mut map6))),
            1
        );
        assert_eq!(map4.0.len(), 3);
    }

    #[test]
    fn rasa_104_003_armed_to_shadow_preserves_containment_and_dns_pins() {
        let ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut map4 = MockLpm4::default();
        let mut map6 = MockLpm6::default();

        // 1. Dynamic quarantine rule (generation < DNS_PIN_GENERATION_BASE)
        ctrl.insert_quarantine_lpm(
            "203.0.113.5",
            Some(4444),
            99_999,
            Some((&mut map4, &mut map6)),
        );
        // 2. DNS pin rule (generation >= DNS_PIN_GENERATION_BASE)
        let dns_k = match compile_cidr_key("203.0.113.6/32", 7).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        map4.0.insert(
            dns_k,
            LpmRule {
                deny: 1,
                generation: crate::wire_tap::DNS_PIN_GENERATION_BASE,
                expires_ns: 99_999,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            },
        );
        // 3. Containment catch-all (generation == u32::MAX)
        let contain_k = match compile_cidr_key("0.0.0.0/0", 0).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        map4.0.insert(
            contain_k,
            LpmRule {
                deny: 1,
                generation: u32::MAX,
                expires_ns: 99_999,
                port: 0,
                proto: 0,
                pkt_enforce: 1,
                _pad: 0,
            },
        );

        let flushed = ctrl.emergency_disarm_lpm(Some((&mut map4, &mut map6)));
        assert_eq!(
            flushed, 1,
            "only the quarantine rule must be flushed on Armed->Shadow"
        );
        assert!(
            map4.0.contains_key(&dns_k),
            "DNS pin must survive Armed->Shadow"
        );
        assert!(
            map4.0.contains_key(&contain_k),
            "containment must survive Armed->Shadow"
        );

        let flushed_all = ctrl.emergency_disarm_lpm_all(Some((&mut map4, &mut map6)));
        assert_eq!(
            flushed_all, 2,
            "EmergencyDisarm flushes all timed LPM rules"
        );
        assert!(map4.0.is_empty());

        // RASA-003 IPv6 proto widening: overlapping IPv6 DENY with different proto must widen proto to 0.
        let v6_k = match compile_cidr_key("2001:db8::/64", 0).unwrap() {
            CompiledLpmKey::V6(k) => k,
            _ => unreachable!(),
        };
        map6.0.insert(
            v6_k,
            LpmRule {
                deny: 1,
                generation: 1,
                expires_ns: 50_000,
                port: 0,
                proto: libc::IPPROTO_UDP as u8,
                pkt_enforce: 1,
                _pad: 0,
            },
        );
        ctrl.insert_quarantine_lpm(
            "2001:db8::1",
            Some(443),
            90_000,
            Some((&mut map4, &mut map6)),
        );
        let inserted_v6 = map6
            .0
            .iter()
            .find(|(k, _)| k.prefix_len == 192)
            .map(|(_, v)| *v)
            .expect("inserted v6 /128");
        assert_eq!(inserted_v6.proto, 0, "differing IPv6 proto must widen to 0");
        assert_eq!(inserted_v6.port, 0);
        assert_eq!(inserted_v6.expires_ns, 90_000);
    }

    fn armed_entry(ctrl: &mut QuarantineController, map: &mut MockPolicyMap, ip: &str) {
        let p = propose_egress_containment(ip, Some(443), "c2_beacon", 60);
        let d = ctrl.evaluate_proposal(&p, 1_000_000_000, Some(map));
        assert_eq!(d.status, "armed_enforced");
        assert_eq!(map.entries.len(), 1);
    }

    #[test]
    fn h04_armed_expired_entry_is_retained_when_map_handle_is_missing() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut map = MockPolicyMap::default();
        armed_entry(&mut ctrl, &mut map, "198.51.100.70");

        // Missing map handle: neither expiry nor disarm may drop the kernel-synced
        // entry, because the live kernel rule has not been removed.
        assert_eq!(ctrl.reconcile_expired(120_000_000_000, None), 0);
        assert_eq!(ctrl.active_count(), 1);
        assert_eq!(ctrl.emergency_disarm_all(None), 0);
        assert_eq!(ctrl.active_count(), 1);
        assert_eq!(ctrl.remove_ip("198.51.100.70", None), 0);
        assert_eq!(ctrl.active_count(), 1);

        // With a live handle the removal succeeds and memory converges.
        let removed = ctrl.reconcile_expired(120_000_000_000, Some(&mut map));
        assert_eq!(removed, 1);
        assert_eq!(ctrl.active_count(), 0);
        assert!(map.entries.is_empty());
    }

    #[test]
    fn h04_prune_and_collect_retains_kernel_synced_expired_entry() {
        let mut ctrl = QuarantineController::new(QuarantineMode::Armed);
        let mut map = MockPolicyMap::default();
        armed_entry(&mut ctrl, &mut map, "198.51.100.71");

        let targets = ctrl.prune_and_collect_shun_targets(120_000_000_000);
        assert!(
            targets.is_empty(),
            "expired entry must not be pushed to XDP"
        );
        assert_eq!(
            ctrl.active_count(),
            1,
            "kernel-synced entry must survive in-memory pruning until map removal"
        );
        assert_eq!(ctrl.reconcile_expired(120_000_000_000, Some(&mut map)), 1);
        assert_eq!(ctrl.active_count(), 0);
    }
}

//! net_defense.rs — Deep network anomaly detection, exfiltration asymmetry
//! analysis, and safety-guarded active egress containment proposals.
//!
//! Design invariants:
//! * Pure `std` + `serde` + `serde_json` — zero new Cargo dependencies.
//! * Strictly bounded state (`MAX_DEFENSE_ACTORS`, `MAX_TARGETS_PER_ACTOR`,
//!   30-second sliding recon window).
//! * Anti-self-lockout guardrails: containment proposals NEVER target
//!   loopback, link-local, multicast, unspecified, or private management IPs.
//! * Safe-by-default: proposals are advisory metadata attached to findings
//!   unless an operator explicitly arms cgroup egress enforcement.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::Serialize;

/// Maximum distinct actors tracked by the recon/scan detector.
const MAX_DEFENSE_ACTORS: usize = 2048;
/// Maximum recent `(ip, port)` targets retained per actor inside the window.
const MAX_TARGETS_PER_ACTOR: usize = 128;
/// Recon sliding window in nanoseconds (30 seconds).
const SCAN_WINDOW_NS: u64 = 30_000_000_000;
/// Minimum distinct ports on one destination IP to classify a vertical port scan.
const VERTICAL_SCAN_MIN_PORTS: usize = 12;
/// Minimum distinct destination IPs on one port to classify a horizontal sweep.
const HORIZONTAL_SWEEP_MIN_HOSTS: usize = 10;
/// Cooldown per actor+scan-class so a single scan does not flood findings (60s).
const SCAN_COOLDOWN_NS: u64 = 60_000_000_000;

/// Minimum outbound delta (10 MiB) before evaluating exfiltration asymmetry.
const EXFIL_MIN_TX_BYTES: u64 = 10 * 1024 * 1024;
/// Minimum outbound share `tx / (tx + rx)` for exfiltration asymmetry.
const EXFIL_MIN_ASYMMETRY_RATIO: f64 = 0.88;

/// High-risk C2, anonymization, or lateral-movement destination classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HighRiskEndpoint {
    pub risk_class: &'static str,
    pub mitre_technique: &'static str,
    pub rationale: &'static str,
}

fn is_loopback_or_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_unspecified()
            } else {
                v6.is_loopback() || v6.is_unspecified()
            }
        }
    }
}

/// Classify a non-loopback destination IP/port against known high-risk C2,
/// anonymization (Tor), reverse-shell, and lateral-movement ports.
pub fn classify_high_risk_endpoint(ip: &str, port: Option<u16>) -> Option<HighRiskEndpoint> {
    let port = port?;
    // R42-T1-04: Use canonical IP parsing so bracketed literals (`[::1]`) and
    // malformed zone IDs cannot bypass loopback/unspecified suppression.
    let parsed = crate::net_canon::parse_canonical_ip(ip)?;
    if is_loopback_or_unspecified(parsed) {
        return None;
    }
    match port {
        50050 => Some(HighRiskEndpoint {
            risk_class: "c2_teamserver_port",
            mitre_technique: "T1071.001",
            rationale: "outbound dial to default Cobalt Strike TeamServer port 50050",
        }),
        4444 | 4445 | 1337 | 31337 => Some(HighRiskEndpoint {
            risk_class: "reverse_shell_implant_port",
            mitre_technique: "T1571",
            rationale: "outbound dial to common reverse-shell / Metasploit / implant port",
        }),
        9001 | 9030 | 9050 | 9150 => Some(HighRiskEndpoint {
            risk_class: "tor_anonymization_port",
            mitre_technique: "T1090.003",
            rationale: "outbound dial to Tor OR/Dir/SOCKS anonymization relay port",
        }),
        2375 => Some(HighRiskEndpoint {
            risk_class: "unauthenticated_docker_api",
            mitre_technique: "T1610",
            rationale: "outbound dial to unauthenticated Docker Remote API port 2375",
        }),
        6667 | 6697 => Some(HighRiskEndpoint {
            risk_class: "irc_c2_channel",
            mitre_technique: "T1071",
            rationale: "outbound dial to IRC port commonly abused for lightweight C2 bots",
        }),
        _ => None,
    }
}

/// Detected network reconnaissance / scanning anomaly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconSignal {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub distinct_count: usize,
    pub anchor: String,
    pub window_secs: u64,
}

#[derive(Debug, Clone)]
struct DialTarget {
    ts_ns: u64,
    ip: String,
    port: u16,
}

#[derive(Debug, Default)]
struct ReconActorState {
    targets: VecDeque<DialTarget>,
    last_seen_ns: u64,
    last_vertical_ns: u64,
    last_horizontal_ns: u64,
}

/// Bounded per-actor network reconnaissance & port-scan detector.
#[derive(Debug, Default)]
pub struct NetworkDefenseEngine {
    actors: HashMap<(u32, Option<u64>), ReconActorState>,
}

impl NetworkDefenseEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe an outbound dial and return a [`ReconSignal`] when the actor
    /// crosses either the vertical port-scan or horizontal host-sweep threshold.
    pub fn observe_dial(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        ip: &str,
        port: Option<u16>,
        ts_ns: u64,
    ) -> Option<ReconSignal> {
        let port = port?;
        if ip.is_empty() || port == 0 {
            return None;
        }
        // R42-T1-04: Reject unparseable/malformed-zone IP strings instead of
        // inserting raw spellings into horizontal-scan state.
        let parsed = crate::net_canon::parse_canonical_ip(ip)?;
        if is_loopback_or_unspecified(parsed) {
            return None;
        }
        let canonical_ip = parsed.to_string();
        let ip = canonical_ip.as_str();

        let key = (pid, starttime);
        if !self.actors.contains_key(&key) && self.actors.len() >= MAX_DEFENSE_ACTORS {
            self.evict_stale(ts_ns);
        }

        let state = self.actors.entry(key).or_default();
        state.last_seen_ns = state.last_seen_ns.max(ts_ns);

        // Prune expired targets outside the 30s sliding window.
        if ts_ns > 0 {
            while let Some(front) = state.targets.front() {
                if front.ts_ns > 0 && ts_ns.saturating_sub(front.ts_ns) > SCAN_WINDOW_NS {
                    state.targets.pop_front();
                } else {
                    break;
                }
            }
        }

        // W8-M21: Move refreshed entries to the back of the VecDeque so front-based
        // sliding-window eviction strictly preserves monotonic timestamp order.
        if let Some(pos) = state
            .targets
            .iter()
            .position(|t| t.ip == ip && t.port == port)
        {
            if let Some(mut existing) = state.targets.remove(pos) {
                existing.ts_ns = existing.ts_ns.max(ts_ns);
                state.targets.push_back(existing);
            }
        } else {
            if state.targets.len() >= MAX_TARGETS_PER_ACTOR {
                state.targets.pop_front();
            }
            state.targets.push_back(DialTarget {
                ts_ns,
                ip: ip.to_string(),
                port,
            });
        }

        // 1. Vertical port scan: many distinct ports on the SAME destination IP.
        let ports_on_ip: HashSet<u16> = state
            .targets
            .iter()
            .filter(|t| t.ip == ip)
            .map(|t| t.port)
            .collect();
        if ports_on_ip.len() >= VERTICAL_SCAN_MIN_PORTS
            && cooldown_elapsed(state.last_vertical_ns, ts_ns)
        {
            state.last_vertical_ns = ts_ns;
            return Some(ReconSignal {
                kind: "vertical_port_scan",
                mitre_technique: "T1046",
                distinct_count: ports_on_ip.len(),
                anchor: ip.to_string(),
                window_secs: SCAN_WINDOW_NS / 1_000_000_000,
            });
        }

        // 2. Horizontal host sweep: many distinct IPs on the SAME destination port.
        let hosts_on_port: HashSet<&str> = state
            .targets
            .iter()
            .filter(|t| t.port == port)
            .map(|t| t.ip.as_str())
            .collect();
        if hosts_on_port.len() >= HORIZONTAL_SWEEP_MIN_HOSTS
            && cooldown_elapsed(state.last_horizontal_ns, ts_ns)
        {
            state.last_horizontal_ns = ts_ns;
            return Some(ReconSignal {
                kind: "horizontal_host_sweep",
                mitre_technique: "T1046",
                distinct_count: hosts_on_port.len(),
                anchor: format!("port:{port}"),
                window_secs: SCAN_WINDOW_NS / 1_000_000_000,
            });
        }

        None
    }

    fn evict_stale(&mut self, now_ns: u64) {
        if now_ns > 0 {
            self.actors.retain(|_, s| {
                s.last_seen_ns > 0 && now_ns.saturating_sub(s.last_seen_ns) <= SCAN_WINDOW_NS * 2
            });
        }
        if self.actors.len() >= MAX_DEFENSE_ACTORS {
            if let Some(oldest) = self
                .actors
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ns)
                .map(|(k, _)| *k)
            {
                self.actors.remove(&oldest);
            }
        }
    }
}

fn cooldown_elapsed(last_ns: u64, now_ns: u64) -> bool {
    if last_ns == 0 || now_ns == 0 {
        return last_ns == 0;
    }
    now_ns.saturating_sub(last_ns) >= SCAN_COOLDOWN_NS
}

// ── Data Exfiltration Asymmetry Analyzer ────────────────────────────────────

/// Assessment of suspicious outbound volume asymmetry over a cgroup tick.
#[derive(Debug, Clone, Serialize)]
pub struct ExfilAssessment {
    pub reason: &'static str,
    pub mitre_technique: &'static str,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub asymmetry_ratio: f64,
}

/// Evaluate outbound vs inbound byte deltas for potential data exfiltration
/// (MITRE T1041). Requires both substantial outbound volume (>= 10 MiB) and
/// strong one-way asymmetry (>= 88% outbound) to avoid flagging normal downloads
/// or balanced RPC workloads.
#[allow(dead_code)]
pub fn analyze_volume_exfil(tx_bytes: u64, rx_bytes: u64) -> Option<ExfilAssessment> {
    if tx_bytes < EXFIL_MIN_TX_BYTES {
        return None;
    }
    let total = tx_bytes.saturating_add(rx_bytes);
    if total == 0 {
        return None;
    }
    let ratio = tx_bytes as f64 / total as f64;
    if ratio < EXFIL_MIN_ASYMMETRY_RATIO {
        return None;
    }
    Some(ExfilAssessment {
        reason: "high_asymmetry_outbound_exfiltration",
        mitre_technique: "T1041",
        tx_bytes,
        rx_bytes,
        asymmetry_ratio: (ratio * 1000.0).round() / 1000.0,
    })
}

// ── Guarded Active Egress Containment Advisor ───────────────────────────────

/// Structured, anti-self-lockout egress containment proposal aligned with
/// `src/egress.rs` (`egress_policy` exact-destination DENY map).
#[derive(Debug, Clone, Serialize)]
pub struct ContainmentProposal {
    pub action: &'static str,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub recommended_ttl_secs: u64,
    pub reason: &'static str,
    pub safe_to_arm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safety_guard_note: Option<&'static str>,
}

fn check_ip_safety(ip: IpAddr) -> Option<&'static str> {
    match crate::net_canon::canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            if v4.is_loopback() || v4.is_unspecified() {
                Some("loopback/unspecified address refused by anti-self-lockout guard")
            } else if v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
                Some("link-local/multicast/broadcast address refused by anti-self-lockout guard")
            } else if v4.is_private() {
                Some("RFC1918 private address requires operator scope check before egress DENY")
            } else if is_cgnat {
                // W8-L18: Align with wire_tap.rs (RFC 6598 shared CGNAT space 100.64.0.0/10).
                Some(
                    "RFC6598 CGNAT shared address requires operator scope check before egress DENY",
                )
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_link_local {
                Some("non-global IPv6 address refused by anti-self-lockout guard")
            } else if is_ula {
                Some("IPv6 ULA private address requires operator scope check before egress DENY")
            } else {
                None
            }
        }
    }
}

/// Produce a safety-guarded egress block proposal for an external destination.
/// Refuses to mark loopback, link-local, multicast, unspecified, or private
/// RFC1918/ULA addresses as `safe_to_arm` so automated or operator containment
/// cannot trigger host self-lockout against local infrastructure.
pub fn propose_egress_containment(
    dest_ip: &str,
    dest_port: Option<u16>,
    reason: &'static str,
    recommended_ttl_secs: u64,
) -> ContainmentProposal {
    let host = dest_ip.split('%').next().unwrap_or(dest_ip);
    let safety_guard_note = match host.parse::<IpAddr>() {
        Err(_) => Some("unparseable IP literal; manual verification required before arming"),
        Ok(ip) => check_ip_safety(ip),
    };

    let safe_to_arm = safety_guard_note.is_none();
    ContainmentProposal {
        action: if safe_to_arm {
            "propose_cgroup_egress_deny"
        } else {
            "manual_review_only"
        },
        dest_ip: dest_ip.to_string(),
        dest_port,
        recommended_ttl_secs,
        reason,
        safe_to_arm,
        safety_guard_note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_risk_endpoints_classify_public_and_ignore_loopback() {
        let cs = classify_high_risk_endpoint("203.0.113.10", Some(50050)).unwrap();
        assert_eq!(cs.risk_class, "c2_teamserver_port");
        assert_eq!(cs.mitre_technique, "T1071.001");

        let tor = classify_high_risk_endpoint("198.51.100.7", Some(9050)).unwrap();
        assert_eq!(tor.risk_class, "tor_anonymization_port");

        assert!(classify_high_risk_endpoint("127.0.0.1", Some(50050)).is_none());
        assert!(classify_high_risk_endpoint("203.0.113.10", Some(443)).is_none());
    }

    #[test]
    fn detects_vertical_port_scan_and_horizontal_host_sweep() {
        let mut eng = NetworkDefenseEngine::new();
        let mut vertical = None;
        for p in 1000..1015u16 {
            let res = eng.observe_dial(
                42,
                Some(100),
                "198.51.100.20",
                Some(p),
                1_000_000_000 + u64::from(p) * 100_000_000,
            );
            if res.is_some() {
                vertical = res;
            }
        }
        let v = vertical.expect("12+ distinct ports on one host must trigger vertical_port_scan");
        assert_eq!(v.kind, "vertical_port_scan");
        assert_eq!(v.mitre_technique, "T1046");

        let mut horizontal = None;
        for host in 1..=12u8 {
            let ip = format!("198.51.100.{host}");
            let res = eng.observe_dial(
                99,
                Some(200),
                &ip,
                Some(22),
                10_000_000_000 + u64::from(host) * 100_000_000,
            );
            if res.is_some() {
                horizontal = res;
            }
        }
        let h =
            horizontal.expect("10+ distinct hosts on port 22 must trigger horizontal_host_sweep");
        assert_eq!(h.kind, "horizontal_host_sweep");
        assert_eq!(h.anchor, "port:22");
    }

    #[test]
    fn exfiltration_asymmetry_separates_uploads_from_balanced_traffic() {
        // 25 MiB out, 1 MiB in -> 96.2% outbound asymmetry -> flagged
        let exfil = analyze_volume_exfil(25 * 1024 * 1024, 1024 * 1024)
            .expect("25 MiB asymmetric outbound burst must be flagged");
        assert_eq!(exfil.mitre_technique, "T1041");
        assert!(exfil.asymmetry_ratio > 0.95);

        // Balanced 20 MiB out / 20 MiB in -> not flagged
        assert!(analyze_volume_exfil(20 * 1024 * 1024, 20 * 1024 * 1024).is_none());
        // Small 1 MiB out / 0 in -> below volume floor
        assert!(analyze_volume_exfil(1024 * 1024, 0).is_none());
    }

    #[test]
    fn containment_guard_allows_public_and_blocks_self_lockout_ips() {
        let public = propose_egress_containment("203.0.113.55", Some(443), "c2_beacon", 1800);
        assert!(public.safe_to_arm);
        assert_eq!(public.action, "propose_cgroup_egress_deny");

        let loopback = propose_egress_containment("127.0.0.1", Some(443), "c2_beacon", 1800);
        assert!(!loopback.safe_to_arm);
        assert_eq!(loopback.action, "manual_review_only");

        let rfc1918 = propose_egress_containment("10.0.0.5", Some(443), "c2_beacon", 1800);
        assert!(!rfc1918.safe_to_arm);
    }
}

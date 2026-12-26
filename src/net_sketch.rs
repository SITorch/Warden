//! Phase 4 (V3): Bounded per-node network telemetry sketch & cross-node
//! process-flow edge aggregator (`NetworkTelemetryDigest`).
//!
//! Designed for zero unbounded memory growth under DDoS or long uptime:
//! tracks at most `MAX_TRACKED_DESTS` destination keys and `MAX_TRACKED_EDGES`
//! process->destination edges per digest window, then resets cleanly.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::xdp::XdpStats;

pub const MAX_TRACKED_DESTS: usize = 512;
pub const MAX_TRACKED_EDGES: usize = 256;
pub const DIGEST_TOP_TALKERS: usize = 16;
pub const DIGEST_TOP_EDGES: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpDigestStats {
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
    pub rx_pps: u64,
    pub drop_pps: u64,
    pub uplink_saturation_pct: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopTalker {
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub comm: String,
    pub pid: u32,
    pub hits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessFlowEdge {
    pub pid: u32,
    pub comm: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub socket_cookie: u64,
    pub hits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTelemetryDigest {
    pub node_id: String,
    pub hostname: String,
    pub collected_at_unix: i64,
    pub interval_secs: u64,
    pub xdp: XdpDigestStats,
    pub top_talkers: Vec<TopTalker>,
    pub flow_edges: Vec<ProcessFlowEdge>,
    pub flood_suspect_ips: Vec<String>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct TalkerKey {
    dst_ip: String,
    dst_port: u16,
    proto: String,
    pid: u32,
    comm: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct EdgeKey {
    pid: u32,
    comm: String,
    dst_ip: String,
    dst_port: u16,
    proto: String,
    socket_cookie: u64,
}

#[derive(Debug, Default)]
pub struct NetSketchAggregator {
    talkers: HashMap<TalkerKey, (u64, u64)>,
    edges: HashMap<EdgeKey, (u64, u64)>,
    flood_suspects: HashMap<String, (u64, u64)>,
    seq: u64,
    prev_xdp: XdpStats,
}

impl NetSketchAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_flow(
        &mut self,
        pid: u32,
        comm: &str,
        dst_ip: &str,
        dst_port: u16,
        proto: &str,
        socket_cookie: u64,
    ) {
        if dst_ip.is_empty() {
            return;
        }
        // R17-T3-05: Canonicalize IPv4-mapped IPv6 once and share across both
        // `TalkerKey` and `EdgeKey` so heavy-hitter counters never split.
        let canon_ip = crate::net_canon::canonicalize_ip_str(dst_ip)
            .unwrap_or_else(|| dst_ip.to_string());
        let tk = TalkerKey {
            dst_ip: canon_ip.clone(),
            dst_port,
            proto: proto.to_string(),
            pid,
            comm: comm.to_string(),
        };
        // W8-L15: Replace first-N-wins saturation with bounded min-hit / oldest-seq
        // eviction so early single-hit benign churn cannot lock out later destinations.
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        if let Some((hits, last_seq)) = self.talkers.get_mut(&tk) {
            *hits = hits.saturating_add(1);
            *last_seq = seq;
        } else {
            if self.talkers.len() >= MAX_TRACKED_DESTS {
                if let Some(victim) = self
                    .talkers
                    .iter()
                    .min_by_key(|(_, &(h, s))| (h, s))
                    .map(|(k, _)| k.clone())
                {
                    self.talkers.remove(&victim);
                }
            }
            self.talkers.insert(tk, (1, seq));
        }

        let ek = EdgeKey {
            pid,
            comm: comm.to_string(),
            dst_ip: canon_ip,
            dst_port,
            proto: proto.to_string(),
            socket_cookie,
        };
        if let Some((hits, last_seq)) = self.edges.get_mut(&ek) {
            *hits = hits.saturating_add(1);
            *last_seq = seq;
        } else {
            if self.edges.len() >= MAX_TRACKED_EDGES {
                if let Some(victim) = self
                    .edges
                    .iter()
                    .min_by_key(|(_, &(h, s))| (h, s))
                    .map(|(k, _)| k.clone())
                {
                    self.edges.remove(&victim);
                }
            }
            self.edges.insert(ek, (1, seq));
        }
    }

    pub fn record_flood_suspect(&mut self, ip: IpAddr) {
        let ip = crate::net_canon::canonicalize_ip(ip);
        if ip.is_loopback() || ip.is_unspecified() {
            return;
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let key = ip.to_string();
        if let Some((cnt, last_seq)) = self.flood_suspects.get_mut(&key) {
            *cnt = cnt.saturating_add(1);
            *last_seq = seq;
        } else {
            if self.flood_suspects.len() >= 128 {
                if let Some(victim) = self
                    .flood_suspects
                    .iter()
                    .min_by_key(|(_, &(c, s))| (c, s))
                    .map(|(k, _)| k.clone())
                {
                    self.flood_suspects.remove(&victim);
                }
            }
            self.flood_suspects.insert(key, (1, seq));
        }
    }

    /// Build a bounded [`NetworkTelemetryDigest`] for the elapsed `interval_secs`
    /// and reset per-window accumulators.
    pub fn drain_digest(
        &mut self,
        node_id: &str,
        hostname: &str,
        collected_at_unix: i64,
        interval_secs: u64,
        cur_xdp: XdpStats,
        link_capacity_pps: u64,
    ) -> NetworkTelemetryDigest {
        let dt = interval_secs.max(1);
        let d_rx = cur_xdp.rx_total.saturating_sub(self.prev_xdp.rx_total);
        let d_drop = cur_xdp
            .total_dropped()
            .saturating_sub(self.prev_xdp.total_dropped());
        self.prev_xdp = cur_xdp;

        let rx_pps = d_rx / dt;
        let drop_pps = d_drop / dt;
        let cap = link_capacity_pps.max(1);
        let sat_pct = ((rx_pps.saturating_mul(100)) / cap).min(100) as u32;

        let mut talkers: Vec<TopTalker> = self
            .talkers
            .drain()
            .map(|(k, (hits, _))| TopTalker {
                ip: k.dst_ip,
                port: k.dst_port,
                proto: k.proto,
                comm: k.comm,
                pid: k.pid,
                hits,
            })
            .collect();
        talkers.sort_by_key(|b| std::cmp::Reverse(b.hits));
        talkers.truncate(DIGEST_TOP_TALKERS);

        let mut flow_edges: Vec<ProcessFlowEdge> = self
            .edges
            .drain()
            .map(|(k, (hits, _))| ProcessFlowEdge {
                pid: k.pid,
                comm: k.comm,
                dst_ip: k.dst_ip,
                dst_port: k.dst_port,
                proto: k.proto,
                socket_cookie: k.socket_cookie,
                hits,
            })
            .collect();
        flow_edges.sort_by_key(|b| std::cmp::Reverse(b.hits));
        flow_edges.truncate(DIGEST_TOP_EDGES);

        let mut suspects: Vec<(String, u64)> = self
            .flood_suspects
            .drain()
            .map(|(ip, (cnt, _))| (ip, cnt))
            .collect();
        suspects.sort_by_key(|b| std::cmp::Reverse(b.1));
        let flood_suspect_ips: Vec<String> =
            suspects.into_iter().take(32).map(|(ip, _)| ip).collect();

        NetworkTelemetryDigest {
            node_id: node_id.to_string(),
            hostname: hostname.to_string(),
            collected_at_unix,
            interval_secs: dt,
            xdp: XdpDigestStats {
                rx_total: cur_xdp.rx_total,
                pass_allowlist: cur_xdp.pass_allowlist,
                pass_normal: cur_xdp.pass_normal,
                shadow_would_drop: cur_xdp.shadow_would_drop,
                drop_shun: cur_xdp.drop_shun,
                drop_ratelimit: cur_xdp.drop_ratelimit,
                drop_malformed: cur_xdp.drop_malformed,
                tx_synack: cur_xdp.tx_synack,
                syn_cookie_ok: cur_xdp.syn_cookie_ok,
                drop_bad_cookie: cur_xdp.drop_bad_cookie,
                rx_pps,
                drop_pps,
                uplink_saturation_pct: sat_pct,
            },
            top_talkers: talkers,
            flow_edges,
            flood_suspect_ips,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sketch_aggregator_bounds_cardinality_and_computes_pps_saturation() {
        let mut agg = NetSketchAggregator::new();
        for i in 0..700u32 {
            agg.record_flow(
                100 + (i % 4),
                "worker",
                &format!("198.51.100.{}", i % 250),
                443,
                "tcp",
                u64::from(i) + 1,
            );
        }
        agg.record_flood_suspect("203.0.113.55".parse().expect("ip"));
        agg.record_flood_suspect("127.0.0.1".parse().expect("lo"));

        let s1 = XdpStats {
            rx_total: 100_000,
            drop_shun: 25_000,
            ..Default::default()
        };
        let d = agg.drain_digest("node-1", "edge-a", 1_700_000_000, 10, s1, 20_000);
        assert!(d.top_talkers.len() <= DIGEST_TOP_TALKERS);
        assert!(d.flow_edges.len() <= DIGEST_TOP_EDGES);
        assert_eq!(d.xdp.rx_pps, 10_000);
        assert_eq!(d.xdp.drop_pps, 2_500);
        assert_eq!(d.xdp.uplink_saturation_pct, 50);
        assert_eq!(d.flood_suspect_ips, vec!["203.0.113.55".to_string()]);
    }

    #[test]
    fn distinct_processes_and_socket_cookies_are_never_conflated() {
        let mut agg = NetSketchAggregator::new();
        agg.record_flow(100, "curl", "1.1.1.1", 443, "tcp", 11);
        agg.record_flow(200, "python3", "1.1.1.1", 443, "tcp", 22);
        agg.record_flow(100, "curl", "1.1.1.1", 443, "tcp", 33);

        let digest = agg.drain_digest(
            "node-1",
            "host-1",
            1_700_000_000,
            10,
            XdpStats::default(),
            1_000_000,
        );
        assert_eq!(
            digest.top_talkers.len(),
            2,
            "distinct PIDs must not merge into first PID"
        );
        assert_eq!(
            digest.flow_edges.len(),
            3,
            "distinct socket_cookies must not overwrite each other"
        );
    }

    #[test]
    fn r17_t3_05_talker_key_canonicalizes_ipv4_mapped_ipv6() {
        let mut s = NetSketchAggregator::default();
        s.record_flow(100, "curl", "203.0.113.5", 443, "tcp", 1);
        s.record_flow(100, "curl", "::ffff:203.0.113.5", 443, "tcp", 2);
        assert_eq!(
            s.talkers.len(),
            1,
            "IPv4 and ::ffff:IPv4 must coalesce into a single TalkerKey"
        );
        let (&hits, _) = s
            .talkers
            .values()
            .next()
            .map(|(h, seq)| (h, seq))
            .unwrap();
        assert_eq!(hits, 2);
    }
}

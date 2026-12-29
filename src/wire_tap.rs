//! wire_tap.rs — Pure-Rust, zero-unsafe Phase 2 V3 decoder for the kernel
//! `wire_meta_ring` channel, QUIC Initial metadata parser, RFC 1035 loop-safe
//! DNS Answer/TTL extractor, and DNS-Pinned Dynamic Egress (`LPM_TRIE`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::egress::{
    compile_cidr_key, lpm_v4_key_covers, lpm_v6_key_covers, CompiledLpmKey, EgressLpmV4Map,
    EgressLpmV6Map, LpmRule,
};

/// Fixed binary record size emitted by `bpf/warden.bpf.c` (`struct warden_wire_meta`).
pub const WIRE_META_RECORD_BYTES: usize = 1088;
/// Maximum payload bytes copied from the kernel per wire metadata record (V9-H02).
pub const WIRE_MAX_PAYLOAD: usize = 1024;
/// Flag bit in `warden_wire_meta.flags` when kernel wire payload exceeded `WIRE_MAX_PAYLOAD`.
pub const WIRE_FLAG_TRUNCATED: u32 = 0x1;
/// Config slot index (`CFG_WIRE_TAP_EMIT` in `bpf/warden.h`).
pub const CFG_WIRE_TAP_EMIT: u32 = 17;
/// Counter slots (`WARDEN_WIRE_STATS` in `bpf/warden.h`).
pub const WIRE_STAT_SLOTS: usize = 6;
/// Hard cap on dynamically pinned FQDN->IP entries tracked in userspace.
const MAX_PINNED_IPS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireProtoHint {
    DnsEgress = 1,
    DnsIngress = 2,
    TlsHello = 3,
    QuicInitial = 4,
}

impl WireProtoHint {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::DnsEgress),
            2 => Some(Self::DnsIngress),
            3 => Some(Self::TlsHello),
            4 => Some(Self::QuicInitial),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsEgress => "dns_egress",
            Self::DnsIngress => "dns_ingress",
            Self::TlsHello => "tls_hello",
            Self::QuicInitial => "quic_initial",
        }
    }
}

/// Decoded kernel wire metadata record (`struct warden_wire_meta`, 1088 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireMetaRecord {
    pub socket_cookie: u64,
    pub cgroup_id: u64,
    pub ts_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub family: u16,
    pub proto: u8,
    pub hint: WireProtoHint,
    pub sport: u16,
    pub dport: u16,
    pub peer_ip: IpAddr,
    /// Original L7 wire length reported by kernel (0 if legacy/unset).
    pub wire_len: u16,
    /// True when the kernel truncated L7 bytes beyond `WIRE_MAX_PAYLOAD` (V9-H02).
    pub truncated: bool,
    pub payload: Vec<u8>,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u16_be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

impl WireMetaRecord {
    /// Decode a raw `wire_meta_ring` frame strictly within bounds.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < WIRE_META_RECORD_BYTES {
            return None;
        }
        let socket_cookie = read_u64_le(bytes, 0)?;
        let cgroup_id = read_u64_le(bytes, 8)?;
        let ts_ns = read_u64_le(bytes, 16)?;
        let pid = read_u32_le(bytes, 24)?;
        let uid = read_u32_le(bytes, 28)?;
        let family = read_u16_le(bytes, 32)?;
        let proto = *bytes.get(34)?;
        let hint = WireProtoHint::from_u8(*bytes.get(35)?)?;
        let sport = read_u16_be(bytes, 36)?;
        let dport = read_u16_be(bytes, 38)?;

        let peer_slice = bytes.get(40..56)?;
        let peer_ip = match i32::from(family) {
            libc::AF_INET => {
                let raw4: [u8; 4] = peer_slice.get(0..4)?.try_into().ok()?;
                IpAddr::V4(Ipv4Addr::from(raw4))
            }
            libc::AF_INET6 => {
                let raw6: [u8; 16] = peer_slice.try_into().ok()?;
                let v6 = Ipv6Addr::from(raw6);
                crate::net_canon::canonicalize_ip(IpAddr::V6(v6))
            }
            _ => return None,
        };

        let payload_len = usize::from(read_u16_le(bytes, 56)?);
        if payload_len == 0 || payload_len > WIRE_MAX_PAYLOAD {
            return None;
        }
        // bytes 58..60 = wire_len, bytes 60..64 = flags, bytes 64..1088 = payload
        let wire_len = read_u16_le(bytes, 58)?;
        let flags = read_u32_le(bytes, 60)?;
        let truncated = (flags & WIRE_FLAG_TRUNCATED) != 0
            || (wire_len > 0 && usize::from(wire_len) > payload_len);
        let payload = bytes.get(64..64 + payload_len)?.to_vec();

        Some(Self {
            socket_cookie,
            cgroup_id,
            ts_ns,
            pid,
            uid,
            family,
            proto,
            hint,
            sport,
            dport,
            peer_ip,
            wire_len,
            truncated,
            payload,
        })
    }
}

/// Aggregated kernel statistics from `wire_meta_stats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WireTapStats {
    pub submitted: u64,
    pub dropped: u64,
    pub dns_packets: u64,
    pub tls_hellos: u64,
    pub quic_initials: u64,
    pub sock_updates: u64,
}

/// One resolved IP + TTL extracted from a DNS Answer RR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResolvedIp {
    pub ip: IpAddr,
    pub ttl_secs: u32,
}

/// Maximum dynamic TTL (seconds) for DNS-pinned egress LPM rules (10 minutes, H-1).
pub const MAX_DNS_PIN_TTL_SECS: u64 = 600;

/// Extracted DNS Question + Answer records from a raw DNS wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerSet {
    pub txid: u16,
    pub qname: String,
    pub rcode: u8,
    pub is_response: bool,
    pub answers: Vec<DnsResolvedIp>,
}

/// Decode a compressed RFC 1035 domain name safely (bounded pointer hops <= 8).
fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut hops = 0usize;

    loop {
        if hops > 8 || labels.len() > 64 {
            return None;
        }
        let len = *pkt.get(pos)?;
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *pkt.get(pos + 1)?;
            let ptr = usize::from(((u16::from(len & 0x3F)) << 8) | u16::from(b2));
            // R33-T2-03: Reject compression pointers targeting the 12-byte DNS header.
            if ptr < 12 || ptr >= pkt.len() || ptr == pos {
                return None;
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let llen = usize::from(len);
        pos += 1;
        let slice = pkt.get(pos..pos + llen)?;
        if slice
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && *b != b'-' && *b != b'_')
        {
            return None;
        }
        labels.push(std::str::from_utf8(slice).ok()?.to_ascii_lowercase());
        pos += llen;
        if !jumped {
            end_pos = pos;
        }
    }
    if labels.is_empty() {
        return None;
    }
    let name = labels.join(".");
    if name.len() > 253 {
        return None;
    }
    Some((name, end_pos))
}

/// Extract DNS query domain, response code, and `A`/`AAAA` answers with TTLs.
/// Handles raw UDP DNS and TCP DNS (with 2-byte length prefix when `proto == IPPROTO_TCP`).
/// W8-HI-13: Stateful per-flow TCP DNS stream reassembler (RFC 1035 §4.2.2 + RFC 7766).
/// Buffers arbitrarily split 2-byte length prefixes and payloads across TCP segments
/// and extracts all complete pipelined DNS messages from a single segment or stream.
///
/// Direction is part of the stream key explicitly (rather than folded into the
/// opaque socket cookie), so egress queries and ingress responses with the same
/// cookie never share or corrupt each other's reassembly buffer.
#[derive(Debug, Default)]
pub struct TcpDnsStreamAssembler {
    streams: HashMap<(u64, IpAddr, u64, bool), TcpDnsStreamBuf>,
}

#[derive(Debug)]
struct TcpDnsStreamBuf {
    buf: Vec<u8>,
    last_ts_ns: u64,
}

impl TcpDnsStreamAssembler {
    const MAX_STREAMS: usize = 512;
    /// RFC 1035 §4.2.2 maximum TCP DNS frame: 2-byte length prefix (65,535
    /// max payload) + 65,535 payload bytes. Anything smaller truncates valid
    /// large DNS messages and desynchronizes the stream.
    const MAX_STREAM_BYTES: usize = u16::MAX as usize + 2;
    /// Aggregate retained reassembly budget across all streams (4 MiB).
    /// When exceeded, the oldest stream buffer is evicted first; a stream may
    /// still hold at most one maximum-size partial frame. Per-stream buffers
    /// are bounded by `MAX_STREAM_BYTES` (65,537 bytes) and stream count by
    /// `MAX_STREAMS` (512); this total cap keeps worst-case memory bounded well
    /// below `512 * 65,537` (~32 MiB).
    const MAX_TOTAL_STREAM_BYTES: usize = 4 * 1024 * 1024;
    const IDLE_TTL_NS: u64 = 30_000_000_000;

    pub fn new() -> Self {
        Self::default()
    }

    fn evict_for_budget(&mut self, incoming: usize) {
        let mut total: usize = self.streams.values().map(|s| s.buf.len()).sum();
        while total.saturating_add(incoming) > Self::MAX_TOTAL_STREAM_BYTES {
            let Some(oldest_k) = self
                .streams
                .iter()
                .min_by_key(|(_, v)| v.last_ts_ns)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = self.streams.remove(&oldest_k) {
                total = total.saturating_sub(removed.buf.len());
            }
        }
    }

    fn make_room_for_stream(&mut self, key: (u64, IpAddr, u64, bool), ts_ns: u64) {
        if self.streams.contains_key(&key) || self.streams.len() < Self::MAX_STREAMS {
            return;
        }
        self.streams
            .retain(|_, s| ts_ns.saturating_sub(s.last_ts_ns) <= Self::IDLE_TTL_NS);
        while self.streams.len() >= Self::MAX_STREAMS {
            let Some(oldest_k) = self
                .streams
                .iter()
                .min_by_key(|(_, v)| v.last_ts_ns)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.streams.remove(&oldest_k);
        }
    }

    /// Drain every complete frame currently in `buf`. A declared length below
    /// the 12-byte DNS header minimum is invalid framing: consume that declared
    /// frame (or wait for its bounded <=13 bytes) and continue, so a malformed
    /// prefix cannot leave later pipelined frames silently misaligned.
    fn drain_complete_frames(buf: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
        loop {
            if buf.len() < 2 {
                break;
            }
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            let frame_total = 2 + msg_len;
            if msg_len < 12 {
                if buf.len() < frame_total {
                    break;
                }
                buf.drain(..frame_total);
                continue;
            }
            if buf.len() < frame_total {
                break;
            }
            out.push(buf[2..frame_total].to_vec());
            buf.drain(..frame_total);
        }
        // Defense-in-depth: with u16 framing a pending partial frame can never
        // exceed MAX_STREAM_BYTES; if internal state ever did, fail closed by
        // clearing rather than growing without bound.
        if buf.len() > Self::MAX_STREAM_BYTES {
            buf.clear();
        }
    }

    fn push_frames_for_dir(
        &mut self,
        ingress: bool,
        socket_cookie: u64,
        peer_ip: IpAddr,
        cgroup_id: u64,
        chunk: &[u8],
        ts_ns: u64,
    ) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let key = (socket_cookie, peer_ip, cgroup_id, ingress);
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < chunk.len() {
            let remaining = chunk.len() - offset;
            self.evict_for_budget(remaining.min(Self::MAX_STREAM_BYTES));
            self.make_room_for_stream(key, ts_ns);
            let entry = self.streams.entry(key).or_insert_with(|| TcpDnsStreamBuf {
                buf: Vec::with_capacity(512),
                last_ts_ns: ts_ns,
            });
            if ts_ns.saturating_sub(entry.last_ts_ns) > Self::IDLE_TTL_NS {
                entry.buf.clear();
            }
            entry.last_ts_ns = ts_ns;
            let room = Self::MAX_STREAM_BYTES.saturating_sub(entry.buf.len());
            if room == 0 {
                // Buffer is full and no complete frame could be drained; drop stalled state.
                entry.buf.clear();
                self.streams.remove(&key);
                break;
            }
            let take = room.min(chunk.len() - offset);
            entry.buf.extend_from_slice(&chunk[offset..offset + take]);
            offset += take;
            Self::drain_complete_frames(&mut entry.buf, &mut out);
            if entry.buf.is_empty() {
                self.streams.remove(&key);
            }
        }
        out
    }

    /// Feed a TCP DNS chunk for `(socket_cookie, peer_ip, cgroup_id)` and return
    /// all complete `DnsAnswerSet` frames decoded from the reassembled stream.
    ///
    /// Compatibility wrapper retained for crate-level callers/tests; the daemon
    /// routes through the direction-aware `push_tcp_chunk_for_dir`.
    #[allow(dead_code)]
    pub fn push_tcp_chunk(
        &mut self,
        socket_cookie: u64,
        peer_ip: IpAddr,
        cgroup_id: u64,
        chunk: &[u8],
        ts_ns: u64,
    ) -> Vec<DnsAnswerSet> {
        self.push_tcp_chunk_for_dir(false, socket_cookie, peer_ip, cgroup_id, chunk, ts_ns)
    }

    /// Direction-aware TCP DNS answer reassembly. `ingress == true` keys
    /// DNS responses separately from egress queries sharing a socket cookie.
    pub fn push_tcp_chunk_for_dir(
        &mut self,
        ingress: bool,
        socket_cookie: u64,
        peer_ip: IpAddr,
        cgroup_id: u64,
        chunk: &[u8],
        ts_ns: u64,
    ) -> Vec<DnsAnswerSet> {
        self.push_frames_for_dir(ingress, socket_cookie, peer_ip, cgroup_id, chunk, ts_ns)
            .into_iter()
            .filter_map(|frame| parse_dns_answers(&frame, 17))
            .collect()
    }

    /// W8-HI-13: Reassemble raw TCP/53 DNS frames (queries OR responses) across
    /// arbitrary split 2-byte length prefixes and RFC 7766 pipelined segments so
    /// userspace DPI / DGA / tunneling / domain IoC matching inspects every frame.
    ///
    /// Compatibility wrapper retained for crate-level callers/tests; the daemon
    /// routes through the direction-aware `push_tcp_raw_frames_for_dir`.
    #[allow(dead_code)]
    pub fn push_tcp_raw_frames(
        &mut self,
        socket_cookie: u64,
        peer_ip: IpAddr,
        cgroup_id: u64,
        chunk: &[u8],
        ts_ns: u64,
    ) -> Vec<Vec<u8>> {
        self.push_tcp_raw_frames_for_dir(false, socket_cookie, peer_ip, cgroup_id, chunk, ts_ns)
    }

    /// Direction-aware raw TCP DNS frame reassembly; direction is part of the
    /// reassembly key so ingress and egress stream state never collides.
    pub fn push_tcp_raw_frames_for_dir(
        &mut self,
        ingress: bool,
        socket_cookie: u64,
        peer_ip: IpAddr,
        cgroup_id: u64,
        chunk: &[u8],
        ts_ns: u64,
    ) -> Vec<Vec<u8>> {
        self.push_frames_for_dir(ingress, socket_cookie, peer_ip, cgroup_id, chunk, ts_ns)
    }
}

pub fn parse_dns_answers(raw: &[u8], proto: u8) -> Option<DnsAnswerSet> {
    let pkt = if proto == libc::IPPROTO_TCP as u8 && raw.len() >= 14 {
        let tcp_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        let rest = raw.get(2..)?;
        if tcp_len >= 12 && tcp_len <= rest.len() {
            &rest[..tcp_len]
        } else {
            rest
        }
    } else {
        raw
    };

    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let ancount = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
    // W8-H07: Never drop the entire DNS response when ancount > 32; parse up to
    // 64 answer records and resolve CNAME chains in two passes so CNAME-after-A
    // ordering cannot bypass armed dns_pin_enforce.
    if qdcount != 1 {
        return None;
    }

    let (qname, after_q) = read_dns_name(pkt, 12)?;
    let mut cursor = after_q.checked_add(4)?; // QTYPE (2) + QCLASS (2)

    let mut valid_owners = std::collections::HashSet::new();
    valid_owners.insert(qname.to_ascii_lowercase());

    let mut answers = Vec::new();
    if is_response {
        let mut cnames: Vec<(String, String)> = Vec::new();
        let mut addr_rrs: Vec<(String, DnsResolvedIp)> = Vec::new();
        // RASA-045: Scan up to 256 Answer RRs while capping address RRs separately
        // at 64, so CNAME/TXT/RRSIG padding cannot push trailing A/AAAA out of sight.
        let rr_limit = ancount.min(256);
        for _ in 0..rr_limit {
            let Some((rr_owner, after_name)) = read_dns_name(pkt, cursor) else {
                break;
            };
            let owner_lc = rr_owner.to_ascii_lowercase();
            let Some(hdr_end) = after_name.checked_add(10) else {
                break;
            };
            if hdr_end > pkt.len() {
                break;
            }
            let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
            let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
            let ttl = u32::from_be_bytes([
                pkt[after_name + 4],
                pkt[after_name + 5],
                pkt[after_name + 6],
                pkt[after_name + 7],
            ]);
            let rdlen = usize::from(u16::from_be_bytes([
                pkt[after_name + 8],
                pkt[after_name + 9],
            ]));
            let Some(rdata_end) = hdr_end.checked_add(rdlen) else {
                break;
            };
            if rdata_end > pkt.len() {
                break;
            }
            let rdata = &pkt[hdr_end..rdata_end];
            if rclass == 1 {
                match (rtype, rdlen) {
                    (5, _) => {
                        if let Some((cname_target, cname_end)) =
                            read_dns_name(&pkt[..rdata_end], hdr_end)
                        {
                            if cname_end <= rdata_end {
                                cnames.push((owner_lc, cname_target.to_ascii_lowercase()));
                            }
                        }
                    }
                    (1, 4) if addr_rrs.len() < 64 => {
                        let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                        addr_rrs.push((owner_lc, DnsResolvedIp { ip, ttl_secs: ttl }));
                    }
                    (28, 16) if addr_rrs.len() < 64 => {
                        if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                            let ip = crate::net_canon::canonicalize_ip(IpAddr::V6(Ipv6Addr::from(
                                octets,
                            )));
                            addr_rrs.push((owner_lc, DnsResolvedIp { ip, ttl_secs: ttl }));
                        }
                    }
                    _ => {}
                }
            }
            cursor = rdata_end;
        }
        // Pass 2: Fixed-point CNAME expansion (order-independent, bounded to 32 owners).
        for _ in 0..16 {
            let mut added = false;
            for (owner, target) in &cnames {
                if valid_owners.len() >= 32 {
                    break;
                }
                if valid_owners.contains(owner) && valid_owners.insert(target.clone()) {
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        // Pass 3: Emit all A/AAAA records owned by any name in the resolved CNAME graph.
        for (owner, rr) in addr_rrs {
            if valid_owners.contains(&owner) {
                answers.push(rr);
            }
        }
    }

    Some(DnsAnswerSet {
        txid,
        qname,
        rcode,
        is_response,
        answers,
    })
}

/// Extracted metadata from a QUIC Initial long-header packet (RFC 9000 / 9369).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuicInitialMeta {
    pub version: u32,
    pub dcid_hex: String,
    pub scid_len: u8,
}

/// Safely decode a QUIC long-header Initial packet without allocating unboundedly.
#[allow(dead_code)]
pub fn parse_quic_initial(pkt: &[u8]) -> Option<QuicInitialMeta> {
    if pkt.len() < 7 {
        return None;
    }
    let first = pkt[0];
    // Long header bit (0x80).
    if (first & 0x80) == 0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if version == 0 {
        return None;
    }
    // W8-HI-14: QUIC v1 (RFC 9000) uses packet type 0b00 for Initial,
    // whereas QUIC v2 (RFC 9369, version 0x6b3343cf) uses packet type 0b01.
    let pkt_type = (first & 0x30) >> 4;
    let is_initial = if version == 0x6b33_43cf {
        pkt_type == 1
    } else {
        pkt_type == 0
    };
    if !is_initial {
        return None;
    }
    let dcid_len = usize::from(*pkt.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    let dcid_end = 6 + dcid_len;
    let dcid = pkt.get(6..dcid_end)?;
    let scid_len = *pkt.get(dcid_end)?;
    if usize::from(scid_len) > 20 || dcid_end + 1 + usize::from(scid_len) > pkt.len() {
        return None;
    }
    Some(QuicInitialMeta {
        version,
        dcid_hex: crate::hmac::hex(dcid),
        scid_len,
    })
}

/// Match `fqdn` against exact domain or `*.suffix` pattern (case-insensitive).
pub fn domain_matches_pattern(fqdn: &str, pattern: &str) -> bool {
    let host = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        host == suffix || (host.len() > suffix.len() && host.ends_with(&format!(".{suffix}")))
    } else {
        host == pat
    }
}

/// Distinct generation band for DNS-pinned rules so quarantine `emergency_disarm_lpm`
/// (which uses `1..DNS_PIN_GENERATION_BASE`) and containment (`u32::MAX`) never
/// collide with or accidentally flush DNS pins.
pub const DNS_PIN_GENERATION_BASE: u32 = 0x8000_0000;

/// Result of evaluating a resolved FQDN against `[dpi].dns_pin_*` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPinOutcome {
    pub domain: String,
    pub pinned_ips: Vec<IpAddr>,
    pub skipped_protected: usize,
    pub enforced: bool,
    pub ttl_secs: u64,
}

/// Dynamically pins resolved FQDN IPs into `egress_lpm_v4|v6` with kernel TTL expiry.
///
/// Anti-Self-DoS invariants (H-1):
/// - Requires a valid non-zero `cgroup_id` (pins strictly per-cgroup, never host-wide `cgid=0`).
/// - When `enforce` is true, requires source IP to match `trusted_resolvers`.
/// - Caps pin TTL strictly at [`MAX_DNS_PIN_TTL_SECS`] (600s max, never 24h).
/// - Never overwrites explicit allow (`deny == 0`) or static (`expires_ns == 0`) LPM rules.
#[derive(Debug, Default)]
pub struct DnsPinnedPolicyEngine {
    pin_deny: Vec<String>,
    pin_allow: Vec<String>,
    enforce: bool,
    protected_ips: HashSet<IpAddr>,
    trusted_resolvers: HashSet<IpAddr>,
    /// Map `(cgroup_id, IP) -> expires_ns` for bounding total dynamic pins.
    active_pins: HashMap<(u64, IpAddr), u64>,
    /// R27-T2-01: (base_domain, insert_seq) per active pin so eviction targets
    /// the highest-cardinality domain bucket (FIFO) instead of attacker DNS TTL.
    active_pin_meta: HashMap<(u64, IpAddr), (String, u64)>,
    pin_seq: u64,
    generation: u32,
    /// V9-H02: Count of truncated DNS wire responses observed (`wire_len > payload.len()`).
    truncated_dns_responses: u64,
    /// R39-T2-05: Per-instance warning throttle timestamps (nanoseconds).
    last_unverified_warn_ns: u64,
    last_evasion_warn_ns: u64,
}

impl DnsPinnedPolicyEngine {
    pub fn new(pin_deny: Vec<String>, pin_allow: Vec<String>, enforce: bool) -> Self {
        Self {
            pin_deny,
            pin_allow,
            enforce,
            protected_ips: HashSet::new(),
            trusted_resolvers: HashSet::new(),
            active_pins: HashMap::new(),
            active_pin_meta: HashMap::new(),
            pin_seq: 0,
            generation: DNS_PIN_GENERATION_BASE,
            truncated_dns_responses: 0,
            last_unverified_warn_ns: 0,
            last_evasion_warn_ns: 0,
        }
    }

    /// V9-H02: Record a truncated DNS wire response (`wire_len > payload.len()`)
    /// so operators receive structured truncation telemetry instead of silent loss.
    pub fn record_dns_truncation(&mut self, rec: &WireMetaRecord) -> bool {
        if rec.truncated || (rec.wire_len > 0 && usize::from(rec.wire_len) > rec.payload.len()) {
            self.truncated_dns_responses = self.truncated_dns_responses.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// V9-H02: Total truncated DNS wire responses observed since startup.
    pub fn truncated_dns_count(&self) -> u64 {
        self.truncated_dns_responses
    }

    #[inline]
    fn canonicalize_ip(ip: IpAddr) -> IpAddr {
        crate::net_canon::canonicalize_ip(ip)
    }

    /// Populate `trusted_resolvers` from explicit config entries or `/etc/resolv.conf`.
    /// Each trusted resolver is also automatically added to `protected_ips`.
    pub fn load_trusted_resolvers(&mut self, configured: &[String]) {
        self.trusted_resolvers.clear();
        for raw in configured {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                let canon = Self::canonicalize_ip(ip);
                self.trusted_resolvers.insert(canon);
                self.protected_ips.insert(canon);
            }
        }
        if self.trusted_resolvers.is_empty() {
            if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
                for line in resolv.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("nameserver") {
                        if let Some(tok) = rest.split_whitespace().next() {
                            if let Ok(ip) = tok.parse::<IpAddr>() {
                                let canon = Self::canonicalize_ip(ip);
                                self.trusted_resolvers.insert(canon);
                                self.protected_ips.insert(canon);
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn clear_protected_ips(&mut self) {
        self.protected_ips.clear();
    }

    pub fn protect_ip(&mut self, raw: &str) {
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            self.protected_ips.insert(Self::canonicalize_ip(ip));
        }
    }

    pub fn reload(&mut self, pin_deny: Vec<String>, pin_allow: Vec<String>, enforce: bool) {
        self.pin_deny = pin_deny;
        self.pin_allow = pin_allow;
        self.enforce = enforce;
        if !enforce {
            self.active_pins.clear();
            // R33-T2-01: Keep active_pin_meta in lockstep with active_pins on reload.
            self.active_pin_meta.clear();
        }
        self.generation =
            if self.generation >= u32::MAX - 1 || self.generation < DNS_PIN_GENERATION_BASE {
                DNS_PIN_GENERATION_BASE
            } else {
                self.generation + 1
            };
    }

    fn is_protected_or_local(ip: IpAddr, protected: &HashSet<IpAddr>) -> bool {
        let canon = Self::canonicalize_ip(ip);
        if protected.contains(&canon) {
            return true;
        }
        match canon {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
                                                                   // SEC-04: Never let an external DNS answer pin RFC1918 / CGNAT
                                                                   // internal infrastructure addresses into a cgroup DENY rule.
                v4.is_loopback()
                    || v4.is_private()
                    || is_cgnat
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_link_local()
            }
            IpAddr::V6(v6) => {
                let s0 = v6.segments()[0];
                let is_ula = (s0 & 0xfe00) == 0xfc00; // fc00::/7
                v6.is_loopback()
                    || is_ula
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || ((s0 & 0xffc0) == 0xfe80)
            }
        }
    }

    /// True when `domain` matches `pin_deny` without matching `pin_allow`.
    pub fn is_denied_domain(&self, domain: &str) -> bool {
        !self.pin_deny.is_empty()
            && !self
                .pin_allow
                .iter()
                .any(|pat| domain_matches_pattern(domain, pat))
            && self
                .pin_deny
                .iter()
                .any(|pat| domain_matches_pattern(domain, pat))
    }

    /// Evaluate resolved DNS answers against FQDN pin rules, scoped strictly to
    /// the requesting `cgroup_id` and verified resolver `src_ip` (H-1).
    pub fn apply_dns_answers_scoped(
        &mut self,
        src_ip: IpAddr,
        cgroup_id: u64,
        answers: &DnsAnswerSet,
        now_ns: u64,
        mut maps: Option<(&mut dyn EgressLpmV4Map, &mut dyn EgressLpmV6Map)>,
    ) -> Option<DnsPinOutcome> {
        if !answers.is_response || answers.rcode != 0 || self.pin_deny.is_empty() || cgroup_id == 0
        {
            return None;
        }
        if !self.is_denied_domain(&answers.qname) {
            return None;
        }
        // R33-T2-02: Verify trusted_resolvers BEFORE emitting empty-answer evasion warnings.
        let canon_src = Self::canonicalize_ip(src_ip);
        // R35-T2-03 / R39-T2-05: Per-instance rate-limiting for unverified-responder and
        // empty-answer evasion warnings (10s window, resets cleanly on backward clock jump).
        const DNS_PIN_WARN_INTERVAL_NS: u64 = 10_000_000_000;
        let should_log = |slot: &mut u64| -> bool {
            if now_ns == 0 {
                return true;
            }
            let prev = *slot;
            if prev == 0 || now_ns < prev || now_ns.saturating_sub(prev) >= DNS_PIN_WARN_INTERVAL_NS
            {
                *slot = now_ns;
                true
            } else {
                false
            }
        };
        if self.enforce && !self.trusted_resolvers.contains(&canon_src) {
            if should_log(&mut self.last_unverified_warn_ns) {
                // The responder address is intentionally not echoed: CodeQL flags
                // it as cleartext logging of a sensitive value, and the qname plus
                // the "unverified responder" verdict is what an operator acts on.
                log::warn!(
                    "wire_tap [dns_pin]: ignoring unverified DNS responder for {}",
                    answers.qname
                );
            }
            return None;
        }
        if answers.answers.is_empty() {
            // RASA-045: Surface empty-answer outcomes on pin_deny responses (e.g. truncated
            // >1024B / >256-RR padding evasion attempts) rather than silently returning None.
            if should_log(&mut self.last_evasion_warn_ns) {
                log::warn!(
                    "wire_tap [dns_pin_evasion_suspect enforce={}]: zero pin-able addresses extracted for denied domain {}",
                    self.enforce,
                    answers.qname
                );
            }
            return Some(DnsPinOutcome {
                domain: answers.qname.clone(),
                pinned_ips: Vec::new(),
                skipped_protected: 0,
                enforced: false,
                ttl_secs: 0,
            });
        }

        // Reap expired tracked pins in memory.
        if now_ns > 0 {
            self.active_pins.retain(|_, exp| *exp > now_ns);
            // R33-T2-01: Prune expired metadata entries alongside active_pins.
            self.active_pin_meta
                .retain(|k, _| self.active_pins.contains_key(k));
        }

        let mut pinned_ips = Vec::new();
        let mut skipped_protected = 0usize;
        let mut max_ttl_secs = 0u64;
        let eff_now = now_ns.max(1);

        // R17-T3-02: Snapshot kernel LPM maps ONCE per DNS response (instead of
        // per RR) and fail closed per IP family if `entries()` returns an error
        // so a transient BPF map read failure can never bypass `preserves_static`.
        let mut cached_v4: Option<
            std::collections::BTreeMap<crate::egress::LpmV4KeySpec, LpmRule>,
        > = None;
        let mut cached_v6: Option<
            std::collections::BTreeMap<crate::egress::LpmV6KeySpec, LpmRule>,
        > = None;
        if self.enforce {
            if let Some((ref map4, ref map6)) = maps {
                match map4.entries() {
                    Ok(v) => cached_v4 = Some(v),
                    Err(e) => {
                        log::warn!(
                            "wire_tap: egress_lpm_v4 entries snapshot failed ({e}); skipping IPv4 DNS pins to fail closed"
                        );
                    }
                }
                match map6.entries() {
                    Ok(v) => cached_v6 = Some(v),
                    Err(e) => {
                        log::warn!(
                            "wire_tap: egress_lpm_v6 entries snapshot failed ({e}); skipping IPv6 DNS pins to fail closed"
                        );
                    }
                }
            }
        }

        for ans in &answers.answers {
            if Self::is_protected_or_local(ans.ip, &self.protected_ips) {
                skipped_protected += 1;
                continue;
            }
            let pin_key = (cgroup_id, ans.ip);
            let ttl_secs = u64::from(ans.ttl_secs).clamp(30, MAX_DNS_PIN_TTL_SECS);
            let expires_ns = eff_now.saturating_add(ttl_secs.saturating_mul(1_000_000_000));
            max_ttl_secs = max_ttl_secs.max(ttl_secs);

            // R27-T2-01: Never use attacker-controlled DNS TTL to choose eviction
            // victims. Cap per-(cgroup, domain) pins at 32 and evict from the
            // highest-cardinality (cgroup, domain) bucket (oldest insert_seq first).
            let dom_bucket = answers.qname.to_ascii_lowercase();
            let evict_victim = |active_pins: &HashMap<(u64, IpAddr), u64>,
                                active_pin_meta: &HashMap<(u64, IpAddr), (String, u64)>|
             -> Option<(u64, IpAddr, usize)> {
                const MAX_PINNED_IPS_PER_CGROUP: usize = 512;
                const MAX_PINNED_IPS_PER_DOMAIN: usize = 32;
                if active_pins.contains_key(&pin_key) {
                    return None;
                }
                let cg_count = active_pins
                    .keys()
                    .filter(|(cg, _)| *cg == cgroup_id)
                    .count();
                // 1. Per-(cgroup, domain) cap first so one noisy domain cannot crowd out others.
                let dom_pins: Vec<((u64, IpAddr), u64)> = active_pins
                    .keys()
                    .filter(|k| k.0 == cgroup_id)
                    .filter_map(|k| {
                        let (d, seq) = active_pin_meta.get(k)?;
                        (d == &dom_bucket).then_some((*k, *seq))
                    })
                    .collect();
                if dom_pins.len() >= MAX_PINNED_IPS_PER_DOMAIN {
                    return dom_pins
                        .into_iter()
                        .min_by_key(|(_, seq)| *seq)
                        .map(|(k, _)| (k.0, k.1, cg_count));
                }
                // 2. Per-cgroup or global cap: evict oldest pin from the largest (cg, domain) bucket.
                let scope_cg = if cg_count >= MAX_PINNED_IPS_PER_CGROUP {
                    Some(cgroup_id)
                } else if active_pins.len() >= MAX_PINNED_IPS {
                    None
                } else {
                    return None;
                };
                let mut bucket_counts: HashMap<(u64, String), usize> = HashMap::new();
                for k in active_pins.keys() {
                    if scope_cg.is_some_and(|cg| k.0 != cg) {
                        continue;
                    }
                    let d = active_pin_meta
                        .get(k)
                        .map(|(d, _)| d.clone())
                        .unwrap_or_default();
                    *bucket_counts.entry((k.0, d)).or_insert(0) += 1;
                }
                let target_bucket = bucket_counts
                    .into_iter()
                    .max_by_key(|(_, cnt)| *cnt)
                    .map(|(b, _)| b)?;
                active_pins
                    .keys()
                    .filter(|k| {
                        k.0 == target_bucket.0
                            && active_pin_meta
                                .get(k)
                                .map(|(d, _)| d.as_str())
                                .unwrap_or("")
                                == target_bucket.1
                    })
                    .min_by_key(|k| active_pin_meta.get(k).map_or(0, |(_, seq)| *seq))
                    .map(|k| (k.0, k.1, cg_count))
            };

            // RASA-068: Check static ALLOW/DENY preservation BEFORE evicting any
            // existing active pin, and only remove victim BPF entries that still
            // belong to the DNS-pin generation band (`DNS_PIN_GENERATION_BASE..u32::MAX`).
            if self.enforce {
                if let Some((ref mut map4, ref mut map6)) = maps {
                    let cidr = match ans.ip {
                        IpAddr::V4(v4) => format!("{v4}/32"),
                        IpAddr::V6(v6) => format!("{v6}/128"),
                    };
                    if let Ok(compiled) = compile_cidr_key(&cidr, cgroup_id) {
                        // R17-T3-02: Fail closed when the LPM map snapshot for this
                        // IP family could not be read.
                        let preserves_static = match &compiled {
                            CompiledLpmKey::V4(k) => match cached_v4.as_ref() {
                                Some(existing_v4) => existing_v4.iter().any(|(ek, r)| {
                                    (r.deny == 0
                                        || (r.expires_ns == 0 && r.port == 0 && r.proto == 0))
                                        && lpm_v4_key_covers(ek, k, true)
                                }),
                                None => true,
                            },
                            CompiledLpmKey::V6(k) => match cached_v6.as_ref() {
                                Some(existing_v6) => existing_v6.iter().any(|(ek, r)| {
                                    (r.deny == 0
                                        || (r.expires_ns == 0 && r.port == 0 && r.proto == 0))
                                        && lpm_v6_key_covers(ek, k, true)
                                }),
                                None => true,
                            },
                        };
                        if preserves_static {
                            skipped_protected += 1;
                            continue;
                        }

                        // W8-H08: Enforce per-cgroup quota (512) and global MAX_PINNED_IPS via
                        // soonest-expiring eviction only after static-preservation check passes.
                        if let Some((ev_cg, ev_ip, cg_count)) =
                            evict_victim(&self.active_pins, &self.active_pin_meta)
                        {
                            self.active_pins.remove(&(ev_cg, ev_ip));
                            self.active_pin_meta.remove(&(ev_cg, ev_ip));
                            let ev_cidr = match ev_ip {
                                IpAddr::V4(v4) => format!("{v4}/32"),
                                IpAddr::V6(v6) => format!("{v6}/128"),
                            };
                            if let Ok(compiled_ev) = compile_cidr_key(&ev_cidr, ev_cg) {
                                let is_dns_pin = |r: &LpmRule| {
                                    r.expires_ns > 0
                                        && r.generation >= DNS_PIN_GENERATION_BASE
                                        && r.generation < u32::MAX
                                };
                                match compiled_ev {
                                    CompiledLpmKey::V4(k) => {
                                        if let Some(ref mut existing_v4) = cached_v4 {
                                            if existing_v4.get(&k).is_some_and(is_dns_pin)
                                                && map4.remove(&k).is_ok()
                                            {
                                                existing_v4.remove(&k);
                                            }
                                        }
                                    }
                                    CompiledLpmKey::V6(k) => {
                                        if let Some(ref mut existing_v6) = cached_v6 {
                                            if existing_v6.get(&k).is_some_and(is_dns_pin)
                                                && map6.remove(&k).is_ok()
                                            {
                                                existing_v6.remove(&k);
                                            }
                                        }
                                    }
                                }
                            }
                            log::warn!(
                                "wire_tap: DNS pin capacity pressure (total={}, cg={}); evicted soonest-expiring pin ({ev_ip})",
                                self.active_pins.len(),
                                cg_count
                            );
                        }

                        let rule = LpmRule {
                            deny: 1,
                            generation: self.generation,
                            expires_ns,
                            port: 0,
                            proto: 0,
                            pkt_enforce: 1,
                            _pad: 0,
                        };
                        let ok = match compiled {
                            CompiledLpmKey::V4(k) => {
                                if map4.insert(&k, &rule).is_ok() {
                                    if let Some(ref mut existing_v4) = cached_v4 {
                                        existing_v4.insert(k, rule);
                                    }
                                    true
                                } else {
                                    false
                                }
                            }
                            CompiledLpmKey::V6(k) => {
                                if map6.insert(&k, &rule).is_ok() {
                                    if let Some(ref mut existing_v6) = cached_v6 {
                                        existing_v6.insert(k, rule);
                                    }
                                    true
                                } else {
                                    false
                                }
                            }
                        };
                        if ok {
                            self.pin_seq = self.pin_seq.wrapping_add(1);
                            self.active_pins.insert(pin_key, expires_ns);
                            self.active_pin_meta
                                .insert(pin_key, (dom_bucket.clone(), self.pin_seq));
                            pinned_ips.push(ans.ip);
                        }
                    }
                }
            } else {
                if let Some((ev_cg, ev_ip, _)) =
                    evict_victim(&self.active_pins, &self.active_pin_meta)
                {
                    self.active_pins.remove(&(ev_cg, ev_ip));
                    self.active_pin_meta.remove(&(ev_cg, ev_ip));
                }
                self.pin_seq = self.pin_seq.wrapping_add(1);
                self.active_pins.insert(pin_key, expires_ns);
                self.active_pin_meta
                    .insert(pin_key, (dom_bucket.clone(), self.pin_seq));
                pinned_ips.push(ans.ip);
            }
        }

        if pinned_ips.is_empty() && skipped_protected == 0 {
            return None;
        }
        let enforced = self.enforce && !pinned_ips.is_empty();
        Some(DnsPinOutcome {
            domain: answers.qname.clone(),
            pinned_ips,
            skipped_protected,
            enforced,
            ttl_secs: max_ttl_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::{LpmV4KeySpec, LpmV6KeySpec};
    use std::collections::BTreeMap;

    #[test]
    fn wire_meta_decode_round_trip_and_fuzz_no_panic() {
        let mut raw = vec![0u8; WIRE_META_RECORD_BYTES];
        raw[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        raw[8..16].copy_from_slice(&999u64.to_le_bytes());
        raw[16..24].copy_from_slice(&123_456_789u64.to_le_bytes());
        raw[24..28].copy_from_slice(&4242u32.to_le_bytes());
        raw[28..32].copy_from_slice(&33u32.to_le_bytes());
        raw[32..34].copy_from_slice(&(libc::AF_INET as u16).to_le_bytes());
        raw[34] = libc::IPPROTO_UDP as u8;
        raw[35] = WireProtoHint::DnsIngress as u8;
        raw[36..38].copy_from_slice(&53u16.to_be_bytes());
        raw[38..40].copy_from_slice(&51234u16.to_be_bytes());
        raw[40..44].copy_from_slice(&[1, 1, 1, 1]);
        raw[56..58].copy_from_slice(&12u16.to_le_bytes());

        let rec = WireMetaRecord::decode(&raw).expect("valid wire frame must decode");
        assert_eq!(rec.socket_cookie, 0x1122_3344_5566_7788);
        assert_eq!(rec.pid, 4242);
        assert_eq!(rec.sport, 53);
        assert_eq!(rec.peer_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(rec.payload.len(), 12);

        // Property fuzz over 4096 malformed/random byte frames: zero panics.
        for i in 0..4096u64 {
            let mut a = crate::arb::Arb::new(0xDEAD_BEEF + i);
            let b = a.bytes_below(WIRE_META_RECORD_BYTES + 32);
            let _ = WireMetaRecord::decode(&b);
            let _ = parse_dns_answers(&b, libc::IPPROTO_UDP as u8);
            let _ = parse_quic_initial(&b);
        }
    }

    #[test]
    fn dns_answer_parser_rejects_cyclic_compression_and_extracts_ttl_ips() {
        // Cyclic compression pointer at offset 12 -> points back to 12.
        let mut cyclic = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        cyclic.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(parse_dns_answers(&cyclic, 17).is_none());

        // Valid DNS response for bad.c2.example -> A 203.0.113.55 (TTL=120)
        let mut pkt = vec![0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        pkt.extend_from_slice(b"\x03bad\x02c2\x07example\x00");
        pkt.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
        pkt.extend_from_slice(&[0xC0, 0x0C]); // Name ptr -> offset 12
        pkt.extend_from_slice(&[0, 1, 0, 1]); // TYPE=A, CLASS=IN
        pkt.extend_from_slice(&120u32.to_be_bytes()); // TTL=120
        pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLEN=4
        pkt.extend_from_slice(&[203, 0, 113, 55]);

        let parsed = parse_dns_answers(&pkt, 17).expect("valid DNS response must parse");
        assert_eq!(parsed.qname, "bad.c2.example");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].ttl_secs, 120);
        assert_eq!(
            parsed.answers[0].ip,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
        );
    }

    #[derive(Default)]
    struct MockLpm4(BTreeMap<LpmV4KeySpec, LpmRule>);
    impl EgressLpmV4Map for MockLpm4 {
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
        fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()> {
            self.0.insert(*key, *value);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockLpm6(BTreeMap<LpmV6KeySpec, LpmRule>);
    impl EgressLpmV6Map for MockLpm6 {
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
    fn dns_pinned_engine_installs_lpm_ttl_and_blocks_poisoning() {
        let mut engine = DnsPinnedPolicyEngine::new(
            vec!["*.c2.example".into()],
            vec!["safe.c2.example".into()],
            true,
        );
        engine.protect_ip("198.51.100.10");
        engine.load_trusted_resolvers(&["9.9.9.9".into()]);

        let mut m4 = MockLpm4::default();
        let mut m6 = MockLpm6::default();
        let trusted_resolver: IpAddr = "9.9.9.9".parse().unwrap();
        let spoofed_resolver: IpAddr = "192.0.2.66".parse().unwrap();

        let answers = DnsAnswerSet {
            txid: 0xABCD,
            qname: "dropper.c2.example".into(),
            rcode: 0,
            is_response: true,
            answers: vec![
                DnsResolvedIp {
                    ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    ttl_secs: 60,
                },
                DnsResolvedIp {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    ttl_secs: 60,
                },
                DnsResolvedIp {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                    ttl_secs: 86_400, // must clamp down to 600s max!
                },
            ],
        };

        // Untrusted resolver must be refused (H-1).
        assert!(engine
            .apply_dns_answers_scoped(
                spoofed_resolver,
                42,
                &answers,
                1_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .is_none());

        // Host-wide cgroup_id=0 must be refused (H-1).
        assert!(engine
            .apply_dns_answers_scoped(
                trusted_resolver,
                0,
                &answers,
                1_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .is_none());

        // Explicit static allow (deny=0) in target cgroup must not be overwritten.
        let allow_k = compile_cidr_key("203.0.113.100/32", 42).unwrap();
        if let CompiledLpmKey::V4(k) = allow_k {
            m4.0.insert(
                k,
                LpmRule {
                    deny: 0,
                    generation: 1,
                    expires_ns: 0,
                    port: 0,
                    proto: 0,
                    pkt_enforce: 0,
                    _pad: 0,
                },
            );
        }

        let out = engine
            .apply_dns_answers_scoped(
                trusted_resolver,
                42,
                &answers,
                1_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .expect("denylisted FQDN from trusted resolver must pin cgroup-scoped IP");
        assert!(out.enforced);
        assert_eq!(out.skipped_protected, 2);
        assert_eq!(out.ttl_secs, 600);
        assert_eq!(
            out.pinned_ips,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]
        );
        let pinned_key = compile_cidr_key("203.0.113.99/32", 42).unwrap();
        let CompiledLpmKey::V4(k4) = pinned_key else {
            panic!("expected v4");
        };
        let rule =
            m4.0.get(&k4)
                .expect("pinned entry must be scoped to cgroup 42");
        assert_eq!(rule.expires_ns, 601_000_000_000);
        assert_eq!(rule.pkt_enforce, 1);

        // Allow exception must exempt matching subdomain cleanly.
        let safe = DnsAnswerSet {
            qname: "safe.c2.example".into(),
            ..answers
        };
        assert!(engine
            .apply_dns_answers_scoped(
                trusted_resolver,
                42,
                &safe,
                2_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .is_none());
    }

    #[test]
    fn sec_m04_dns_parser_rejects_multi_question_and_off_bailiwick_answers() {
        // Build a DNS response with qdcount=1 for "good.example" and two answers:
        // 1) "evil.example" -> 198.51.100.99 (off-bailiwick: must be ignored)
        // 2) "good.example" -> 203.0.113.10 (matching owner: must be kept)
        let mut pkt: Vec<u8> = vec![
            0x12, 0x34, // txid
            0x81, 0x80, // response
            0x00, 0x01, // qdcount = 1
            0x00, 0x02, // ancount = 2
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: good.example
        pkt.extend_from_slice(&[
            4, b'g', b'o', b'o', b'd', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Answer 1: evil.example (A 198.51.100.99)
        pkt.extend_from_slice(&[
            4, b'e', b'v', b'i', b'l', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 198, 51, 100, 99]);
        // Answer 2: pointer to good.example (0xC0 0x0C) (A 203.0.113.10)
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10]);

        let parsed = parse_dns_answers(&pkt, 17).expect("valid response");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].ip,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        // qdcount = 2 must be rejected
        pkt[5] = 2;
        assert!(parse_dns_answers(&pkt, 17).is_none());
    }

    #[test]
    fn sec_04_dns_pin_rejects_rfc1918_ula_and_preserves_broader_static_allow() {
        let mut engine = DnsPinnedPolicyEngine::new(vec!["*.evil.example".into()], vec![], true);
        engine.load_trusted_resolvers(&["9.9.9.9".into()]);
        let trusted_resolver: IpAddr = "9.9.9.9".parse().unwrap();
        let mut m4 = MockLpm4::default();
        let mut m6 = MockLpm6::default();

        // Seed broader host-wide static ALLOW 198.51.100.0/24 (cgid=0).
        if let CompiledLpmKey::V4(allow_net) = compile_cidr_key("198.51.100.0/24", 0).unwrap() {
            m4.0.insert(
                allow_net,
                LpmRule {
                    deny: 0,
                    generation: 1,
                    expires_ns: 0,
                    port: 0,
                    proto: 0,
                    pkt_enforce: 0,
                    _pad: 0,
                },
            );
        }

        let answers = DnsAnswerSet {
            txid: 0x1111,
            qname: "rebind.evil.example".into(),
            rcode: 0,
            is_response: true,
            answers: vec![
                DnsResolvedIp {
                    ip: "10.96.0.1".parse().unwrap(),
                    ttl_secs: 300,
                },
                DnsResolvedIp {
                    ip: "192.168.1.1".parse().unwrap(),
                    ttl_secs: 300,
                },
                DnsResolvedIp {
                    ip: "100.64.0.5".parse().unwrap(),
                    ttl_secs: 300,
                },
                DnsResolvedIp {
                    ip: "fd00::1".parse().unwrap(),
                    ttl_secs: 300,
                },
                DnsResolvedIp {
                    ip: "198.51.100.42".parse().unwrap(),
                    ttl_secs: 300,
                },
                DnsResolvedIp {
                    ip: "203.0.113.88".parse().unwrap(),
                    ttl_secs: 300,
                },
            ],
        };

        let out = engine
            .apply_dns_answers_scoped(
                trusted_resolver,
                77,
                &answers,
                1_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .expect("public non-allowlisted IP should still pin");

        assert_eq!(
            out.pinned_ips,
            vec!["203.0.113.88".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            out.skipped_protected, 5,
            "RFC1918, CGNAT, ULA, and static-ALLOW-covered IP must all be skipped"
        );
        assert!(m6.0.is_empty(), "IPv6 ULA must never be inserted");
    }

    #[test]
    fn rasa_068_dns_pin_eviction_skips_static_preserves_and_non_dns_entries() {
        let mut engine = DnsPinnedPolicyEngine::new(vec!["*.evil.example".into()], vec![], true);
        let resolver: IpAddr = "9.9.9.9".parse().unwrap();
        engine.load_trusted_resolvers(&["9.9.9.9".into()]);

        let mut m4 = MockLpm4::default();
        let mut m6 = MockLpm6::default();

        // Fill per-cgroup quota (512) with genuine DNS pins (`generation >= DNS_PIN_GENERATION_BASE`),
        // except replace index 0's BPF map value with a `generation = 5` Quarantine rule to
        // prove victim eviction won't delete non-DNS-pin BPF entries.
        let non_dns_k = match compile_cidr_key("198.51.100.1/32", 42).unwrap() {
            CompiledLpmKey::V4(k) => k,
            _ => unreachable!(),
        };
        for idx in 1..=512u32 {
            let b3 = 100 + ((idx - 1) / 250) as u8;
            let b4 = 1 + ((idx - 1) % 250) as u8;
            let ip: IpAddr = format!("198.51.{b3}.{b4}").parse().unwrap();
            engine.active_pins.insert((42, ip), 1_000 + u64::from(idx));
            if let CompiledLpmKey::V4(k) = compile_cidr_key(&format!("{ip}/32"), 42).unwrap() {
                m4.0.insert(
                    k,
                    LpmRule {
                        deny: 1,
                        generation: if idx == 1 { 5 } else { DNS_PIN_GENERATION_BASE },
                        expires_ns: 1_000 + u64::from(idx),
                        port: 0,
                        proto: 0,
                        pkt_enforce: 1,
                        _pad: 0,
                    },
                );
            }
        }
        // Protect 203.0.113.0/24 with a static ALLOW so an incoming answer inside it
        // does NOT trigger eviction at index 1 or index 2.
        if let CompiledLpmKey::V4(allow_k) = compile_cidr_key("203.0.113.0/24", 0).unwrap() {
            m4.0.insert(
                allow_k,
                LpmRule {
                    deny: 0,
                    generation: 1,
                    expires_ns: 0,
                    port: 0,
                    proto: 0,
                    pkt_enforce: 0,
                    _pad: 0,
                },
            );
        }

        let protected_ans = DnsAnswerSet {
            txid: 0x2222,
            qname: "cdn.evil.example".into(),
            rcode: 0,
            is_response: true,
            answers: vec![DnsResolvedIp {
                ip: "203.0.113.55".parse().unwrap(),
                ttl_secs: 60,
            }],
        };
        let _ = engine.apply_dns_answers_scoped(
            resolver,
            42,
            &protected_ans,
            5_000_000_000,
            Some((&mut m4, &mut m6)),
        );
        assert!(
            m4.0.contains_key(&non_dns_k),
            "static-preserved IP must not trigger eviction of unrelated pins"
        );

        // Now resolve a non-allowlisted public IP under quota pressure: eviction triggers for
        // soonest-expiring (idx=1), but idx=1 in BPF map has generation=5 (quarantine), so BPF map
        // preserves `non_dns_k`.
        let new_ans = DnsAnswerSet {
            txid: 0x2223,
            qname: "c2.evil.example".into(),
            rcode: 0,
            is_response: true,
            answers: vec![DnsResolvedIp {
                ip: "203.0.114.99".parse().unwrap(),
                ttl_secs: 60,
            }],
        };
        let out = engine
            .apply_dns_answers_scoped(
                resolver,
                42,
                &new_ans,
                5_000_000_000,
                Some((&mut m4, &mut m6)),
            )
            .expect("new pin admitted");
        assert_eq!(out.pinned_ips.len(), 1);
        assert!(
            m4.0.contains_key(&non_dns_k),
            "eviction must never delete a non-DNS-pin rule (generation=5)"
        );
    }

    #[test]
    fn wave1_tcp_dns_partial_frame_does_not_overflow_max_stream_bytes() {
        let mut asm = TcpDnsStreamAssembler::new();
        let peer: IpAddr = "198.51.100.53".parse().unwrap();
        // Frame declaring 65500 bytes (below MAX_STREAM_BYTES=65536).
        let mut frame = vec![0xff, 0xdc];
        frame.extend_from_slice(&vec![0u8; 65534]);
        let _ = asm.push_tcp_raw_frames_for_dir(true, 42, peer, 100, &frame, 1_000);
        // Pushing another chunk must not panic or grow buffer past MAX_STREAM_BYTES.
        let extra = vec![0xaa; 64];
        let _ = asm.push_tcp_raw_frames_for_dir(true, 42, peer, 100, &extra, 1_001);
        for s in asm.streams.values() {
            assert!(s.buf.len() <= TcpDnsStreamAssembler::MAX_STREAM_BYTES);
        }
    }

    #[test]
    fn wave1_truncated_cname_rdata_end_is_not_expanded() {
        // Build a minimal DNS response: qname="a.example", answer CNAME with rdlen=3
        // claiming a label length of 5 (extends past rdata_end), followed by an A RR.
        let mut pkt = vec![
            0x12, 0x34, // txid
            0x81, 0x80, // flags (response)
            0x00, 0x01, // qdcount = 1
            0x00, 0x02, // ancount = 2
            0x00, 0x00, 0x00, 0x00, // nscount, arcount
            // Question: a.example
            1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00,
            0x01, // QTYPE=A, QCLASS=IN
            // Answer 1: owner = ptr to 12, TYPE=CNAME(5), CLASS=IN(1), TTL=60, RDLEN=3
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x03,
            // Truncated RDATA: claims label len 5 but only 2 bytes follow inside rdata_end
            5, b'e', b'v', // Answer 2: trailing bytes (not belonging to CNAME)
            b'i', b'l', 0,
        ];
        let parsed = parse_dns_answers(&pkt, libc::IPPROTO_UDP as u8).expect("valid dns header");
        assert!(parsed.answers.is_empty());
        // Ensure zero panics even if more bytes follow rdata_end
        pkt.extend_from_slice(&[0u8; 16]);
        let parsed2 = parse_dns_answers(&pkt, libc::IPPROTO_UDP as u8).expect("valid dns header");
        assert!(parsed2.answers.is_empty());
    }
}

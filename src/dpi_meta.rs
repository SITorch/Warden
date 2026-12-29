//! dpi_meta.rs — Bounded Protocol Intelligence Source for DNS, TLS ClientHello
//! (SNI, ALPN, JA4), Certificate Metadata, and Domain↔IP↔Process Correlation.
//!
//! Architecture:
//! 1. **Bounded Ingestion Path (`DpiIngestionPipeline`)**: hard payload cap
//!    (`MAX_PAYLOAD_BYTES = 1024`), queue cap (`MAX_INGEST_QUEUE = 512`), and
//!    per-second rate cap (`MAX_INGEST_PER_SEC = 256`) with explicit drop
//!    accounting so wire/metadata bursts can never exhaust memory or CPU.
//! 2. **DNS Query Intelligence**: DGA entropy/consonant analysis (`T1568.002`),
//!    NXDOMAIN burst detection, DNS tunneling label length + high-cardinality
//!    unique subdomain fan-out (`T1071.004`), and TXT/NULL record bursts.
//! 3. **TLS SNI, ALPN, JA4 & Profile Drift**: RFC 8701 GREASE filtering,
//!    JA4 computation via `crate::hmac::sha256`, raw-IP SNI, legacy TLS 1.0/1.1,
//!    missing SNI/ALPN anomalies, and per-service **JA4 / TLS profile drift**
//!    (detects an injected implant using a foreign TLS stack inside a service).
//! 4. **Suspicious Certificate Metadata**: self-signed external certs, weak keys,
//!    throwaway/expired certs, C2 default CNs, and SNI-vs-SAN mismatches.
//! 5. **Domain ↔ IP ↔ Process ↔ Connection Correlation**: binds DNS queries,
//!    resolved IPs, SNI hostnames, and JA4s to anchored `(pid, starttime)` so
//!    outbound `CONNECT` findings carry full domain & TLS attribution.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::Serialize;

use crate::detect::{ProcessInfo, Severity};
use crate::hmac::{hex, sha256};

/// Maximum wire header bytes accepted by the bounded ingestion path.
// W8-H10: Match FlowReassembler MAX_REASSEMBLY_BYTES (4096) so 4-segment PQ-TLS ClientHellos are not dropped.
pub const MAX_PAYLOAD_BYTES: usize = 4096;
/// Maximum queued raw records in the ingestion ring.
const MAX_INGEST_QUEUE: usize = 512;
/// Maximum records admitted per 1-second window before rate-limiting drops.
const MAX_INGEST_PER_SEC: usize = 256;
const ONE_SEC_NS: u64 = 1_000_000_000;
const DNS_WINDOW_NS: u64 = 60_000_000_000;
const BINDING_TTL_NS: u64 = 300_000_000_000;
const MAX_DNS_ACTORS: usize = 1024;
const MAX_TLS_PROFILES: usize = 512;
const MAX_DOMAIN_BINDINGS: usize = 4096;
const TLS_BASELINE_WARMUP: u64 = 10;

// ── Bounded Ingestion Path ──────────────────────────────────────────────────

/// Explicit drop/acceptance accounting for the bounded DPI ingestion path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestionStats {
    pub accepted: u64,
    pub dropped_oversized: u64,
    pub dropped_queue_full: u64,
    pub dropped_rate_limited: u64,
    pub malformed: u64,
}

/// One bounded wire-header packet queued for DPI intelligence processing.
#[derive(Debug, Clone)]
pub struct BoundedWirePacket {
    pub pid: u32,
    pub starttime: Option<u64>,
    pub service_key: String,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub ts_ns: u64,
    pub payload: Vec<u8>,
}

/// RC7-247: Explicit protocol classification passed into wire inspection so
/// DNS-layer vs TLS-layer containment policies never rely on substring heuristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    Unknown,
    Dns,
    Tls,
    Quic,
}

/// Real, strictly bounded ingestion pipeline for raw DNS/TLS wire headers.
/// RC7-246: Enforces per-actor `(pid, starttime)` rate buckets beneath a higher
/// global cap (`MAX_INGEST_PER_SEC * 4`) so a single noisy actor cannot starve
/// telemetry for unrelated PIDs.
#[derive(Debug, Default)]
pub struct DpiIngestionPipeline {
    queue: VecDeque<BoundedWirePacket>,
    recent_sec_ns: VecDeque<u64>,
    per_actor_sec_ns: HashMap<(u32, Option<u64>), VecDeque<u64>>,
    pub stats: IngestionStats,
}

impl DpiIngestionPipeline {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit a raw wire header into the bounded ingestion queue.
    /// Rejects payloads > `MAX_PAYLOAD_BYTES`, enforces per-actor `MAX_INGEST_PER_SEC`
    /// and global cap (`MAX_INGEST_PER_SEC * 4`), and bounds queue length cleanly.
    pub fn enqueue(&mut self, pkt: BoundedWirePacket) -> bool {
        if pkt.payload.is_empty() || pkt.payload.len() > MAX_PAYLOAD_BYTES {
            self.stats.dropped_oversized = self.stats.dropped_oversized.saturating_add(1);
            return false;
        }
        let actor_key = (pkt.pid, pkt.starttime);
        let eff_ts = if pkt.ts_ns > 0 {
            pkt.ts_ns
        } else {
            self.recent_sec_ns.back().copied().unwrap_or(1)
        };
        while let Some(&front) = self.recent_sec_ns.front() {
            if eff_ts.saturating_sub(front) > ONE_SEC_NS {
                self.recent_sec_ns.pop_front();
            } else {
                break;
            }
        }
        let global_cap = MAX_INGEST_PER_SEC.saturating_mul(4);
        if self.recent_sec_ns.len() >= global_cap {
            self.stats.dropped_rate_limited = self.stats.dropped_rate_limited.saturating_add(1);
            return false;
        }
        if !self.per_actor_sec_ns.contains_key(&actor_key) && self.per_actor_sec_ns.len() >= 1024 {
            self.per_actor_sec_ns.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if eff_ts.saturating_sub(front) > ONE_SEC_NS {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.per_actor_sec_ns.len() >= 1024 {
                if let Some(oldest_k) = self
                    .per_actor_sec_ns
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                    .map(|(k, _)| *k)
                {
                    self.per_actor_sec_ns.remove(&oldest_k);
                }
            }
        }
        let actor_q = self.per_actor_sec_ns.entry(actor_key).or_default();
        while let Some(&front) = actor_q.front() {
            if eff_ts.saturating_sub(front) > ONE_SEC_NS {
                actor_q.pop_front();
            } else {
                break;
            }
        }
        if actor_q.len() >= MAX_INGEST_PER_SEC {
            self.stats.dropped_rate_limited = self.stats.dropped_rate_limited.saturating_add(1);
            return false;
        }
        if self.queue.len() >= MAX_INGEST_QUEUE {
            self.stats.dropped_queue_full = self.stats.dropped_queue_full.saturating_add(1);
            return false;
        }
        actor_q.push_back(eff_ts);
        self.recent_sec_ns.push_back(eff_ts);
        self.queue.push_back(pkt);
        self.stats.accepted = self.stats.accepted.saturating_add(1);
        true
    }

    pub fn pop(&mut self) -> Option<BoundedWirePacket> {
        self.queue.pop_front()
    }
}

// ── TLS ClientHello & JA4 Parser ────────────────────────────────────────────

/// Parsed metadata from a TLS ClientHello handshake record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsClientHelloMeta {
    pub tls_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub sni_is_ip_literal: bool,
    pub alpn_first: Option<String>,
    pub cipher_count: usize,
    pub extension_count: usize,
    pub ja4: String,
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0x00ff))
}

/// Safely parse a raw TLS Record containing a ClientHello handshake message.
pub fn parse_tls_client_hello(buf: &[u8]) -> Option<TlsClientHelloMeta> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    // W8-M18: Deframe consecutive TLS Handshake (0x16) records into one contiguous
    // handshake message (capped at 16 KiB) so multi-record ClientHello fragmentation
    // cannot blind SNI/ALPN/JA4 extraction.
    let first_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let first_end = 5usize.saturating_add(first_len).min(buf.len());
    let owned_reasm: Vec<u8>;
    let rec: &[u8] = if first_end < buf.len() && buf.get(first_end) == Some(&0x16) {
        const MAX_TLS_HS_BYTES: usize = 16 * 1024;
        let mut assembled = Vec::with_capacity(buf.len().min(MAX_TLS_HS_BYTES));
        let mut off = 0usize;
        while off + 5 <= buf.len() && buf[off] == 0x16 && assembled.len() < MAX_TLS_HS_BYTES {
            let rlen = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
            let start = off + 5;
            let end = start.saturating_add(rlen).min(buf.len());
            let take = (MAX_TLS_HS_BYTES - assembled.len()).min(end - start);
            assembled.extend_from_slice(&buf[start..start + take]);
            if end < start.saturating_add(rlen) {
                break;
            }
            off = end;
        }
        owned_reasm = assembled;
        &owned_reasm
    } else {
        buf.get(5..first_end)?
    };

    if rec.len() < 4 || rec[0] != 0x01 {
        return None;
    }
    let mut pos = 4usize;

    let legacy_ver = u16::from_be_bytes([*rec.get(pos)?, *rec.get(pos + 1)?]);
    pos += 2 + 32;

    let sid_len = *rec.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    let cs_len = u16::from_be_bytes([*rec.get(pos)?, *rec.get(pos + 1)?]) as usize;
    pos += 2;
    if !cs_len.is_multiple_of(2) || pos.checked_add(cs_len)? > rec.len() {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::new();
    for pair in rec[pos..pos + cs_len].as_chunks::<2>().0 {
        let suite = u16::from_be_bytes(*pair);
        if !is_grease(suite) {
            ciphers.push(suite);
        }
    }
    pos += cs_len;

    let comp_len = *rec.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos > rec.len() {
        return None;
    }

    let mut sni: Option<String> = None;
    let mut alpn_first: Option<String> = None;
    let mut highest_ver = legacy_ver;
    let mut ext_ids: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    if pos + 2 <= rec.len() {
        let exts_len = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos.checked_add(exts_len)?.min(rec.len());
        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([rec[pos], rec[pos + 1]]);
            let ext_len = u16::from_be_bytes([rec[pos + 2], rec[pos + 3]]) as usize;
            pos += 4;
            if pos.checked_add(ext_len)? > exts_end {
                break;
            }
            let ext_data = &rec[pos..pos + ext_len];
            pos += ext_len;

            if !is_grease(ext_type) {
                ext_ids.push(ext_type);
            }

            match ext_type {
                0x0000 if ext_data.len() >= 5 => {
                    // RASA-049 + R19-T3-04: Validate server_name_list_length and iterate
                    // all SNI entries so a leading non-0x00 entry cannot hide a real host_name.
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let list_end = 2usize.saturating_add(list_len);
                    if list_len >= 3 && list_end <= ext_data.len() {
                        let mut sni_pos = 2usize;
                        while sni_pos + 3 <= list_end {
                            let name_type = ext_data[sni_pos];
                            let name_len =
                                u16::from_be_bytes([ext_data[sni_pos + 1], ext_data[sni_pos + 2]])
                                    as usize;
                            let entry_end = sni_pos.saturating_add(3).saturating_add(name_len);
                            if entry_end > list_end {
                                break;
                            }
                            if name_type == 0x00 && name_len > 0 && sni.is_none() {
                                if let Ok(host) =
                                    std::str::from_utf8(&ext_data[sni_pos + 3..entry_end])
                                {
                                    // W8-M18: Strip ASCII control characters from parsed SNI.
                                    let clean: String =
                                        host.chars().filter(|c| !c.is_control()).collect();
                                    if !clean.is_empty() {
                                        sni = Some(clean);
                                    }
                                }
                            }
                            sni_pos = entry_end;
                        }
                    }
                }
                0x000d if ext_data.len() >= 2 => {
                    // R36-T2-10: Capture wire-order signature_algorithms (skipping GREASE) for JA4_c.
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    if list_len >= 2 && list_len.is_multiple_of(2) && 2 + list_len <= ext_data.len()
                    {
                        for pair in ext_data[2..2 + list_len].as_chunks::<2>().0 {
                            let alg = u16::from_be_bytes(*pair);
                            if !is_grease(alg) {
                                sig_algs.push(alg);
                            }
                        }
                    }
                }
                0x0010 if ext_data.len() >= 3 => {
                    // R19-T3-04: Validate ALPN protocol_name_list length bounds.
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let proto_len = ext_data[2] as usize;
                    if list_len >= 2
                        && 2 + list_len <= ext_data.len()
                        && proto_len > 0
                        && 3 + proto_len <= 2 + list_len
                    {
                        if let Ok(p) = std::str::from_utf8(&ext_data[3..3 + proto_len]) {
                            // W8-M18: Strip ASCII control characters from parsed ALPN.
                            let clean: String = p.chars().filter(|c| !c.is_control()).collect();
                            if !clean.is_empty() {
                                alpn_first = Some(clean);
                            }
                        }
                    }
                }
                0x002b if !ext_data.is_empty() => {
                    let list_len = ext_data[0] as usize;
                    // R19-T3-04: RFC 8446 requires even byte count (list_len % 2 == 0).
                    if list_len >= 2 && list_len.is_multiple_of(2) && list_len < ext_data.len() {
                        // W8-L19: Only promote `highest_ver` for known TLS 1.0–1.3
                        // versions (0x0301..=0x0304) so unknown/draft values never
                        // clobber a known TLS version into "00".
                        for pair in ext_data[1..1 + list_len].as_chunks::<2>().0 {
                            let v = u16::from_be_bytes(*pair);
                            if !is_grease(v) && (0x0301..=0x0304).contains(&v) && v > highest_ver {
                                highest_ver = v;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let tls_version = match highest_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_is_ip_literal = sni
        .as_deref()
        .is_some_and(|h| crate::net_canon::parse_canonical_ip(h).is_some());

    let sni_flag = if sni.is_some() && !sni_is_ip_literal {
        'd'
    } else {
        'i'
    };
    let alpn_code = match alpn_first.as_deref() {
        Some(p) if !p.is_empty() => {
            let b = p.as_bytes();
            let first = b[0];
            let last = b[b.len() - 1];
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                // RASA-049: Hex-encode non-ASCII/non-alphanumeric ALPN bytes per JA4 spec.
                format!("{:02x}", first)
            }
        }
        _ => "00".to_string(),
    };

    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let cipher_csv = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = if sorted_ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        hex(&sha256(cipher_csv.as_bytes()))[..12].to_string()
    };

    let mut sorted_exts: Vec<u16> = ext_ids
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let ext_csv = sorted_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv = sig_algs
        .iter()
        .map(|a| format!("{a:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c = if sorted_exts.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else if sig_algs.is_empty() {
        hex(&sha256(ext_csv.as_bytes()))[..12].to_string()
    } else {
        let preimage = format!("{ext_csv}_{sig_csv}");
        hex(&sha256(preimage.as_bytes()))[..12].to_string()
    };

    let cc = ciphers.len().min(99);
    let ec = ext_ids.len().min(99);
    let ja4 = format!("t{tls_version}{sni_flag}{cc:02}{ec:02}{alpn_code}_{ja4_b}_{ja4_c}");

    Some(TlsClientHelloMeta {
        tls_version,
        sni,
        sni_is_ip_literal,
        alpn_first,
        cipher_count: ciphers.len(),
        extension_count: ext_ids.len(),
        ja4,
    })
}

/// Structured TLS ClientHello behavioral / anomaly threat signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsThreatSignal {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub ja4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub summary: &'static str,
}

/// Evaluate parsed TLS ClientHello metadata for raw-IP SNI, legacy TLS 1.0/1.1,
/// missing SNI/ALPN on port 443, or DGA/tunneling SNI hostnames (`RC7-245`: rank
/// candidates by severity so legacy TLS never masks a higher-severity SNI threat).
pub fn analyze_tls_threat(meta: &TlsClientHelloMeta) -> Option<TlsThreatSignal> {
    let mut best: Option<(Severity, u8, TlsThreatSignal)> = None;
    let mut push_cand = |rank: u8, sig: TlsThreatSignal| {
        if best
            .as_ref()
            .is_none_or(|(bsev, brank, _)| (sig.severity, rank) > (*bsev, *brank))
        {
            best = Some((sig.severity, rank, sig));
        }
    };
    if meta.sni_is_ip_literal {
        push_cand(
            90,
            TlsThreatSignal {
                kind: "tls_sni_ip_literal",
                mitre_technique: "T1071.001",
                severity: Severity::High,
                ja4: meta.ja4.clone(),
                sni: meta.sni.clone(),
                summary: "TLS ClientHello placed a raw IP literal in SNI (RFC 6066 violation common in C2 implants)",
            },
        );
    }
    if matches!(meta.tls_version, "10" | "11") {
        push_cand(
            50,
            TlsThreatSignal {
                kind: "tls_legacy_protocol_downgrade",
                mitre_technique: "T1573",
                severity: Severity::Medium,
                ja4: meta.ja4.clone(),
                sni: meta.sni.clone(),
                summary: "outbound TLS ClientHello negotiated deprecated TLS 1.0/1.1",
            },
        );
    }
    if let Some(ref host) = meta.sni {
        if let Some(dns_sig) = analyze_dns_domain(host) {
            push_cand(
                85,
                TlsThreatSignal {
                    kind: dns_sig.kind,
                    mitre_technique: dns_sig.mitre_technique,
                    severity: Severity::High,
                    ja4: meta.ja4.clone(),
                    sni: meta.sni.clone(),
                    summary: dns_sig.summary,
                },
            );
        }
    }
    best.map(|(_, _, sig)| sig)
}

// ── Suspicious Certificate Metadata Analyzer ────────────────────────────────

/// Metadata extracted from a peer X.509 certificate (no private keys).
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub struct CertMetadata {
    pub subject_cn: String,
    pub issuer_cn: String,
    pub san_dns: Vec<String>,
    pub not_before_epoch: u64,
    pub not_after_epoch: u64,
    pub self_signed: bool,
    pub key_bits: u32,
}

/// Structured threat signal for suspicious peer TLS certificate metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertThreatSignal {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub subject_cn: String,
    pub summary: &'static str,
}

const KNOWN_C2_CERT_MARKERS: &[&str] = &[
    "cobalt strike",
    "major cobalt",
    "metasploit",
    "sliver",
    "mythic",
    "havoc",
    "empire",
    "pupy",
    "covenant",
];

/// Evaluate peer X.509 certificate metadata for C2 framework defaults,
/// external self-signed certs, weak keys, expired/throwaway validity windows,
/// or SNI-to-SAN mismatches.
#[allow(dead_code)]
pub fn analyze_certificate_metadata(
    cert: &CertMetadata,
    dest_ip: &str,
    requested_sni: Option<&str>,
    now_epoch: u64,
) -> Option<CertThreatSignal> {
    let subj_l = cert.subject_cn.to_ascii_lowercase();
    let iss_l = cert.issuer_cn.to_ascii_lowercase();
    let mut best: Option<(Severity, u8, CertThreatSignal)> = None;
    let mut push_cand = |rank: u8, sig: CertThreatSignal| {
        if best
            .as_ref()
            .is_none_or(|(bsev, brank, _)| (sig.severity, rank) > (*bsev, *brank))
        {
            best = Some((sig.severity, rank, sig));
        }
    };

    if KNOWN_C2_CERT_MARKERS
        .iter()
        .any(|m| subj_l.contains(m) || iss_l.contains(m))
    {
        push_cand(
            100,
            CertThreatSignal {
                kind: "known_c2_framework_certificate",
                mitre_technique: "T1587.003",
                severity: Severity::Critical,
                subject_cn: cert.subject_cn.clone(),
                summary: "TLS peer certificate CN/Issuer matches a known C2 framework default",
            },
        );
    }

    // W8-M19 / R36-T2-14: Use canonical IP parsing (handles brackets, zones, IPv4-mapped)
    // and exclude CGNAT (100.64.0.0/10), broadcast, multicast, unspecified, ULA, and link-local.
    let is_external = crate::net_canon::parse_canonical_ip(dest_ip)
        .map(|ip| match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
                !v4.is_loopback()
                    && !v4.is_private()
                    && !v4.is_link_local()
                    && !v4.is_unspecified()
                    && !v4.is_broadcast()
                    && !v4.is_multicast()
                    && !is_cgnat
            }
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !is_ula
                    && !is_link_local
            }
        })
        .unwrap_or(false);

    if cert.self_signed && is_external {
        push_cand(
            85,
            CertThreatSignal {
                kind: "external_self_signed_certificate",
                mitre_technique: "T1587.003",
                severity: Severity::High,
                subject_cn: cert.subject_cn.clone(),
                summary: "external TLS endpoint presented a self-signed certificate",
            },
        );
    }

    if cert.key_bits > 0 && cert.key_bits < 2048 {
        push_cand(
            55,
            CertThreatSignal {
                kind: "weak_certificate_public_key",
                mitre_technique: "T1573",
                severity: Severity::Medium,
                subject_cn: cert.subject_cn.clone(),
                summary: "TLS peer certificate uses a weak public key (< 2048 bits)",
            },
        );
    }

    if now_epoch > 0 && cert.not_after_epoch > 0 && now_epoch > cert.not_after_epoch {
        push_cand(
            50,
            CertThreatSignal {
                kind: "expired_peer_certificate",
                mitre_technique: "T1587.003",
                severity: Severity::Medium,
                subject_cn: cert.subject_cn.clone(),
                summary: "external TLS peer presented an expired certificate",
            },
        );
    }

    if let Some(sni) = requested_sni {
        let sni_l = sni.to_ascii_lowercase();
        if !cert.san_dns.is_empty()
            && !cert.san_dns.iter().any(|san| san_matches(san, &sni_l))
            && !san_matches(&cert.subject_cn, &sni_l)
        {
            push_cand(
                80,
                CertThreatSignal {
                    kind: "tls_sni_certificate_san_mismatch",
                    mitre_technique: "T1090.004",
                    severity: Severity::High,
                    subject_cn: cert.subject_cn.clone(),
                    summary: "TLS certificate SANs do not match requested SNI (possible domain fronting / MITM)",
                },
            );
        }
    }

    best.map(|(_, _, sig)| sig)
}

fn san_matches(pattern: &str, host_lower: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    if p == host_lower {
        return true;
    }
    if let Some(rest) = p.strip_prefix("*.") {
        return host_lower
            .split_once('.')
            .is_some_and(|(_, tail)| tail == rest);
    }
    false
}

// ── RFC 1035 DNS Wire Parser & DGA / Tunneling Analyzer ─────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsMessageMeta {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub qname: String,
    pub qtype: u16,
    /// R36-T2-02: Additional `(qname, qtype)` questions when `QDCOUNT > 1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_questions: Vec<(String, u16)>,
}

impl DnsMessageMeta {
    /// R36-T2-02: Iterate over all questions in the DNS message (`qname` + `extra_questions`).
    pub fn all_questions(&self) -> impl Iterator<Item = (&str, u16)> {
        std::iter::once((self.qname.as_str(), self.qtype))
            .chain(self.extra_questions.iter().map(|(q, t)| (q.as_str(), *t)))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsThreatSignal {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub domain: String,
    pub shannon_entropy: f64,
    pub max_label_len: usize,
    pub summary: &'static str,
}

pub fn parse_dns_message(buf: &[u8]) -> Option<DnsMessageMeta> {
    if buf.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 || qdcount > 8 {
        return None;
    }
    // R36-T2-02: Parse all `qdcount` questions so multi-question DNS packets cannot
    // hide malicious/tunneling/DGA domains in question 2..qdcount.
    let mut cursor = 12usize;
    let mut parsed_questions: Vec<(String, u16)> = Vec::with_capacity(qdcount as usize);
    for _ in 0..qdcount {
        let mut pos = cursor;
        let mut labels: Vec<String> = Vec::new();
        let mut jumps = 0usize;
        let mut jumped = false;
        let mut next_after_name = cursor;

        loop {
            let len = *buf.get(pos)?;
            if len == 0 {
                if !jumped {
                    next_after_name = pos + 1;
                }
                break;
            }
            if (len & 0xc0) == 0xc0 {
                let b2 = *buf.get(pos + 1)?;
                let offset = (((len & 0x3f) as usize) << 8) | (b2 as usize);
                if !jumped {
                    next_after_name = pos + 2;
                    jumped = true;
                }
                jumps += 1;
                if jumps > 16 || offset < 12 || offset >= buf.len() || offset == pos {
                    return None;
                }
                pos = offset;
                continue;
            }
            if (len & 0xc0) != 0 {
                return None;
            }
            let start = pos + 1;
            let end = start.checked_add(len as usize)?;
            let label_bytes = buf.get(start..end)?;
            if !label_bytes.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
                return None;
            }
            labels.push(String::from_utf8_lossy(label_bytes).to_ascii_lowercase());
            pos = end;
            if labels.len() > 128 {
                return None;
            }
        }
        if labels.is_empty() || next_after_name.checked_add(4)? > buf.len() {
            if parsed_questions.is_empty() {
                return None;
            }
            break;
        }
        let qtype =
            u16::from_be_bytes([*buf.get(next_after_name)?, *buf.get(next_after_name + 1)?]);
        parsed_questions.push((labels.join("."), qtype));
        cursor = next_after_name + 4;
    }
    let (qname, qtype) = parsed_questions.remove(0);
    Some(DnsMessageMeta {
        tx_id,
        is_response,
        rcode,
        qname,
        qtype,
        extra_questions: parsed_questions,
    })
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 128];
    let mut total = 0usize;
    for b in s.bytes() {
        if (b as usize) < 128 {
            freq[b as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let mut h = 0.0_f64;
    for c in freq {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

pub fn analyze_dns_domain(domain: &str) -> Option<DnsThreatSignal> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || !clean.contains('.') {
        return None;
    }
    let labels: Vec<&str> = clean.split('.').collect();
    let non_tld = if labels.len() > 1 {
        &labels[..labels.len() - 1]
    } else {
        &labels[..]
    };
    let max_label_len = non_tld.iter().map(|l| l.len()).max().unwrap_or(0);
    // W8-L19: Compute max Shannon entropy across all non-TLD labels (not only
    // the leftmost label) so multi-label tunneling payloads cannot hide behind
    // a short low-entropy prefix label.
    let max_label_entropy = non_tld
        .iter()
        .map(|l| shannon_entropy(l))
        .fold(0.0_f64, f64::max);

    if (max_label_len >= 42 && max_label_entropy >= 3.3) || clean.len() >= 95 {
        return Some(DnsThreatSignal {
            kind: "dns_tunneling_exfiltration",
            mitre_technique: "T1071.004",
            domain: clean,
            shannon_entropy: max_label_entropy,
            max_label_len,
            summary:
                "excessively long high-entropy DNS label indicative of DNS tunneling/exfiltration",
        });
    }

    if labels.len() >= 2 {
        // R36-T2-08: Use `base_domain_of` so multi-part public suffixes (.co.uk, .com.au)
        // evaluate the actual registrable SLD label instead of `co`/`com`.
        let base_dom = base_domain_of(&clean);
        let sld = base_dom
            .as_deref()
            .and_then(|b| b.split('.').next())
            .unwrap_or(labels[labels.len() - 2]);
        if sld.len() >= 12 {
            let alpha: Vec<u8> = sld.bytes().filter(|b| b.is_ascii_alphabetic()).collect();
            // Skip numeric-only / UUID / CDN-shard SLDs so digit-heavy labels do
            // not synthesize a 1.0 consonant ratio.
            if alpha.len() >= 4 {
                let ent = shannon_entropy(sld);
                let vowels = alpha
                    .iter()
                    .filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    .count();
                let consonant_ratio = (alpha.len() - vowels) as f64 / alpha.len() as f64;
                if ent >= 3.55 && consonant_ratio >= 0.72 {
                    return Some(DnsThreatSignal {
                        kind: "dga_algorithmic_domain",
                        mitre_technique: "T1568.002",
                        domain: clean,
                        shannon_entropy: ent,
                        max_label_len,
                        summary:
                            "high-entropy consonant-heavy second-level domain indicative of DGA",
                    });
                }
            }
        }
    }

    None
}

pub fn extract_domains_from_cmdline(cmdline: &str) -> Vec<String> {
    let mut out = Vec::new();
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let first_bin = tokens
        .first()
        .map(|s| s.rsplit('/').next().unwrap_or(s).to_ascii_lowercase());
    let is_dns_tool = matches!(first_bin.as_deref(), Some("dig" | "nslookup" | "host"));
    for (idx, raw) in tokens.iter().enumerate() {
        let mut tok = raw.trim_matches(|c: char| matches!(c, '\'' | '"' | ';' | ',' | ')' | '('));
        // RASA-061: Handle `--url=https://...` / `-H=http://...` style flag values.
        if tok.starts_with('-') {
            if let Some((_, val)) = tok.split_once('=') {
                tok = val.trim_matches(|c: char| matches!(c, '\'' | '"' | ';' | ','));
            }
        }
        let lower = tok.to_ascii_lowercase();
        let after_scheme = if lower.starts_with("https://") {
            Some(&tok[8..])
        } else if lower.starts_with("http://") {
            Some(&tok[7..])
        } else {
            None
        };
        if let Some(rest) = after_scheme {
            let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host_port
                .rsplit('@')
                .next()
                .unwrap_or(host_port)
                .split(':')
                .next()
                .unwrap_or("");
            if looks_like_domain(host) {
                out.push(host.to_ascii_lowercase());
            }
            continue;
        }
        if is_dns_tool && idx > 0 && !tok.starts_with('-') && !tok.starts_with('@') {
            let host = tok.split(':').next().unwrap_or(tok);
            if looks_like_domain(host) {
                out.push(host.to_ascii_lowercase());
            }
            continue;
        }
        if idx > 0 {
            let prev = tokens[idx - 1].to_ascii_lowercase();
            let prev_bin = prev.rsplit('/').next().unwrap_or(&prev);
            if matches!(prev_bin, "dig" | "nslookup" | "host" | "-connect") {
                let host = tok.split(':').next().unwrap_or(tok);
                if looks_like_domain(host) {
                    out.push(host.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

fn looks_like_domain(s: &str) -> bool {
    let clean = s.trim_end_matches('.');
    if clean.len() < 4 || clean.len() > 253 || !clean.contains('.') || clean.starts_with('-') {
        return false;
    }
    if clean.parse::<IpAddr>().is_ok() {
        return false;
    }
    clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn base_domain_of(qname: &str) -> Option<String> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let len = parts.len();
    if len >= 3
        && matches!(
            (parts[len - 2], parts[len - 1]),
            (
                "co" | "com" | "org" | "net" | "gov" | "ac" | "edu",
                "uk" | "au" | "jp" | "br" | "in" | "za" | "nz" | "kr" | "cn" | "tw"
            )
        )
    {
        Some(format!(
            "{}.{}.{}",
            parts[len - 3],
            parts[len - 2],
            parts[len - 1]
        ))
    } else {
        Some(format!("{}.{}", parts[len - 2], parts[len - 1]))
    }
}

const DPI_ALERT_COOLDOWN_NS: u64 = 30_000_000_000;

#[derive(Debug, Clone)]
struct DnsActorWindow {
    queries: VecDeque<(u64, String, u8, u16)>, // (ts_ns, qname, rcode, qtype)
    last_seen_ns: u64,
    last_nxdomain_alert_ns: u64,
    last_tunnel_alert_ns: u64,
    last_single_domain_alert_ns: u64,
}

const TLS_JA4_PROMOTE_MIN_OBS: u64 = 2;
const TLS_WARMUP_MAX_DISTINCT_JA4: usize = 4;

#[derive(Debug, Default)]
struct ServiceTlsProfile {
    handshakes: u64,
    known_ja4s: HashSet<String>,
    warmup_ja4_counts: HashMap<String, u64>,
    known_alpns: HashSet<String>,
    last_seen_ns: u64,
    last_drift_alert_ns: u64,
}

/// Correlated Domain/TLS context linked to a `(pid, starttime, dest_ip)` connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionDpiContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
}

/// Unified threat alert emitted by [`DpiIntelligenceEngine`].
#[derive(Debug, Clone, Serialize)]
pub struct DpiIntelAlert {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct DomainBinding {
    domain: Option<String>,
    ja4: Option<String>,
    alpn: Option<String>,
    ts_ns: u64,
}

/// Stateful, bounded DPI Intelligence Engine combining ingestion, DNS query
/// intelligence (NXDOMAIN & subdomain cardinality), per-service TLS/JA4 drift,
/// certificate checks, and Domain ↔ IP ↔ Process ↔ Connection correlation.
#[derive(Debug)]
pub struct DpiIntelligenceEngine {
    pub pipeline: DpiIngestionPipeline,
    dns_actors: HashMap<(u32, Option<u64>), DnsActorWindow>,
    tls_profiles: HashMap<String, ServiceTlsProfile>,
    /// W8-L16: Keyed by `(pid, starttime, dest_ip)` -> latest domain/JA4/ALPN context
    /// so recycled PIDs cannot inherit a prior process's TLS/DNS bindings.
    conn_bindings: HashMap<(u32, Option<u64>, String), DomainBinding>,
    /// W8-L16: Latest domain queried/referenced by `(pid, starttime)` (for DNS→CONNECT join).
    actor_last_domain: crate::bounded_lru::BoundedLruMap<(u32, Option<u64>), (String, u64)>,
}

impl Default for DpiIntelligenceEngine {
    fn default() -> Self {
        Self {
            pipeline: DpiIngestionPipeline::default(),
            dns_actors: HashMap::new(),
            tls_profiles: HashMap::new(),
            conn_bindings: HashMap::new(),
            actor_last_domain: crate::bounded_lru::BoundedLruMap::new(MAX_DOMAIN_BINDINGS),
        }
    }
}

impl DpiIntelligenceEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// W8-L16 / R15-M-06: Reclaim per-process DPI bindings on `Kind::ProcExit` so exited
    /// PIDs cannot leak domain/JA4 context to recycled PIDs.
    pub fn on_proc_exit(&mut self, pid: u32, starttime: Option<u64>) {
        if let Some(st) = starttime {
            self.conn_bindings
                .retain(|(p, s, _), _| !(*p == pid && (*s == Some(st) || s.is_none())));
            self.actor_last_domain.remove(&(pid, Some(st)));
            self.actor_last_domain.remove(&(pid, None));
            self.dns_actors.remove(&(pid, Some(st)));
            self.dns_actors.remove(&(pid, None));
        } else {
            self.conn_bindings.retain(|(p, _, _), _| *p != pid);
            self.actor_last_domain.retain(|(p, _), _| *p != pid);
            self.dns_actors.retain(|(p, _), _| *p != pid);
        }
    }

    fn record_actor_domain(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        domain: String,
        ts_ns: u64,
    ) {
        if self.actor_last_domain.len() >= MAX_DOMAIN_BINDINGS {
            self.actor_last_domain.retain(|_, (_, t)| {
                ts_ns == 0 || *t == 0 || ts_ns.saturating_sub(*t) <= BINDING_TTL_NS
            });
        }
        self.actor_last_domain
            .insert((pid, starttime), (domain, ts_ns));
    }

    /// Observe a domain extracted from a live process command line (and update
    /// actor-to-domain binding + subdomain-cardinality tunneling state).
    pub fn observe_cmdline_domain(
        &mut self,
        proc: &ProcessInfo,
        domain: &str,
        ts_ns: u64,
    ) -> Option<DpiIntelAlert> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        self.record_actor_domain(proc.pid, proc.starttime, clean.clone(), ts_ns);
        self.record_dns_query(proc.pid, proc.starttime, &clean, 0, 1, ts_ns)
    }

    /// Bind an explicit DNS resolution `domain -> resolved_ip` for a process.
    #[allow(dead_code)]
    pub fn record_domain_ip_binding(&mut self, pid: u32, domain: &str, dest_ip: &str, ts_ns: u64) {
        self.record_domain_ip_binding_anchored(pid, None, domain, dest_ip, ts_ns);
    }

    /// W8-L16: Bind an explicit DNS resolution `domain -> resolved_ip` anchored to `(pid, starttime)`.
    pub fn record_domain_ip_binding_anchored(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        domain: &str,
        dest_ip: &str,
        ts_ns: u64,
    ) {
        if self.conn_bindings.len() >= MAX_DOMAIN_BINDINGS {
            self.prune_bindings(ts_ns);
        }
        let dest_key =
            crate::net_canon::canonicalize_ip_str(dest_ip).unwrap_or_else(|| dest_ip.to_string());
        let entry = self
            .conn_bindings
            .entry((pid, starttime, dest_key))
            .or_insert_with(|| DomainBinding {
                domain: None,
                ja4: None,
                alpn: None,
                ts_ns,
            });
        entry.domain = Some(domain.to_ascii_lowercase());
        entry.ts_ns = ts_ns;
    }

    /// Look up correlated Domain / JA4 / ALPN context for an outbound connection
    /// `(pid, dest_ip)` inside `Detector::judge_connect`.
    #[allow(dead_code)]
    pub fn correlate_connection(
        &self,
        pid: u32,
        dest_ip: &str,
        now_ns: u64,
    ) -> Option<ConnectionDpiContext> {
        self.correlate_connection_anchored(pid, None, dest_ip, now_ns)
    }

    /// W8-L16: Look up correlated Domain / JA4 / ALPN context anchored to `(pid, starttime, dest_ip)`.
    pub fn correlate_connection_anchored(
        &self,
        pid: u32,
        starttime: Option<u64>,
        dest_ip: &str,
        now_ns: u64,
    ) -> Option<ConnectionDpiContext> {
        let dest_key =
            crate::net_canon::canonicalize_ip_str(dest_ip).unwrap_or_else(|| dest_ip.to_string());
        let lookup_binding = |st: Option<u64>| {
            self.conn_bindings
                .get(&(pid, st, dest_key.clone()))
                .filter(|b| {
                    b.ts_ns == 0 || now_ns == 0 || now_ns.saturating_sub(b.ts_ns) <= BINDING_TTL_NS
                })
                .map(|b| ConnectionDpiContext {
                    domain: b.domain.clone(),
                    ja4: b.ja4.clone(),
                    alpn: b.alpn.clone(),
                })
        };
        if let Some(ctx) = lookup_binding(starttime) {
            return Some(ctx);
        }
        if starttime.is_none() {
            if let Some(b) = self
                .conn_bindings
                .iter()
                .filter(|((p, _, ip), b)| {
                    *p == pid
                        && *ip == dest_key
                        && (b.ts_ns == 0
                            || now_ns == 0
                            || now_ns.saturating_sub(b.ts_ns) <= BINDING_TTL_NS)
                })
                .max_by_key(|(_, b)| b.ts_ns)
                .map(|(_, b)| b)
            {
                return Some(ConnectionDpiContext {
                    domain: b.domain.clone(),
                    ja4: b.ja4.clone(),
                    alpn: b.alpn.clone(),
                });
            }
        }
        let lookup_actor = |st: Option<u64>| {
            self.actor_last_domain
                .peek(&(pid, st))
                .filter(|(_, ts)| {
                    *ts == 0 || now_ns == 0 || now_ns.saturating_sub(*ts) <= BINDING_TTL_NS
                })
                .map(|(dom, _)| ConnectionDpiContext {
                    domain: Some(dom.clone()),
                    ja4: None,
                    alpn: None,
                })
        };
        if let Some(ctx) = lookup_actor(starttime) {
            return Some(ctx);
        }

        None
    }

    /// Ingest one bounded wire header packet through `DpiIngestionPipeline` and
    /// immediately evaluate DNS intelligence, TLS SNI/ALPN/JA4 anomalies, and
    /// per-service TLS/JA4 baseline drift.
    #[allow(dead_code)]
    pub fn ingest_and_analyze_wire(&mut self, pkt: BoundedWirePacket) -> Option<DpiIntelAlert> {
        if !self.pipeline.enqueue(pkt) {
            return None;
        }
        let p = self.pipeline.pop()?;

        // 1. Try TLS ClientHello
        if let Some(tls_meta) = parse_tls_client_hello(&p.payload) {
            if self.conn_bindings.len() >= MAX_DOMAIN_BINDINGS {
                self.prune_bindings(p.ts_ns);
            }
            let dest_key = crate::net_canon::canonicalize_ip_str(&p.dest_ip)
                .unwrap_or_else(|| p.dest_ip.clone());
            let b = self
                .conn_bindings
                .entry((p.pid, p.starttime, dest_key))
                .or_insert_with(|| DomainBinding {
                    domain: None,
                    ja4: None,
                    alpn: None,
                    ts_ns: p.ts_ns,
                });
            if let Some(ref sni) = tls_meta.sni {
                b.domain = Some(sni.to_ascii_lowercase());
            }
            b.ja4 = Some(tls_meta.ja4.clone());
            b.alpn = tls_meta.alpn_first.clone();
            b.ts_ns = p.ts_ns;

            // Check direct TLS threats (IP-literal SNI, legacy TLS, DGA SNI)
            if let Some(sig) = analyze_tls_threat(&tls_meta) {
                return Some(DpiIntelAlert {
                    kind: sig.kind,
                    mitre_technique: sig.mitre_technique,
                    severity: sig.severity,
                    domain: sig.sni,
                    ja4: Some(sig.ja4),
                    summary: sig.summary.to_string(),
                });
            }

            // Check missing SNI on port 443 to external IP
            if p.dest_port == Some(443) && tls_meta.sni.is_none() {
                return Some(DpiIntelAlert {
                    kind: "tls_missing_sni_on_443",
                    mitre_technique: "T1071.001",
                    severity: Severity::Medium,
                    domain: None,
                    ja4: Some(tls_meta.ja4),
                    summary: "outbound TLS handshake on port 443 omitted SNI extension".to_string(),
                });
            }

            // Check per-service TLS/JA4 profile drift (detects injected foreign TLS stack!)
            return self.check_tls_profile_drift(&p.service_key, &tls_meta, p.ts_ns);
        }

        // 2. Try RFC 1035 DNS message
        if let Some(dns_meta) = parse_dns_message(&p.payload) {
            // R36-T2-02 + R36-T2-09: Evaluate every question in `all_questions()` and
            // gate actor-domain binding and NXDOMAIN rcode strictly on `dns_meta.is_response`.
            let eff_rcode = if dns_meta.is_response {
                dns_meta.rcode
            } else {
                0
            };
            let mut best_alert: Option<DpiIntelAlert> = None;
            for (qname, qtype) in dns_meta.all_questions() {
                if qname.is_empty() {
                    continue;
                }
                if dns_meta.is_response && dns_meta.rcode == 0 {
                    self.record_actor_domain(p.pid, p.starttime, qname.to_string(), p.ts_ns);
                }
                if let Some(a) =
                    self.record_dns_query(p.pid, p.starttime, qname, eff_rcode, qtype, p.ts_ns)
                {
                    if best_alert
                        .as_ref()
                        .is_none_or(|cur| a.severity > cur.severity)
                    {
                        best_alert = Some(a);
                    }
                }
            }
            return best_alert;
        }

        self.pipeline.stats.malformed = self.pipeline.stats.malformed.saturating_add(1);
        None
    }

    fn record_dns_query(
        &mut self,
        pid: u32,
        starttime: Option<u64>,
        qname: &str,
        rcode: u8,
        qtype: u16,
        ts_ns: u64,
    ) -> Option<DpiIntelAlert> {
        // W8-M19: Always record the query in the actor window BEFORE evaluating
        // single-domain heuristics so per-query DGA alerts never starve the
        // higher-severity NXDOMAIN burst or subdomain-cardinality accumulators.
        let key = (pid, starttime);
        if !self.dns_actors.contains_key(&key) && self.dns_actors.len() >= MAX_DNS_ACTORS {
            if let Some(oldest) = self
                .dns_actors
                .iter()
                .min_by_key(|(_, w)| w.last_seen_ns)
                .map(|(k, _)| *k)
            {
                self.dns_actors.remove(&oldest);
            }
        }
        let win = self
            .dns_actors
            .entry(key)
            .or_insert_with(|| DnsActorWindow {
                queries: VecDeque::new(),
                last_seen_ns: ts_ns,
                last_nxdomain_alert_ns: 0,
                last_tunnel_alert_ns: 0,
                last_single_domain_alert_ns: 0,
            });
        win.last_seen_ns = win.last_seen_ns.max(ts_ns);
        if ts_ns > 0 {
            while let Some(front) = win.queries.front() {
                if front.0 > 0 && ts_ns.saturating_sub(front.0) > DNS_WINDOW_NS {
                    win.queries.pop_front();
                } else {
                    break;
                }
            }
        }
        if win.queries.len() >= 128 {
            win.queries.pop_front();
        }
        win.queries
            .push_back((ts_ns, qname.to_string(), rcode, qtype));

        // 1. NXDOMAIN burst (RCODE == 3 across >= 8 distinct domains -> active DGA!)
        let nx_domains: HashSet<&str> = win
            .queries
            .iter()
            .filter(|(_, _, rc, _)| *rc == 3)
            .map(|(_, d, _, _)| d.as_str())
            .collect();
        let nx_cd_ok = win.last_nxdomain_alert_ns == 0
            || ts_ns == 0
            || ts_ns.saturating_sub(win.last_nxdomain_alert_ns) >= DPI_ALERT_COOLDOWN_NS;
        if nx_domains.len() >= 8 && nx_cd_ok {
            win.last_nxdomain_alert_ns = ts_ns;
            return Some(DpiIntelAlert {
                kind: "dga_nxdomain_burst",
                mitre_technique: "T1568.002",
                severity: Severity::Critical,
                domain: Some(qname.to_string()),
                ja4: None,
                summary: format!(
                    "process triggered {} distinct NXDOMAIN responses in 60s (active DGA)",
                    nx_domains.len()
                ),
            });
        }

        // 2. High-cardinality unique subdomains under one base domain (DNS tunneling!)
        if let Some(base) = base_domain_of(qname) {
            let unique_subs: HashSet<&str> = win
                .queries
                .iter()
                .filter(|(_, d, _, _)| {
                    d.strip_suffix(&base)
                        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
                })
                .map(|(_, d, _, _)| d.as_str())
                .collect();
            let tun_cd_ok = win.last_tunnel_alert_ns == 0
                || ts_ns == 0
                || ts_ns.saturating_sub(win.last_tunnel_alert_ns) >= DPI_ALERT_COOLDOWN_NS;
            if unique_subs.len() >= 12 && tun_cd_ok {
                win.last_tunnel_alert_ns = ts_ns;
                return Some(DpiIntelAlert {
                    kind: "dns_tunneling_subdomain_cardinality",
                    mitre_technique: "T1071.004",
                    severity: Severity::Critical,
                    domain: Some(base.clone()),
                    ja4: None,
                    summary: format!(
                        "process queried {} distinct subdomains under '{}' in 60s (DNS tunneling)",
                        unique_subs.len(),
                        base
                    ),
                });
            }
        }

        // 3. Single-domain DGA / long-label tunneling check with independent cooldown.
        if let Some(sig) = analyze_dns_domain(qname) {
            let single_cd_ok = win.last_single_domain_alert_ns == 0
                || ts_ns == 0
                || ts_ns.saturating_sub(win.last_single_domain_alert_ns) >= DPI_ALERT_COOLDOWN_NS;
            if single_cd_ok {
                win.last_single_domain_alert_ns = ts_ns;
                return Some(DpiIntelAlert {
                    kind: sig.kind,
                    mitre_technique: sig.mitre_technique,
                    severity: Severity::High,
                    domain: Some(sig.domain),
                    ja4: None,
                    summary: sig.summary.to_string(),
                });
            }
        }

        None
    }

    fn check_tls_profile_drift(
        &mut self,
        service_key: &str,
        meta: &TlsClientHelloMeta,
        ts_ns: u64,
    ) -> Option<DpiIntelAlert> {
        if service_key.is_empty() {
            return None;
        }
        if !self.tls_profiles.contains_key(service_key)
            && self.tls_profiles.len() >= MAX_TLS_PROFILES
        {
            if let Some(oldest) = self
                .tls_profiles
                .iter()
                .min_by_key(|(_, p)| p.last_seen_ns)
                .map(|(k, _)| k.clone())
            {
                self.tls_profiles.remove(&oldest);
            }
        }

        let prof = self
            .tls_profiles
            .entry(service_key.to_string())
            .or_default();
        prof.last_seen_ns = prof.last_seen_ns.max(ts_ns);
        prof.handshakes = prof.handshakes.saturating_add(1);

        let ja4_known = prof.known_ja4s.contains(&meta.ja4);
        let alpn_str = meta.alpn_first.as_deref().unwrap_or("none");
        let warmed = prof.handshakes > TLS_BASELINE_WARMUP;

        // R19-T3-02: Only auto-learn JA4 and ALPN fingerprints during warmup so
        // novel post-warmup attacker fingerprints cannot poison the baseline and
        // silence subsequent drift alerts.
        // R36-T2-05: Require >= 2 observations during warmup before promoting a JA4
        // into `known_ja4s` and alert if > 4 distinct JA4s appear during warmup.
        if !warmed {
            let obs = prof
                .warmup_ja4_counts
                .entry(meta.ja4.clone())
                .and_modify(|c| *c = c.saturating_add(1))
                .or_insert(1);
            if *obs >= TLS_JA4_PROMOTE_MIN_OBS && !ja4_known && prof.known_ja4s.len() < 16 {
                prof.known_ja4s.insert(meta.ja4.clone());
            }
            if prof.known_alpns.len() < 16 {
                prof.known_alpns.insert(alpn_str.to_string());
            }
            let drift_cd_ok = prof.last_drift_alert_ns == 0
                || ts_ns == 0
                || ts_ns.saturating_sub(prof.last_drift_alert_ns) >= DPI_ALERT_COOLDOWN_NS;
            if prof.warmup_ja4_counts.len() > TLS_WARMUP_MAX_DISTINCT_JA4 && drift_cd_ok {
                prof.last_drift_alert_ns = ts_ns;
                return Some(DpiIntelAlert {
                    kind: "tls_ja4_warmup_anomaly",
                    mitre_technique: "T1071.001",
                    severity: Severity::High,
                    domain: meta.sni.clone(),
                    ja4: Some(meta.ja4.clone()),
                    summary: format!(
                        "service '{}' emitted {} distinct JA4 TLS fingerprints during warmup (possible baseline poisoning)",
                        service_key,
                        prof.warmup_ja4_counts.len()
                    ),
                });
            }
        } else if !prof.warmup_ja4_counts.is_empty() {
            // R39-T2-06: Reclaim warmup observation map once profile warmup completes.
            prof.warmup_ja4_counts.clear();
        }

        let drift_cd_ok = prof.last_drift_alert_ns == 0
            || ts_ns == 0
            || ts_ns.saturating_sub(prof.last_drift_alert_ns) >= DPI_ALERT_COOLDOWN_NS;
        if warmed && !ja4_known && drift_cd_ok {
            prof.last_drift_alert_ns = ts_ns;
            return Some(DpiIntelAlert {
                kind: "tls_ja4_profile_drift",
                mitre_technique: "T1071.001",
                severity: Severity::High,
                domain: meta.sni.clone(),
                ja4: Some(meta.ja4.clone()),
                summary: format!(
                    "warmed-up service '{}' emitted a novel JA4 TLS fingerprint ({})",
                    service_key, meta.ja4
                ),
            });
        }

        None
    }

    fn prune_bindings(&mut self, now_ns: u64) {
        if now_ns > 0 {
            self.conn_bindings
                .retain(|_, b| b.ts_ns == 0 || now_ns.saturating_sub(b.ts_ns) <= BINDING_TTL_NS);
        }
        if self.conn_bindings.len() >= MAX_DOMAIN_BINDINGS {
            if let Some(oldest) = self
                .conn_bindings
                .iter()
                .min_by_key(|(_, b)| b.ts_ns)
                .map(|(k, _)| k.clone())
            {
                self.conn_bindings.remove(&oldest);
            }
        }
    }
}

/// Encode a bounded DPI wire-header datagram frame for `DpiUnixSocketTap`:
/// `[pid:u32 LE][port:u16 LE][ip_len:u8][ip_utf8][payload (<= MAX_PAYLOAD_BYTES)]`.
#[allow(dead_code)]
pub fn encode_dpi_frame(
    pid: u32,
    dest_port: u16,
    dest_ip: &str,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let ip_bytes = dest_ip.as_bytes();
    if ip_bytes.is_empty()
        || ip_bytes.len() > 64
        || payload.is_empty()
        || payload.len() > MAX_PAYLOAD_BYTES
    {
        return None;
    }
    let mut out = Vec::with_capacity(7 + ip_bytes.len() + payload.len());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(&dest_port.to_le_bytes());
    out.push(ip_bytes.len() as u8);
    out.extend_from_slice(ip_bytes);
    out.extend_from_slice(payload);
    Some(out)
}

/// Decode a bounded DPI wire-header datagram frame into a `BoundedWirePacket`.
pub fn decode_dpi_frame(buf: &[u8], now_ns: u64) -> Option<BoundedWirePacket> {
    if buf.len() < 8 {
        return None;
    }
    let pid = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if pid == 0 {
        return None;
    }
    let port_raw = u16::from_le_bytes(buf[4..6].try_into().ok()?);
    let ip_len = buf[6] as usize;
    if ip_len == 0 || ip_len > 64 || 7 + ip_len >= buf.len() {
        return None;
    }
    let dest_ip_str = std::str::from_utf8(&buf[7..7 + ip_len]).ok()?;
    // Reject control/whitespace characters to prevent log/CEF injection via crafted frames.
    if dest_ip_str.parse::<IpAddr>().is_err() {
        return None;
    }
    let dest_ip = dest_ip_str.to_string();
    let payload = &buf[7 + ip_len..];
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    Some(BoundedWirePacket {
        pid,
        starttime: None,
        service_key: format!("pid:{pid}"),
        dest_ip,
        dest_port: (port_raw > 0).then_some(port_raw),
        ts_ns: now_ns,
        payload: payload.to_vec(),
    })
}

/// Real, non-blocking, strictly bounded Unix Datagram wire-header tap for live
/// DNS/TLS metadata ingestion (e.g., from CoreDNS/Envoy/BPF sidecar taps).
pub struct DpiUnixSocketTap {
    sock: std::os::unix::net::UnixDatagram,
    path: std::path::PathBuf,
    unauth_peer_drops: std::sync::atomic::AtomicU64,
    malformed_drops: std::sync::atomic::AtomicU64,
}

impl DpiUnixSocketTap {
    /// Safely bind a non-blocking, owner-only (`0600`) Unix datagram socket.
    /// Refuses relative paths, `..` traversal, symlinked/unowned/group-or-world-writable
    /// parents. M-03: bind inside a private `0700` staging directory, chmod the
    /// socket to `0600` there, then atomically rename it into the target path.
    /// This closes the bind-to-chmod window without mutating the process umask.
    pub fn bind(path: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        struct StageGuard {
            dir: std::path::PathBuf,
            sock: std::path::PathBuf,
        }
        impl Drop for StageGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.sock);
                let _ = std::fs::remove_dir(&self.dir);
            }
        }

        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "dpi socket path must be absolute without parent traversal",
            ));
        }
        let Some(parent) = path.parent() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "dpi socket path must have a parent directory",
            ));
        };
        if path.file_name().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "dpi socket path must name a socket",
            ));
        }
        // RC7-079: Walk every ancestor directory from `/` down to `parent`,
        // refusing symlinks, untrusted ownership, or unsticky group/world write bits.
        // SAFETY: `geteuid()` has no memory invariants.
        let my_uid = unsafe { libc::geteuid() };
        let mut cur = std::path::PathBuf::new();
        for comp in parent.components() {
            cur.push(comp);
            let meta = std::fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dpi socket ancestor must be a real non-symlink directory",
                ));
            }
            let owner_uid = meta.uid();
            if owner_uid != 0 && owner_uid != my_uid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dpi socket ancestor directory is not owned by root or current user",
                ));
            }
            let mode = meta.mode();
            let is_immediate_parent = cur == parent;
            let sticky_root_dir = owner_uid == 0 && (mode & 0o1000) != 0;
            if (mode & 0o022) != 0 && (is_immediate_parent || !sticky_root_dir) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dpi socket parent directory must not be group- or world-writable",
                ));
            }
        }

        // M-03: a private staging directory in the same (already validated)
        // parent gives us an atomic rename into the final path. The directory is
        // created with mode 0700 and explicitly re-chmodded so the process umask
        // cannot widen it.
        let mut staged = None;
        for _ in 0..32 {
            let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = parent.join(format!(".wd{}{:x}", std::process::id(), seq));
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    if let Err(err) =
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    {
                        let _ = std::fs::remove_dir(&dir);
                        return Err(err);
                    }
                    staged = Some(dir);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        let Some(stage_dir) = staged else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not create a private dpi socket staging directory",
            ));
        };
        let staged_sock = stage_dir.join("s");
        let guard = StageGuard {
            dir: stage_dir,
            sock: staged_sock.clone(),
        };
        if staged_sock.as_os_str().as_encoded_bytes().len() >= 108 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "dpi socket staging path exceeds the Unix socket path limit",
            ));
        }

        let sock = std::os::unix::net::UnixDatagram::bind(&staged_sock)?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
        sock.set_nonblocking(true)?;
        // RC7-079: Enable `SO_PASSCRED` so `recvmsg` authenticates kernel peer UIDs.
        {
            use std::os::fd::AsRawFd;
            let one: libc::c_int = 1;
            // SAFETY: valid bound Unix socket descriptor and initialized c_int option.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PASSCRED,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        // Refuse to replace anything but a stale socket, then atomically move
        // the already-0600 socket into place.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "refusing to unlink non-socket path for dpi tap",
                ));
            }
            std::fs::remove_file(path)?;
        }
        std::fs::rename(&staged_sock, path)?;
        let _ = std::fs::remove_dir(&guard.dir);
        Ok(Self {
            sock,
            path: path.to_path_buf(),
            unauth_peer_drops: std::sync::atomic::AtomicU64::new(0),
            malformed_drops: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Return `(unauthenticated_peer_drops, malformed_frame_drops)` since bind.
    pub fn drop_counts(&self) -> (u64, u64) {
        (
            self.unauth_peer_drops
                .load(std::sync::atomic::Ordering::Relaxed),
            self.malformed_drops
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Drain up to `max_batch` bounded wire-header packets without blocking,
    /// authenticating kernel `SCM_CREDENTIALS` peer UIDs (`0` or current euid).
    pub fn poll_packets(&self, max_batch: usize, now_ns: u64) -> Vec<BoundedWirePacket> {
        use std::os::fd::AsRawFd;
        let mut out = Vec::new();
        let mut buf = [0u8; 7 + 64 + MAX_PAYLOAD_BYTES];
        // R24-T3-01: 8-byte aligned control buffer for libc::cmsghdr (avoids UB).
        let mut cmsg_buf = [0u64; 16];
        // SAFETY: `geteuid()` has no memory invariants.
        let my_uid = unsafe { libc::geteuid() };
        let fd = self.sock.as_raw_fd();
        for _ in 0..max_batch {
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;
            // SAFETY: valid `msghdr` with properly sized `iov` and `msg_control`.
            let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
            if n <= 0 {
                break;
            }
            let n = n as usize;
            let mut cred_ok = false;
            // SAFETY: walking kernel-populated `cmsghdr` buffer bounded by `msg_controllen`.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
                        && (*cmsg).cmsg_len as usize
                            >= libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize
                    {
                        let mut ucred: libc::ucred = std::mem::zeroed();
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(cmsg),
                            (&mut ucred as *mut libc::ucred).cast::<u8>(),
                            std::mem::size_of::<libc::ucred>(),
                        );
                        cred_ok = ucred.uid == 0 || ucred.uid == my_uid;
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            if !cred_ok {
                self.unauth_peer_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            if let Some(pkt) = decode_dpi_frame(&buf[..n], now_ns) {
                out.push(pkt);
            } else {
                self.malformed_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        out
    }
}

impl Drop for DpiUnixSocketTap {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_client_hello(sni: &str, alpn: &str, extra_cipher: Option<u16>) -> Vec<u8> {
        let mut exts = Vec::new();
        if !sni.is_empty() {
            let sni_b = sni.as_bytes();
            let sni_list_len = (3 + sni_b.len()) as u16;
            let sni_ext_len = 2 + sni_list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&sni_ext_len.to_be_bytes());
            exts.extend_from_slice(&sni_list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
            exts.extend_from_slice(sni_b);
        }
        if !alpn.is_empty() {
            let alpn_b = alpn.as_bytes();
            let alpn_list_len = (1 + alpn_b.len()) as u16;
            let alpn_ext_len = 2 + alpn_list_len;
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
            exts.extend_from_slice(&alpn_list_len.to_be_bytes());
            exts.push(alpn_b.len() as u8);
            exts.extend_from_slice(alpn_b);
        }
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2u8);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0);
        let mut ciphers = vec![0x0a0au16, 0x1301u16, 0x1302u16];
        if let Some(c) = extra_cipher {
            ciphers.push(c);
        }
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let blen = body.len() as u32;
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_dns_packet(labels: &[&str], rcode: u8) -> Vec<u8> {
        let flags: u16 = 0x8180 | u16::from(rcode & 0x0f);
        let mut pkt = vec![
            0x12,
            0x34,
            (flags >> 8) as u8,
            (flags & 0xff) as u8,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for l in labels {
            pkt.push(l.len() as u8);
            pkt.extend_from_slice(l.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    }

    #[test]
    fn ingestion_enforces_size_bounds_and_detects_ja4_profile_drift_and_binding() {
        let mut eng = DpiIntelligenceEngine::new();

        // Oversized payload is cleanly dropped and accounted for
        let oversized = BoundedWirePacket {
            pid: 10,
            starttime: Some(1),
            service_key: "api.service".to_string(),
            dest_ip: "203.0.113.5".to_string(),
            dest_port: Some(443),
            ts_ns: 1_000,
            payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
        };
        assert!(eng.ingest_and_analyze_wire(oversized).is_none());
        assert_eq!(eng.pipeline.stats.dropped_oversized, 1);

        // Warm up 11 normal handshakes on api.service
        let normal_ch = build_sample_client_hello("api.example.org", "h2", None);
        for i in 1..=11u64 {
            let p = BoundedWirePacket {
                pid: 42,
                starttime: Some(7),
                service_key: "api.service".to_string(),
                dest_ip: "203.0.113.10".to_string(),
                dest_port: Some(443),
                ts_ns: i * 2_000_000_000,
                payload: normal_ch.clone(),
            };
            assert!(eng.ingest_and_analyze_wire(p).is_none());
        }

        // Domain <-> IP <-> Process correlation is populated
        let ctx = eng
            .correlate_connection(42, "203.0.113.10", 25_000_000_000)
            .expect("connection must resolve correlated SNI and JA4");
        assert_eq!(ctx.domain.as_deref(), Some("api.example.org"));
        assert!(ctx.ja4.is_some());

        // Suddenly api.service emits a foreign JA4 fingerprint -> drift alert!
        let foreign_ch = build_sample_client_hello("cdn.example.org", "h2", Some(0x1303));
        let drift = eng
            .ingest_and_analyze_wire(BoundedWirePacket {
                pid: 42,
                starttime: Some(7),
                service_key: "api.service".to_string(),
                dest_ip: "203.0.113.99".to_string(),
                dest_port: Some(443),
                ts_ns: 30_000_000_000,
                payload: foreign_ch,
            })
            .expect("novel JA4 after warmup must trigger tls_ja4_profile_drift");
        assert_eq!(drift.kind, "tls_ja4_profile_drift");
    }

    #[test]
    fn detects_nxdomain_dga_burst_subdomain_tunneling_and_suspicious_certs() {
        let mut eng = DpiIntelligenceEngine::new();
        let mut nx_alert = None;
        for i in 1..=9u64 {
            let pkt = build_dns_packet(&[&format!("dga{i}test"), "example", "net"], 3);
            let res = eng.ingest_and_analyze_wire(BoundedWirePacket {
                pid: 77,
                starttime: Some(5),
                service_key: "worker".to_string(),
                dest_ip: "1.1.1.1".to_string(),
                dest_port: Some(53),
                ts_ns: i * 1_000_000_000,
                payload: pkt,
            });
            if res.is_some() {
                nx_alert = res;
            }
        }
        assert_eq!(
            nx_alert.expect("8+ NXDOMAINs must fire").kind,
            "dga_nxdomain_burst"
        );

        let mut tun_alert = None;
        for i in 1..=13u64 {
            let pkt = build_dns_packet(&[&format!("chunk{i}"), "tun", "org"], 0);
            let res = eng.ingest_and_analyze_wire(BoundedWirePacket {
                pid: 88,
                starttime: Some(6),
                service_key: "worker".to_string(),
                dest_ip: "1.1.1.1".to_string(),
                dest_port: Some(53),
                ts_ns: i * 1_000_000_000,
                payload: pkt,
            });
            if res.is_some() {
                tun_alert = res;
            }
        }
        assert_eq!(
            tun_alert.expect("12+ unique subdomains must fire").kind,
            "dns_tunneling_subdomain_cardinality"
        );

        let cert = CertMetadata {
            subject_cn: "Major Cobalt Strike".to_string(),
            issuer_cn: "Major Cobalt Strike".to_string(),
            san_dns: vec!["c2.example.org".to_string()],
            not_before_epoch: 1_700_000_000,
            not_after_epoch: 1_800_000_000,
            self_signed: true,
            key_bits: 2048,
        };
        let cs = analyze_certificate_metadata(
            &cert,
            "203.0.113.5",
            Some("c2.example.org"),
            1_750_000_000,
        )
        .expect("Cobalt Strike cert must trigger");
        assert_eq!(cs.kind, "known_c2_framework_certificate");
    }

    #[test]
    fn dpi_unix_socket_tap_enforces_trust_0600_roundtrip_and_drop_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warden-dpi-tap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // 0. Refuses group/world-writable parent directories (M-4)
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod 0777");
        assert!(DpiUnixSocketTap::bind(&dir.join("unsafe.sock")).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // 1. Refuses to unlink an existing regular file
        let reg = dir.join("not_a_socket");
        std::fs::write(&reg, b"keep me").expect("write regular file");
        assert!(DpiUnixSocketTap::bind(&reg).is_err());
        assert!(reg.exists());

        // 2. Binds socket with 0600 permissions, round-trips frame, and removes on Drop
        let sock_path = dir.join("dpi.sock");
        {
            let tap = DpiUnixSocketTap::bind(&sock_path).expect("bind dpi socket");
            let mode = std::fs::symlink_metadata(&sock_path)
                .expect("stat sock")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let sender = std::os::unix::net::UnixDatagram::unbound().expect("unbound sender");
            let frame = encode_dpi_frame(777, 443, "198.51.100.10", b"\x16\x03\x01\x00\x05hello")
                .expect("encode frame");
            sender.send_to(&frame, &sock_path).expect("send frame");

            let pkts = tap.poll_packets(8, 1_000);
            assert_eq!(pkts.len(), 1);
            assert_eq!(pkts[0].pid, 777);
            assert_eq!(pkts[0].dest_port, Some(443));
            assert_eq!(pkts[0].dest_ip, "198.51.100.10");
        }
        assert!(!sock_path.exists(), "socket must be cleaned up on Drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave6_actor_domain_lru_and_dns_exit_cleanup() {
        let mut eng = DpiIntelligenceEngine::new();
        // R8-H-01: 5,000-entry churn must retain the most recent active actors via LRU, never wipe all.
        for i in 0..5_000u32 {
            eng.record_actor_domain(
                10_000 + i,
                Some(i as u64),
                format!("d{i}.example"),
                1_000 + i as u64,
            );
        }
        assert_eq!(eng.actor_last_domain.len(), MAX_DOMAIN_BINDINGS);
        assert!(eng.actor_last_domain.peek(&(14_999, Some(4_999))).is_some());
        assert!(eng.actor_last_domain.peek(&(10_000, Some(0))).is_none());

        // R15-M-06: on_proc_exit(pid, Some(st)) must remove unanchored (pid, None) dns_actors entry.
        let mk_win = || DnsActorWindow {
            queries: VecDeque::new(),
            last_seen_ns: 0,
            last_nxdomain_alert_ns: 0,
            last_tunnel_alert_ns: 0,
            last_single_domain_alert_ns: 0,
        };
        eng.dns_actors.insert((777, None), mk_win());
        eng.dns_actors.insert((777, Some(42)), mk_win());
        eng.on_proc_exit(777, Some(42));
        assert!(!eng.dns_actors.contains_key(&(777, None)));
        assert!(!eng.dns_actors.contains_key(&(777, Some(42))));
    }
}

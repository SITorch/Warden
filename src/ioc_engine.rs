//! ioc_engine.rs — Real-time Threat Intelligence & Indicator of Compromise (IoC)
//! matching engine (IPv4/IPv6 exact & CIDR prefixes, malicious domains/subdomains,
//! known-bad JA4 TLS fingerprints, and malicious binary SHA-256 hashes).
//!
//! Design invariants:
//! * Pure `std` + `serde` — zero new Cargo dependencies, zero `unsafe`.
//! * O(1) hash lookup for exact IPs, domains, JA4s, and SHA-256 hashes;
//!   bounded CIDR list (`MAX_CIDRS = 4096`) for prefix matching.
//! * Ships with high-confidence built-in C2/malware JA4 & indicator hooks and
//!   supports dynamic feed loading (`load_feed_lines`) at runtime.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::detect::Severity;

const MAX_EXACT_IOCS: usize = 32_768;
const MAX_CIDRS: usize = 4096;

/// Attribution metadata attached to an IoC entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IocMeta {
    pub feed: String,
    pub threat_actor: String,
    pub mitre_technique: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_sha256: Option<String>,
    #[serde(default)]
    pub loaded_at_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch: Option<u64>,
}

/// Summary report returned after loading a file-backed IoC feed with SHA-256 provenance.
#[derive(Debug, Clone, Serialize)]
pub struct FeedLoadReport {
    pub path: String,
    pub sha256: String,
    pub loaded: usize,
    pub skipped_expired: usize,
    /// W8-M75: Count of malformed feed lines or invalid indicator values skipped.
    pub skipped_malformed: usize,
    /// W8-M75: Count of valid indicators dropped because table capacity was reached.
    pub skipped_capacity: usize,
}

/// Structured match returned when live telemetry hits a tracked IoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IocMatch {
    pub ioc_type: &'static str,
    pub indicator: String,
    pub feed: String,
    pub threat_actor: String,
    pub mitre_technique: String,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
struct CidrV4 {
    network: u32,
    mask: u32,
    label: String,
    meta: IocMeta,
}

#[derive(Debug, Clone)]
struct CidrV6 {
    network: u128,
    mask: u128,
    label: String,
    meta: IocMeta,
}

/// Bounded real-time Threat Intelligence / IoC matching engine.
#[derive(Debug, Default)]
pub struct IocEngine {
    ips: HashMap<IpAddr, IocMeta>,
    cidrs_v4: Vec<CidrV4>,
    cidrs_v6: Vec<CidrV6>,
    domains: HashMap<String, IocMeta>,
    ja4s: HashMap<String, IocMeta>,
    sha256s: HashMap<String, IocMeta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CidrInsertResult {
    Inserted,
    Capacity,
    Malformed,
}

impl IocEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an exact IPv4/IPv6 IoC (canonicalizing IPv4-mapped IPv6 addresses).
    #[allow(dead_code)]
    pub fn add_ip(&mut self, ip: IpAddr, meta: IocMeta) {
        let canon = canonical_ip(ip);
        if self.ips.len() < MAX_EXACT_IOCS {
            self.ips.insert(canon, meta);
        }
    }

    /// Add an IPv4 or IPv6 CIDR block (e.g., `"198.51.100.0/24"` or `"2001:db8::/32"`).
    /// R37-T2-10: Distinguish malformed CIDRs from per-family capacity saturation.
    pub(crate) fn add_cidr_checked(&mut self, cidr: &str, meta: IocMeta) -> CidrInsertResult {
        // V9-L06: Validate CIDR syntax and prefix bounds completely BEFORE checking
        // capacity so malformed entries never conflate with capacity limits.
        let Some((ip, prefix)) = crate::net_canon::parse_canonical_cidr(cidr) else {
            return CidrInsertResult::Malformed;
        };
        match ip {
            // WRD-27: Reject `/0` CIDRs (`0.0.0.0/0`) so a malformed or poisoned
            // feed can never match every IPv4 destination and trigger alert/quarantine DoS.
            IpAddr::V4(v4) => {
                let eff_prefix = u32::from(prefix);
                if !(1..=32).contains(&eff_prefix) {
                    return CidrInsertResult::Malformed;
                }
                let mask = u32::MAX << (32 - eff_prefix);
                let net = u32::from(v4) & mask;
                if let Some(existing) = self
                    .cidrs_v4
                    .iter_mut()
                    .find(|c| c.network == net && c.mask == mask)
                {
                    existing.label = cidr.to_string();
                    existing.meta = meta;
                    return CidrInsertResult::Inserted;
                }
                if self.cidrs_v4.len() >= MAX_CIDRS {
                    return CidrInsertResult::Capacity;
                }
                self.cidrs_v4.push(CidrV4 {
                    network: net,
                    mask,
                    label: cidr.to_string(),
                    meta,
                });
                CidrInsertResult::Inserted
            }
            // WRD-27: Reject `/0` CIDRs (`::/0`) so a malformed or poisoned
            // feed can never match every IPv6 destination.
            IpAddr::V6(v6) => {
                let prefix = u32::from(prefix);
                if !(1..=128).contains(&prefix) {
                    return CidrInsertResult::Malformed;
                }
                let mask = u128::MAX << (128 - prefix);
                let net = u128::from(v6) & mask;
                // R30-T3-01: Reject IPv6 CIDRs covering ::ffff:0.0.0.0/96 so a
                // malformed/poisoned feed cannot match 100% of canonicalized IPv4 traffic.
                if prefix <= 96 && (0x0000_0000_0000_0000_0000_ffff_0000_0000u128 & mask) == net {
                    return CidrInsertResult::Malformed;
                }
                if let Some(existing) = self
                    .cidrs_v6
                    .iter_mut()
                    .find(|c| c.network == net && c.mask == mask)
                {
                    existing.label = cidr.to_string();
                    existing.meta = meta;
                    return CidrInsertResult::Inserted;
                }
                if self.cidrs_v6.len() >= MAX_CIDRS {
                    return CidrInsertResult::Capacity;
                }
                self.cidrs_v6.push(CidrV6 {
                    network: net,
                    mask,
                    label: cidr.to_string(),
                    meta,
                });
                CidrInsertResult::Inserted
            }
        }
    }

    #[allow(dead_code)]
    pub fn add_cidr(&mut self, cidr: &str, meta: IocMeta) -> bool {
        matches!(
            self.add_cidr_checked(cidr, meta),
            CidrInsertResult::Inserted
        )
    }

    /// W8-HI-16: Canonicalize domain IOC entries from feeds and API callers:
    /// trim whitespace, strip leading wildcard (`*.`) or leading dot (`.`),
    /// strip trailing dot (`.`), and lowercase so wildcard entries like
    /// `*.evil.com` or `.evil.com` match both `evil.com` and all subdomains
    /// via `match_domain`'s parent-suffix walk.
    /// R38-T2-01: RFC 3492 Punycode encoding for a single lowercased non-ASCII label.
    fn punycode_encode_label(label: &str) -> Option<String> {
        const BASE: u32 = 36;
        const TMIN: u32 = 1;
        const TMAX: u32 = 26;
        const SKEW: u32 = 38;
        const DAMP: u32 = 700;
        const INITIAL_BIAS: u32 = 72;
        const INITIAL_N: u32 = 128;

        fn encode_digit(d: u32) -> char {
            if d < 26 {
                (b'a' + d as u8) as char
            } else {
                (b'0' + (d - 26) as u8) as char
            }
        }
        fn adapt(mut delta: u32, numpoints: u32, firsttime: bool) -> u32 {
            delta = if firsttime { delta / DAMP } else { delta / 2 };
            delta += delta / numpoints;
            let mut k = 0u32;
            while delta > ((BASE - TMIN) * TMAX) / 2 {
                delta /= BASE - TMIN;
                k += BASE;
            }
            k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
        }

        let input: Vec<u32> = label.chars().map(|c| c as u32).collect();
        let mut out = String::from("xn--");
        let mut b = 0u32;
        for &cp in &input {
            if cp < 0x80 {
                out.push(char::from_u32(cp)?);
                b += 1;
            }
        }
        let mut h = b;
        if b > 0 {
            out.push('-');
        }
        let mut n = INITIAL_N;
        let mut delta = 0u32;
        let mut bias = INITIAL_BIAS;
        let input_len = input.len() as u32;
        while h < input_len {
            let m = input.iter().copied().filter(|&cp| cp >= n).min()?;
            delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
            n = m;
            for &cp in &input {
                if cp < n {
                    delta = delta.checked_add(1)?;
                } else if cp == n {
                    let mut q = delta;
                    let mut k = BASE;
                    loop {
                        let t = if k <= bias {
                            TMIN
                        } else if k >= bias + TMAX {
                            TMAX
                        } else {
                            k - bias
                        };
                        if q < t {
                            break;
                        }
                        out.push(encode_digit(t + ((q - t) % (BASE - t))));
                        q = (q - t) / (BASE - t);
                        k += BASE;
                    }
                    out.push(encode_digit(q));
                    bias = adapt(delta, h + 1, h == b);
                    delta = 0;
                    h += 1;
                }
            }
            delta = delta.checked_add(1)?;
            n = n.checked_add(1)?;
        }
        Some(out)
    }

    /// R38-T2-01 / R39-T2-03: Canonicalize Unicode/IDN domains to lowercase ASCII A-labels
    /// (`xn--...`), folding fullwidth ASCII (`\u{FF01}..=\u{FF5E}`) and rejecting unencodable
    /// or non-NFC combining-mark labels rather than silently falling back to raw non-ASCII.
    fn canonicalize_idna_domain(domain: &str) -> String {
        let mut folded = String::with_capacity(domain.len());
        for c in domain.trim().chars() {
            match c {
                '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => folded.push('.'),
                '\u{FF01}'..='\u{FF5E}' => {
                    let ascii = ((c as u32) - 0xFEE0) as u8 as char;
                    folded.push(ascii);
                }
                // R40-T2-04: Reject decomposed combining diacritical marks across all
                // standard Unicode combining mark blocks (non-NFC) fail-closed.
                '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}' => return String::new(),
                _ => folded.push(c),
            }
        }
        let lowered = folded.to_lowercase();
        let trimmed = lowered.trim_end_matches('.');
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.is_ascii() {
            return trimmed.to_string();
        }
        let mut labels = Vec::new();
        for lbl in trimmed.split('.') {
            if lbl.is_ascii() {
                labels.push(lbl.to_string());
            } else {
                match Self::punycode_encode_label(lbl) {
                    Some(encoded) => labels.push(encoded),
                    None => return String::new(),
                }
            }
        }
        labels.join(".")
    }

    pub fn normalize_domain_entry(domain: &str) -> String {
        // R40-T2-03: Canonicalize/fold fullwidth ASCII and dots BEFORE stripping
        // leading `*.` and `.` prefixes so fullwidth wildcards (`＊.evil.com`)
        // are stripped cleanly instead of surviving as literal `*.`.
        let mut d = Self::canonicalize_idna_domain(domain);
        loop {
            if let Some(rest) = d.strip_prefix("*.") {
                d = rest.to_string();
            } else if let Some(rest) = d.strip_prefix('.') {
                d = rest.to_string();
            } else {
                break;
            }
        }
        d
    }

    /// Add a malicious domain (matches exact domain and any subdomain).
    #[allow(dead_code)]
    pub fn add_domain(&mut self, domain: &str, meta: IocMeta) {
        let clean = Self::normalize_domain_entry(domain);
        if !clean.is_empty() && self.domains.len() < MAX_EXACT_IOCS {
            self.domains.insert(clean, meta);
        }
    }

    /// Add a known-bad JA4 TLS fingerprint.
    #[allow(dead_code)]
    pub fn add_ja4(&mut self, ja4: &str, meta: IocMeta) {
        let clean = ja4.trim().to_ascii_lowercase();
        if !clean.is_empty() && self.ja4s.len() < MAX_EXACT_IOCS {
            self.ja4s.insert(clean, meta);
        }
    }

    /// Add a known-bad binary SHA-256 hex digest.
    #[allow(dead_code)]
    pub fn add_sha256(&mut self, digest: &str, meta: IocMeta) {
        let clean = digest.trim().to_ascii_lowercase();
        if clean.len() == 64
            && clean.bytes().all(|b| b.is_ascii_hexdigit())
            && self.sha256s.len() < MAX_EXACT_IOCS
        {
            self.sha256s.insert(clean, meta);
        }
    }

    /// W8-M75: Load newline-delimited IoC feed lines with expiration filtering at
    /// `now_epoch` and exact `(loaded, skipped_malformed, skipped_capacity, skipped_expired)` accounting.
    pub fn load_feed_lines_at(
        &mut self,
        feed_name: &str,
        text: &str,
        now_epoch: u64,
    ) -> FeedLoadReport {
        let mut loaded = 0usize;
        let mut skipped_expired = 0usize;
        let mut skipped_malformed = 0usize;
        let mut skipped_capacity = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() < 2 {
                skipped_malformed += 1;
                continue;
            }
            let kind = parts[0].to_ascii_lowercase();
            let val = parts[1];
            let actor = parts.get(2).copied().unwrap_or("unknown_actor");
            let mitre = parts.get(3).copied().unwrap_or("T1071");
            // R37-T2-04: Reject non-empty unparseable expiration timestamps.
            let expires_at_epoch = match parts.get(4).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw_exp) => match raw_exp.parse::<u64>() {
                    Ok(0) => None,
                    Ok(ts) => Some(ts),
                    Err(_) => {
                        skipped_malformed += 1;
                        continue;
                    }
                },
            };
            if let Some(exp) = expires_at_epoch {
                if now_epoch > 0 && exp <= now_epoch {
                    skipped_expired += 1;
                    continue;
                }
            }
            let meta = IocMeta {
                feed: feed_name.to_string(),
                threat_actor: actor.to_string(),
                mitre_technique: mitre.to_string(),
                severity: Severity::Critical,
                source_path: None,
                feed_sha256: None,
                loaded_at_epoch: now_epoch,
                expires_at_epoch,
            };
            match kind.as_str() {
                "ip" => match crate::net_canon::parse_canonical_ip(val) {
                    Some(canon) => {
                        if self.ips.contains_key(&canon) || self.ips.len() < MAX_EXACT_IOCS {
                            self.ips.insert(canon, meta);
                            loaded += 1;
                        } else {
                            skipped_capacity += 1;
                        }
                    }
                    None => skipped_malformed += 1,
                },
                "cidr" => match self.add_cidr_checked(val, meta) {
                    CidrInsertResult::Inserted => loaded += 1,
                    CidrInsertResult::Capacity => skipped_capacity += 1,
                    CidrInsertResult::Malformed => skipped_malformed += 1,
                },
                "domain" => {
                    let clean = Self::normalize_domain_entry(val);
                    if clean.is_empty() || !clean.contains('.') {
                        skipped_malformed += 1;
                    } else if self.domains.contains_key(&clean)
                        || self.domains.len() < MAX_EXACT_IOCS
                    {
                        self.domains.insert(clean, meta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                "ja4" => {
                    let clean = val.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        skipped_malformed += 1;
                    } else if self.ja4s.contains_key(&clean) || self.ja4s.len() < MAX_EXACT_IOCS {
                        self.ja4s.insert(clean, meta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                "sha256" => {
                    let clean = val.trim().to_ascii_lowercase();
                    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                        skipped_malformed += 1;
                    } else if self.sha256s.contains_key(&clean)
                        || self.sha256s.len() < MAX_EXACT_IOCS
                    {
                        self.sha256s.insert(clean, meta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                _ => skipped_malformed += 1,
            }
        }
        FeedLoadReport {
            path: feed_name.to_string(),
            sha256: String::new(),
            loaded,
            skipped_expired,
            skipped_malformed,
            skipped_capacity,
        }
    }

    /// Load newline-delimited IoC feed lines in `type,indicator,actor,mitre`
    /// format (ignoring `#` comments and blank lines). Returns count loaded.
    #[allow(dead_code)]
    pub fn load_feed_lines(&mut self, feed_name: &str, text: &str) -> usize {
        self.load_feed_lines_at(feed_name, text, 0).loaded
    }

    /// Match an IP string against exact IP and CIDR IoC tables (handles `%zone` and `::ffff:`).
    pub fn match_ip(&self, ip_str: &str) -> Option<IocMatch> {
        // R30-T3-06: Use parse_canonical_ip to handle bracketed IPv6, %zone, and ::ffff: uniformly.
        let ip = crate::net_canon::parse_canonical_ip(ip_str)?;
        if let Some(meta) = self.ips.get(&ip) {
            return Some(IocMatch {
                ioc_type: "ip",
                indicator: ip_str.to_string(),
                feed: meta.feed.clone(),
                threat_actor: meta.threat_actor.clone(),
                mitre_technique: meta.mitre_technique.clone(),
                severity: meta.severity,
            });
        }
        match ip {
            IpAddr::V4(v4) => self.match_cidr_v4(v4).or_else(|| {
                // RC7-261: Also match IPv4-mapped IPv6 CIDRs with prefix < 96
                // (e.g. `::ffff:0:0/80`) stored in `cidrs_v6`.
                self.match_cidr_v6(v4.to_ipv6_mapped())
            }),
            IpAddr::V6(v6) => self.match_cidr_v6(v6),
        }
    }

    fn match_cidr_v4(&self, ip: Ipv4Addr) -> Option<IocMatch> {
        let bits = u32::from(ip);
        for c in &self.cidrs_v4 {
            if (bits & c.mask) == c.network {
                return Some(IocMatch {
                    ioc_type: "cidr",
                    indicator: c.label.clone(),
                    feed: c.meta.feed.clone(),
                    threat_actor: c.meta.threat_actor.clone(),
                    mitre_technique: c.meta.mitre_technique.clone(),
                    severity: c.meta.severity,
                });
            }
        }
        None
    }

    fn match_cidr_v6(&self, ip: Ipv6Addr) -> Option<IocMatch> {
        let bits = u128::from(ip);
        for c in &self.cidrs_v6 {
            if (bits & c.mask) == c.network {
                return Some(IocMatch {
                    ioc_type: "cidr",
                    indicator: c.label.clone(),
                    feed: c.meta.feed.clone(),
                    threat_actor: c.meta.threat_actor.clone(),
                    mitre_technique: c.meta.mitre_technique.clone(),
                    severity: c.meta.severity,
                });
            }
        }
        None
    }

    /// Match a domain or any parent suffix against the malicious domain table.
    pub fn match_domain(&self, domain: &str) -> Option<IocMatch> {
        let clean = Self::canonicalize_idna_domain(domain);
        if clean.is_empty() || self.domains.is_empty() {
            return None;
        }
        let mut slice: &str = &clean;
        loop {
            if let Some(meta) = self.domains.get(slice) {
                return Some(IocMatch {
                    ioc_type: "domain",
                    indicator: slice.to_string(),
                    feed: meta.feed.clone(),
                    threat_actor: meta.threat_actor.clone(),
                    mitre_technique: meta.mitre_technique.clone(),
                    severity: meta.severity,
                });
            }
            match slice.split_once('.') {
                Some((_, rest)) if rest.contains('.') => slice = rest,
                _ => break,
            }
        }
        None
    }

    /// Match a computed JA4 TLS fingerprint against known-bad C2 JA4s.
    pub fn match_ja4(&self, ja4: &str) -> Option<IocMatch> {
        let clean = ja4.trim().to_ascii_lowercase();
        let meta = self.ja4s.get(&clean)?;
        Some(IocMatch {
            ioc_type: "ja4",
            indicator: clean,
            feed: meta.feed.clone(),
            threat_actor: meta.threat_actor.clone(),
            mitre_technique: meta.mitre_technique.clone(),
            severity: meta.severity,
        })
    }

    /// Match a binary SHA-256 hex digest against known-bad malware hashes.
    #[allow(dead_code)]
    pub fn match_sha256(&self, digest: &str) -> Option<IocMatch> {
        let clean = digest.trim().to_ascii_lowercase();
        let meta = self.sha256s.get(&clean)?;
        Some(IocMatch {
            ioc_type: "sha256",
            indicator: clean,
            feed: meta.feed.clone(),
            threat_actor: meta.threat_actor.clone(),
            mitre_technique: meta.mitre_technique.clone(),
            severity: meta.severity,
        })
    }

    /// Load an IoC feed from a local file with symlink protection (`O_NOFOLLOW`),
    /// 16 MiB size cap, SHA-256 provenance hashing, and per-indicator TTL expiration.
    pub fn load_feed_file(
        &mut self,
        path: &std::path::Path,
        now_epoch: u64,
    ) -> Result<FeedLoadReport, String> {
        use std::io::Read;

        // W8-M77: Open through `secure_fs` (O_NOFOLLOW | O_NONBLOCK + parent dir
        // + owner/mode/hardlink checks) to prevent FIFO hangs and symlink/untrusted-file reads.
        let f = crate::secure_fs::open_trusted_read(path, crate::secure_fs::TrustPolicy::config())
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        const MAX_FEED_BYTES: u64 = 16 * 1024 * 1024;
        if !meta.is_file() || meta.len() > MAX_FEED_BYTES {
            return Err(format!("invalid or oversized IoC feed {}", path.display()));
        }
        let mut raw = Vec::new();
        f.take(MAX_FEED_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if raw.len() as u64 > MAX_FEED_BYTES {
            return Err(format!("IoC feed exceeds 16 MiB cap: {}", path.display()));
        }
        let digest = crate::hmac::hex(&crate::hmac::sha256(&raw));
        let text = String::from_utf8_lossy(&raw);
        let feed_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("local_feed");
        let path_str = path.to_string_lossy().to_string();

        let mut loaded = 0usize;
        let mut skipped_expired = 0usize;
        let mut skipped_malformed = 0usize;
        let mut skipped_capacity = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            if parts.len() < 2 {
                skipped_malformed += 1;
                continue;
            }
            let kind = parts[0].to_ascii_lowercase();
            let val = parts[1];
            let actor = parts.get(2).copied().unwrap_or("unknown");
            let mitre = parts.get(3).copied().unwrap_or("T1071");
            // R37-T2-04: Reject non-empty unparseable expiration timestamps.
            let expires = match parts.get(4).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw_exp) => match raw_exp.parse::<u64>() {
                    Ok(0) => None,
                    Ok(ts) => Some(ts),
                    Err(_) => {
                        skipped_malformed += 1;
                        continue;
                    }
                },
            };
            if let Some(exp) = expires {
                if now_epoch > 0 && exp <= now_epoch {
                    skipped_expired += 1;
                    continue;
                }
            }
            let imeta = IocMeta {
                feed: feed_name.to_string(),
                threat_actor: actor.to_string(),
                mitre_technique: mitre.to_string(),
                severity: Severity::Critical,
                source_path: Some(path_str.clone()),
                feed_sha256: Some(digest.clone()),
                loaded_at_epoch: now_epoch,
                expires_at_epoch: expires,
            };
            match kind.as_str() {
                "ip" => match crate::net_canon::parse_canonical_ip(val) {
                    Some(canon) => {
                        if self.ips.contains_key(&canon) || self.ips.len() < MAX_EXACT_IOCS {
                            self.ips.insert(canon, imeta);
                            loaded += 1;
                        } else {
                            skipped_capacity += 1;
                        }
                    }
                    None => skipped_malformed += 1,
                },
                "cidr" => match self.add_cidr_checked(val, imeta) {
                    CidrInsertResult::Inserted => loaded += 1,
                    CidrInsertResult::Capacity => skipped_capacity += 1,
                    CidrInsertResult::Malformed => skipped_malformed += 1,
                },
                "domain" => {
                    let clean = Self::normalize_domain_entry(val);
                    if clean.is_empty() || !clean.contains('.') {
                        skipped_malformed += 1;
                    } else if self.domains.contains_key(&clean)
                        || self.domains.len() < MAX_EXACT_IOCS
                    {
                        self.domains.insert(clean, imeta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                "ja4" => {
                    let clean = val.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        skipped_malformed += 1;
                    } else if self.ja4s.contains_key(&clean) || self.ja4s.len() < MAX_EXACT_IOCS {
                        self.ja4s.insert(clean, imeta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                "sha256" => {
                    let clean = val.trim().to_ascii_lowercase();
                    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                        skipped_malformed += 1;
                    } else if self.sha256s.contains_key(&clean)
                        || self.sha256s.len() < MAX_EXACT_IOCS
                    {
                        self.sha256s.insert(clean, imeta);
                        loaded += 1;
                    } else {
                        skipped_capacity += 1;
                    }
                }
                _ => skipped_malformed += 1,
            }
        }
        Ok(FeedLoadReport {
            path: path_str,
            sha256: digest,
            loaded,
            skipped_expired,
            skipped_malformed,
            skipped_capacity,
        })
    }

    /// Evict any IoC entries whose `expires_at_epoch <= now_epoch`.
    pub fn prune_expired(&mut self, now_epoch: u64) -> usize {
        if now_epoch == 0 {
            return 0;
        }
        let before = self.ips.len()
            + self.cidrs_v4.len()
            + self.cidrs_v6.len()
            + self.domains.len()
            + self.ja4s.len()
            + self.sha256s.len();
        let keep = |m: &IocMeta| m.expires_at_epoch.is_none_or(|exp| exp > now_epoch);
        self.ips.retain(|_, m| keep(m));
        self.cidrs_v4.retain(|c| keep(&c.meta));
        self.cidrs_v6.retain(|c| keep(&c.meta));
        self.domains.retain(|_, m| keep(m));
        self.ja4s.retain(|_, m| keep(m));
        self.sha256s.retain(|_, m| keep(m));
        let after = self.ips.len()
            + self.cidrs_v4.len()
            + self.cidrs_v6.len()
            + self.domains.len()
            + self.ja4s.len()
            + self.sha256s.len();
        before.saturating_sub(after)
    }

    /// Transactional stage-and-swap reload from configured feed files.
    /// Builds a fresh staged engine first; only replaces live state when ALL
    /// configured files load cleanly so a bad SIGHUP never wipes active IoCs.
    pub fn reload_feed_files(
        &mut self,
        paths: &[String],
        now_epoch: u64,
    ) -> Result<Vec<FeedLoadReport>, Vec<String>> {
        let mut staged = Self::new();
        let mut reports = Vec::new();
        let mut errors = Vec::new();
        for p in paths {
            match staged.load_feed_file(std::path::Path::new(p), now_epoch) {
                Ok(rep) => reports.push(rep),
                Err(e) => errors.push(format!("{p}: {e}")),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        *self = staged;
        Ok(reports)
    }

    /// Load dynamic JSON IoC indicators (`{"ips": [...], "cidrs": [...], "domains": [...], "ja4s": [...], "sha256s": [...]}`
    /// supporting both string entries and structured indicator objects) from a signed WardenCloud policy bundle.
    #[allow(dead_code)]
    pub fn load_json_iocs(&mut self, feed_name: &str, json_val: &serde_json::Value) -> usize {
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let parse_item = |item: &serde_json::Value,
                          default_mitre: &str,
                          key_aliases: &[&str]|
         -> Option<(String, IocMeta)> {
            let clean_tag = |s: &str, fallback: &str| -> String {
                let t: String = s
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(128)
                    .collect();
                if t.is_empty() {
                    fallback.to_string()
                } else {
                    t
                }
            };
            if let Some(s) = item.as_str() {
                let val = s.trim();
                if val.is_empty() {
                    return None;
                }
                return Some((
                    val.to_string(),
                    IocMeta {
                        feed: clean_tag(feed_name, "wardencloud_policy"),
                        threat_actor: "wardencloud_policy".to_string(),
                        mitre_technique: default_mitre.to_string(),
                        severity: Severity::Critical,
                        source_path: None,
                        feed_sha256: None,
                        loaded_at_epoch: now_epoch,
                        expires_at_epoch: None,
                    },
                ));
            }
            let obj = item.as_object()?;
            let raw_val = key_aliases
                .iter()
                .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
                .or_else(|| obj.get("value").and_then(|v| v.as_str()))
                .or_else(|| obj.get("indicator").and_then(|v| v.as_str()))?
                .trim();
            if raw_val.is_empty() {
                return None;
            }
            let exp = obj
                .get("expires_at_epoch")
                .and_then(|v| v.as_u64())
                .filter(|&ts| ts > 0);
            if let Some(ts) = exp {
                if now_epoch > 0 && ts <= now_epoch {
                    return None;
                }
            }
            let sev = obj
                .get("severity")
                .and_then(|v| v.as_str())
                .and_then(crate::detect::parse_severity)
                .unwrap_or(Severity::Critical);
            let actor = obj
                .get("threat_actor")
                .and_then(|v| v.as_str())
                .map(|s| clean_tag(s, "wardencloud_policy"))
                .unwrap_or_else(|| "wardencloud_policy".to_string());
            let mitre = obj
                .get("mitre_technique")
                .and_then(|v| v.as_str())
                .map(|s| clean_tag(s, default_mitre))
                .unwrap_or_else(|| default_mitre.to_string());
            Some((
                raw_val.to_string(),
                IocMeta {
                    feed: clean_tag(feed_name, "wardencloud_policy"),
                    threat_actor: actor,
                    mitre_technique: mitre,
                    severity: sev,
                    source_path: None,
                    feed_sha256: None,
                    loaded_at_epoch: now_epoch,
                    expires_at_epoch: exp,
                },
            ))
        };

        let mut loaded = 0usize;
        if let Some(arr) = json_val.get("ips").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some((val, meta)) = parse_item(item, "T1071", &["ip"]) {
                    if let Some(canon) = crate::net_canon::parse_canonical_ip(&val) {
                        if self.ips.contains_key(&canon) || self.ips.len() < MAX_EXACT_IOCS {
                            self.ips.insert(canon, meta);
                            loaded += 1;
                        }
                    }
                }
            }
        }
        if let Some(arr) = json_val.get("cidrs").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some((val, meta)) = parse_item(item, "T1071", &["cidr"]) {
                    if self.add_cidr(&val, meta) {
                        loaded += 1;
                    }
                }
            }
        }
        if let Some(arr) = json_val.get("domains").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some((val, meta)) = parse_item(item, "T1071.001", &["domain"]) {
                    let clean = Self::normalize_domain_entry(&val);
                    if !clean.is_empty()
                        && clean.contains('.')
                        && (self.domains.contains_key(&clean)
                            || self.domains.len() < MAX_EXACT_IOCS)
                    {
                        self.domains.insert(clean, meta);
                        loaded += 1;
                    }
                }
            }
        }
        if let Some(arr) = json_val.get("ja4s").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some((val, meta)) = parse_item(item, "T1071.001", &["ja4"]) {
                    let clean = val.to_ascii_lowercase();
                    if !clean.is_empty()
                        && (self.ja4s.contains_key(&clean) || self.ja4s.len() < MAX_EXACT_IOCS)
                    {
                        self.ja4s.insert(clean, meta);
                        loaded += 1;
                    }
                }
            }
        }
        if let Some(arr) = json_val.get("sha256s").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some((val, meta)) = parse_item(item, "T1204.002", &["sha256"]) {
                    let clean = val.to_ascii_lowercase();
                    if clean.len() == 64
                        && clean.bytes().all(|b| b.is_ascii_hexdigit())
                        && (self.sha256s.contains_key(&clean)
                            || self.sha256s.len() < MAX_EXACT_IOCS)
                    {
                        self.sha256s.insert(clean, meta);
                        loaded += 1;
                    }
                }
            }
        }
        loaded
    }
}

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    crate::net_canon::canonicalize_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_and_matches_ip_cidr_domain_ja4_and_sha256_iocs() {
        let mut ioc = IocEngine::new();
        let feed = r#"
            # Sample threat feed
            ip,203.0.113.77,APT-Sliver,T1071.001
            cidr,198.51.100.0/24,Bulletproof-C2,T1095
            domain,evil-c2.example,Kinsing,T1071.004
            ja4,t13d0203h2_deadbeef1234_cafebabe5678,CobaltStrike,T1071.001
            sha256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,BPFDoor,T1014
        "#;
        assert_eq!(ioc.load_feed_lines("threatfox", feed), 5);

        let m_ip = ioc.match_ip("203.0.113.77").expect("exact IP must match");
        assert_eq!(m_ip.threat_actor, "APT-Sliver");

        let m_cidr = ioc.match_ip("198.51.100.42").expect("CIDR /24 must match");
        assert_eq!(m_cidr.ioc_type, "cidr");
        assert!(ioc.match_ip("192.0.2.1").is_none());

        let m_dom = ioc
            .match_domain("sub.stage2.evil-c2.example")
            .expect("subdomain suffix must match");
        assert_eq!(m_dom.indicator, "evil-c2.example");

        let m_ja4 = ioc
            .match_ja4("t13d0203h2_deadbeef1234_cafebabe5678")
            .expect("JA4 must match");
        assert_eq!(m_ja4.threat_actor, "CobaltStrike");

        let m_sha = ioc
            .match_sha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("SHA256 must match");
        assert_eq!(m_sha.threat_actor, "BPFDoor");
    }

    #[test]
    fn transactional_reload_preserves_live_iocs_on_bad_feed() {
        let mut eng = IocEngine::new();
        eng.load_feed_lines("seed", "domain,evil.example,APT,T1071");
        assert!(eng.match_domain("evil.example").is_some());

        let res = eng.reload_feed_files(
            &["/nonexistent/warden-bad-feed.csv".to_string()],
            1_700_000_000,
        );
        assert!(res.is_err());
        // Live IoCs MUST survive a failed transactional reload
        assert!(eng.match_domain("evil.example").is_some());
    }
}

//! cloud_sync.rs — WardenCloud Phase 4 Bidirectional Control-Plane Client.
//!
//! Connects an enrolled Warden agent to WardenCloud's control-plane endpoints
//! using the same origin and Phase 8 mTLS credentials configured in `[bridge]`:
//!
//! 1. **Ed25519 Key Verification** (`/api/v1/policies/public-key` or pinned hex):
//!    Verifies policy bundle and remote-command signatures through
//!    `crate::crypto::verify_ed25519_hex` (ring Ed25519, no OpenSSL FFI).
//! 2. **Signed Policy/IoC Bundle Sync** (`GET /api/v1/agent/bundle` with `ETag`):
//!    Verifies SHA-256 `bundleDigest` and Ed25519 signature before delivering
//!    `rules_toml`, `ioc_csv`, and `exceptions_json` for hot reload in `Detector`.
//! 3. **Allowlisted Remote Control** (`GET /api/v1/agent/commands` + `/ack`):
//!    Verifies `node_id`, non-expired TTL, payload SHA-256, and Ed25519
//!    signature for strictly allowlisted defensive commands only
//!    (`reload_policy`, `quarantine_ip`, `unquarantine_ip`, `emergency_disarm`,
//!    `collect_diagnostics`). Arbitrary command execution is structurally absent.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Bridge, CloudControl};
use crate::crypto::verify_ed25519_hex;
use crate::hmac::{ct_eq, hex, sha256};
use crate::tls::TlsContext;

const MAX_CONTROL_BODY_BYTES: usize = 20 * 1024 * 1024;
const CONTROL_CHANNEL_CAP: usize = 32;

/// Verified policy/IoC/exception bundle delivered to the main loop.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub bundle_id: String,
    pub tenant_id: String,
    pub version: i64,
    pub scope_type: String,
    pub scope_id: String,
    pub sha256_hex: String,
    pub rules_toml: String,
    pub ioc_csv: String,
    pub exceptions_json: serde_json::Value,
}

/// Verified remote-control action (allowlisted only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteAction {
    ReloadPolicy,
    QuarantineIp {
        ip: String,
        ttl_secs: u64,
    },
    UnquarantineIp {
        ip: String,
    },
    EmergencyDisarm,
    CollectDiagnostics,
    ContainHost {
        reason: String,
        kill_sessions: bool,
        auto_lift_secs: u64,
        lifeline_cidrs: Vec<String>,
    },
    LiftContainment {
        reason: String,
    },
    KillProcess {
        pid: u32,
        start_time: Option<u64>,
        signal: String,
    },
    FreezeCgroup {
        cgroup: String,
    },
    ThawCgroup {
        cgroup: String,
    },
    QuarantineFile {
        path: String,
    },
    FetchForensics {
        pid: Option<u32>,
        include_sockets: bool,
    },
    SetPosture {
        profile: String,
    },
    ScanPosture {
        full_inventory: bool,
    },
}

/// Phase 2 OS + Delta Inventory + CIS Hardening posture payload uploaded to
/// `POST /api/v1/agent/posture`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureUploadPayload {
    pub node_id: String,
    pub hostname: String,
    pub collected_at_unix: i64,
    pub os: crate::inventory::OsIdentity,
    pub inventory_mode: String,
    pub inventory_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<crate::inventory::PackageRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_packages: Vec<String>,
    pub cis_score: u32,
    pub cis_checks: Vec<crate::cis_audit::CisCheckResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cis_drifts: Vec<crate::cis_audit::CisDriftEvent>,
    /// Wave-5 read-only OS hardening attestation (Secure Boot, kernel lockdown,
    /// IMA, dm-verity). Optional so older agents and peers remain compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_hardening: Option<crate::os_hardening::OsHardeningPosture>,
}

/// Maximum allowed lifetime for any signed remote command (P0 #7).
/// Prevents long-lived commands from outliving replay ledger retention.
pub const MAX_COMMAND_TTL_SECS: i64 = 3600;
/// Clock-skew safety margin added to command `expires_at` before a replay ID may be pruned (P0 #7).
pub const MAX_CLOCK_SKEW_SECS: i64 = 120;

/// Verified signed command delivered to the main loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCommand {
    pub id: String,
    pub node_id: String,
    pub expires_at_unix: i64,
    pub action: RemoteAction,
}

/// Execution outcome sent back to `POST /api/v1/agent/commands/{id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAck {
    pub command_id: String,
    pub succeeded: bool,
    pub summary: String,
}

/// Verified ephemeral fleet micro-shun delta signed by `WardenCloud` (Phase 4).
#[derive(Debug, Clone)]
pub struct VerifiedShunDelta {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub entries: Vec<(crate::xdp::CidrNet, u64, String)>,
}

/// Explicit outcome of applying a Shun Delta in the main XDP loop (P0 #2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShunApplyStatus {
    /// All CIDR entries applied to XDP successfully; safe to commit version & ETag.
    Applied,
    /// XDP is disabled or Emergency Disarm is active; version MUST NOT advance.
    Deferred,
    /// One or more CIDR entries failed to apply; version MUST NOT advance.
    PartialFailed,
}

/// Apply receipt returned from `main.rs` to `run_poller` so Bundle & Shun
/// high-water versions and ETags advance ONLY after real execution succeeds (P0 #1, P0 #2).
#[derive(Debug, Clone)]
pub enum ApplyReceipt {
    Bundle {
        bundle_id: String,
        version: i64,
        etag: String,
        succeeded: bool,
        error: Option<String>,
    },
    ShunDelta {
        delta_id: String,
        version: u64,
        etag: String,
        status: ShunApplyStatus,
        applied_entries: usize,
        total_entries: usize,
    },
}

/// Messages streamed from `warden-cloud` poller to the main agent loop.
#[derive(Debug, Clone)]
pub enum ControlPlaneUpdate {
    Bundle(VerifiedBundle),
    Command(VerifiedCommand),
    ShunDelta(VerifiedShunDelta),
}

pub struct CloudControlHandle {
    pub updates_rx: Receiver<ControlPlaneUpdate>,
    pub ack_tx: Sender<CommandAck>,
    pub receipt_tx: Sender<ApplyReceipt>,
    pub digest_tx: SyncSender<crate::net_sketch::NetworkTelemetryDigest>,
    pub posture_tx: SyncSender<PostureUploadPayload>,
    pub posture_resync_requested: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CloudControlHandle {
    /// W8-M32: Cooperatively stop the `warden-cloud` poller thread and join it
    /// so pending apply receipts and command ACKs are flushed cleanly to disk
    /// before process exit.
    pub fn shutdown(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for CloudControlHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug, Clone, Deserialize)]
struct WireShunEntry {
    cidr: String,
    ttl_secs: u64,
    #[serde(default)]
    reason: String,
}

/// R25-T3-01: Reject shun-delta payloads carrying more than 256 entries DURING
/// JSON deserialization (before heap amplification, hashing, or Ed25519 work).
const MAX_WIRE_SHUN_ENTRIES: usize = 256;

fn deserialize_bounded_shun_entries<'de, D>(deserializer: D) -> Result<Vec<WireShunEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedVecVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedVecVisitor {
        type Value = Vec<WireShunEntry>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(
                f,
                "a sequence of at most {MAX_WIRE_SHUN_ENTRIES} shun entries"
            )
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_WIRE_SHUN_ENTRIES);
            let mut out = Vec::with_capacity(cap);
            while let Some(elem) = seq.next_element::<WireShunEntry>()? {
                if out.len() >= MAX_WIRE_SHUN_ENTRIES {
                    return Err(serde::de::Error::custom(format!(
                        "shun-delta exceeds maximum {MAX_WIRE_SHUN_ENTRIES} entries"
                    )));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedVecVisitor)
}

#[derive(Debug, Clone, Deserialize)]
struct WireShunDelta {
    id: String,
    tenant_id: String,
    version: u64,
    #[serde(default, deserialize_with = "deserialize_bounded_shun_entries")]
    entries: Vec<WireShunEntry>,
    sha256_hex: String,
    signature_ed25519: String,
    #[serde(default)]
    public_key_ed25519: String,
    #[serde(default)]
    sig_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct WireBundle {
    id: String,
    tenant_id: String,
    version: i64,
    scope_type: String,
    #[serde(default)]
    scope_id: String,
    #[serde(default)]
    rules_toml: String,
    #[serde(default)]
    ioc_csv: String,
    #[serde(default)]
    exceptions_json: serde_json::Value,
    sha256_hex: String,
    signature_ed25519: String,
    public_key_ed25519: String,
    active: bool,
    #[serde(default)]
    sig_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct WireCommandList {
    #[serde(default)]
    commands: Vec<WireCommand>,
}

#[derive(Debug, Clone, Deserialize)]
struct WireCommand {
    id: String,
    node_id: String,
    #[serde(default)]
    tenant_id: Option<String>,
    action: String,
    #[serde(default)]
    payload: serde_json::Value,
    payload_sha256: String,
    signature_ed25519: String,
    expires_at: String,
    #[serde(default)]
    sig_version: Option<String>,
}

/// Extract a raw JSON value token for `field_name` from a UTF-8 JSON object
/// body so digests computed by Go `json.RawMessage` can be reproduced verbatim.
/// Strictly scan a top-level JSON object for `field_name`, rejecting duplicate
/// top-level keys anywhere in the object. This eliminates parser-differential
/// signature bypasses where an attacker embeds a decoy `"exceptions_json"` inside
/// another string field or supplies duplicate top-level keys so `serde_json` uses
/// the last occurrence while raw extraction hashes the first.
fn extract_raw_json_field(body: &str, field_name: &str) -> anyhow::Result<Option<String>> {
    let bytes = body.as_bytes();
    let mut idx = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let parse_json_string = |i: &mut usize| -> anyhow::Result<(usize, usize)> {
        if bytes.get(*i).copied() != Some(b'"') {
            anyhow::bail!("expected JSON string");
        }
        let start = *i;
        *i += 1;
        let mut esc = false;
        while *i < bytes.len() {
            let c = bytes[*i];
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                *i += 1;
                return Ok((start, *i));
            }
            *i += 1;
        }
        anyhow::bail!("unterminated JSON string")
    };
    let skip_json_value = |i: &mut usize| -> anyhow::Result<(usize, usize)> {
        skip_ws(i);
        if *i >= bytes.len() {
            anyhow::bail!("unexpected EOF in JSON value");
        }
        let start = *i;
        match bytes[*i] {
            b'"' => {
                let (_, end) = parse_json_string(i)?;
                Ok((start, end))
            }
            b'{' | b'[' => {
                let mut depth = 0i32;
                let mut in_str = false;
                let mut esc = false;
                while *i < bytes.len() {
                    let c = bytes[*i];
                    if in_str {
                        if esc {
                            esc = false;
                        } else if c == b'\\' {
                            esc = true;
                        } else if c == b'"' {
                            in_str = false;
                        }
                    } else {
                        match c {
                            b'"' => in_str = true,
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    *i += 1;
                                    return Ok((start, *i));
                                }
                            }
                            _ => {}
                        }
                    }
                    *i += 1;
                }
                anyhow::bail!("unterminated JSON container")
            }
            _ => {
                while *i < bytes.len()
                    && !matches!(bytes[*i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    *i += 1;
                }
                Ok((start, *i))
            }
        }
    };

    skip_ws(&mut idx);
    if bytes.get(idx).copied() != Some(b'{') {
        anyhow::bail!("expected top-level JSON object");
    }
    idx += 1;
    let mut seen_keys = HashSet::new();
    let mut matched: Option<String> = None;

    loop {
        skip_ws(&mut idx);
        if idx >= bytes.len() {
            anyhow::bail!("unterminated top-level JSON object");
        }
        if bytes[idx] == b'}' {
            break;
        }
        let (ks, ke) = parse_json_string(&mut idx)?;
        let decoded_key: String = serde_json::from_str(&body[ks..ke])?;
        if !seen_keys.insert(decoded_key.clone()) {
            anyhow::bail!("duplicate top-level JSON key {decoded_key:?} rejected");
        }
        skip_ws(&mut idx);
        if bytes.get(idx).copied() != Some(b':') {
            anyhow::bail!("expected ':' after top-level JSON key");
        }
        idx += 1;
        let (vs, ve) = skip_json_value(&mut idx)?;
        if decoded_key == field_name {
            matched = Some(body[vs..ve].to_string());
        }
        skip_ws(&mut idx);
        match bytes.get(idx).copied() {
            Some(b',') => idx += 1,
            Some(b'}') => break,
            _ => anyhow::bail!("expected ',' or '}}' in top-level JSON object"),
        }
    }
    Ok(matched)
}

/// RC7-078: Encode a length-prefixed, domain-separated canonical byte preimage
/// so arbitrary field delimiters can never collide across message types.
fn build_len_prefixed_preimage(domain_tag: &str, fields: &[&[u8]]) -> Vec<u8> {
    let cap: usize = 8 + domain_tag.len() + fields.iter().map(|f| 8 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&(domain_tag.len() as u64).to_be_bytes());
    out.extend_from_slice(domain_tag.as_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// RC7-078: Domain-separated v2 bundle digest binding `wire.id`, `tenant_id`,
/// `version`, scope, and raw payload sections with unambiguous length prefixes.
#[allow(clippy::too_many_arguments)]
pub fn compute_bundle_digest_v2(
    bundle_id: &str,
    tenant_id: &str,
    version: i64,
    scope_type: &str,
    scope_id: &str,
    rules_toml: &str,
    ioc_csv: &str,
    raw_exceptions_json: &str,
) -> String {
    let ver_str = version.to_string();
    let preimage = build_len_prefixed_preimage(
        "warden-bundle-v2",
        &[
            bundle_id.as_bytes(),
            tenant_id.as_bytes(),
            ver_str.as_bytes(),
            scope_type.as_bytes(),
            scope_id.as_bytes(),
            rules_toml.as_bytes(),
            ioc_csv.as_bytes(),
            raw_exceptions_json.as_bytes(),
        ],
    );
    hex(&sha256(&preimage))
}

/// Compute `bundleDigest` matching `WardenCloud/internal/policy/manager.go`.
pub fn compute_bundle_digest(
    tenant_id: &str,
    version: i64,
    scope_type: &str,
    scope_id: &str,
    rules_toml: &str,
    ioc_csv: &str,
    raw_exceptions_json: &str,
) -> String {
    let mut preimage = Vec::with_capacity(
        tenant_id.len()
            + scope_type.len()
            + scope_id.len()
            + rules_toml.len()
            + ioc_csv.len()
            + raw_exceptions_json.len()
            + 32,
    );
    preimage
        .extend_from_slice(format!("{tenant_id}|{version}|{scope_type}|{scope_id}|").as_bytes());
    preimage.extend_from_slice(rules_toml.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(ioc_csv.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(raw_exceptions_json.as_bytes());
    hex(&sha256(&preimage))
}

/// Parse an RFC 3339 / ISO-8601 UTC/offset timestamp string to Unix epoch seconds.
pub fn parse_rfc3339_unix(ts: &str) -> Option<i64> {
    let s = ts.trim();
    let t_idx = s.find(['T', 't'])?;
    let (date_part, time_and_tz) = (&s[..t_idx], &s[t_idx + 1..]);
    let mut dparts = date_part.split('-');
    let year: i64 = dparts.next()?.parse().ok()?;
    let month: u32 = dparts.next()?.parse().ok()?;
    let day: u32 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hms_frac, tz_offset_secs) = if let Some(hms) = time_and_tz.strip_suffix(['Z', 'z']) {
        (hms, 0i64)
    } else {
        let pos = time_and_tz.rfind(['+', '-'])?;
        if pos >= 8 {
            let (hms, tz) = (&time_and_tz[..pos], &time_and_tz[pos..]);
            let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
            let (oh, om) = tz[1..].split_once(':')?;
            let h: i64 = oh.parse().ok()?;
            let m: i64 = om.parse().ok()?;
            if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
                return None;
            }
            (hms, sign * (h * 3600 + m * 60))
        } else {
            return None;
        }
    };

    let hms = hms_frac.split('.').next()?;
    let mut tparts = hms.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;
    if tparts.next().is_some()
        || !(0..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Clone)]
struct OriginTarget {
    host: String,
    port: u16,
    use_tls: bool,
    host_header: String,
    base_path: String,
}

impl OriginTarget {
    fn from_bridge(bridge: &Bridge) -> anyhow::Result<Self> {
        let trimmed = bridge.url.trim();
        let (use_tls, rest) = if trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            (true, &trimmed[8..])
        } else if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            (false, &trimmed[7..])
        } else {
            anyhow::bail!("cloud_control: bridge.url must use http:// or https://");
        };
        let (authority, raw_after_auth) = match rest.find(['/', '?', '#']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        // L4-03: bridge.rs rejects userinfo and unbracketed IPv6; stay consistent
        // rather than silently stripping credentials or splitting IPv6 on ':'.
        if authority.contains('@') {
            anyhow::bail!("cloud_control: bridge.url must not contain userinfo ('@')");
        }
        if !authority.starts_with('[') && authority.matches(':').count() > 1 {
            anyhow::bail!(
                "cloud_control: unbracketed IPv6 literal in bridge.url; write it as [addr]:port"
            );
        }
        let default_port = if use_tls { 443 } else { 80 };
        let (host, port) = if let Some(b) = authority.strip_prefix('[') {
            let (h, after) = b
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("malformed IPv6 origin authority"))?;
            // Validate bracket literal and optional RFC 6874 zone via the shared
            // canonical parser; any trailing garbage after ']' fails closed.
            let parsed = crate::net_canon::parse_canonical_ip(h)
                .ok_or_else(|| anyhow::anyhow!("invalid bracketed IPv6 origin literal"))?;
            let port = match after {
                "" => default_port,
                tail => {
                    let p = tail
                        .strip_prefix(':')
                        .ok_or_else(|| anyhow::anyhow!("malformed IPv6 origin authority"))?;
                    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                        anyhow::bail!("invalid origin port");
                    }
                    p.parse::<u16>()?
                }
            };
            (parsed.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                anyhow::bail!("invalid origin port");
            }
            (h.to_string(), p.parse::<u16>()?)
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty()
            || host.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || host.chars().any(char::is_control)
        {
            anyhow::bail!("cloud_control: invalid origin host");
        }
        let host_header = if host.contains(':') {
            if port == default_port {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        // Preserve an optional reverse-proxy prefix when bridge.url is e.g.
        // https://proxy.example.com/warden/api/v1/ingest/findings -> base_path="/warden".
        let raw_path = raw_after_auth.split(['?', '#']).next().unwrap_or("");
        let stripped = raw_path
            .strip_suffix("/api/v1/ingest/findings")
            .or_else(|| raw_path.strip_suffix("/api/v1/ingest"))
            .unwrap_or("");
        let base_path = stripped.trim_end_matches('/').to_string();
        if base_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            anyhow::bail!("cloud_control: invalid origin base path");
        }
        Ok(Self {
            host,
            port,
            use_tls,
            host_header,
            base_path,
        })
    }
}

#[derive(Clone)]
struct ControlHttpClient {
    origin: OriginTarget,
    api_key: String,
    timeout: Duration,
    tls: Option<Arc<TlsContext>>,
    tls_sni: Option<String>,
    allow_public_plaintext: bool,
}

/// Never emit a configured hostname SNI when dialing an IP literal (L-2), matching
/// `bridge.rs` / `heartbeat.rs`. Empty/whitespace overrides fall back to `host`.
fn tls_identity_for_origin<'a>(host: &'a str, configured_sni: Option<&'a str>) -> &'a str {
    if crate::net_canon::parse_canonical_ip(host).is_some() {
        host
    } else {
        configured_sni
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
    }
}

type CloudDnsJob = (String, u16, mpsc::SyncSender<io::Result<Vec<SocketAddr>>>);

/// W8-M28: Bounded persistent DNS worker pool for `cloud_sync` so stalled OS
/// resolvers cannot cause unbounded `warden-cloud-dns` thread accumulation.
fn cloud_dns_pool() -> &'static mpsc::SyncSender<CloudDnsJob> {
    static POOL: OnceLock<mpsc::SyncSender<CloudDnsJob>> = OnceLock::new();
    POOL.get_or_init(|| {
        const WORKERS: usize = 2;
        const QUEUE_CAP: usize = 8;
        let (tx, rx) = mpsc::sync_channel::<CloudDnsJob>(QUEUE_CAP);
        let shared_rx = Arc::new(Mutex::new(rx));
        for idx in 0..WORKERS {
            let rx_c = Arc::clone(&shared_rx);
            if let Err(e) = thread::Builder::new()
                .name(format!("warden-cloud-dns-{idx}"))
                .spawn(move || loop {
                    let job = {
                        let guard = rx_c.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    let Ok((host, port, reply)) = job else { break };
                    let res = (host.as_str(), port).to_socket_addrs().and_then(|it| {
                        let addrs: Vec<SocketAddr> = it.take(8).collect();
                        if addrs.is_empty() {
                            Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                "no address resolved",
                            ))
                        } else {
                            Ok(addrs)
                        }
                    });
                    let _ = reply.send(res);
                })
            {
                log::error!("cloud_control: failed to spawn DNS worker {idx}: {e}");
            }
        }
        tx
    })
}

impl ControlHttpClient {
    fn connect_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        // DEFECT-07 + W8-M28: Bound DNS resolution to 5s on a fixed-size worker
        // pool so unresponsive resolvers cannot stall the poller or leak threads,
        // and retain up to 8 addresses for multi-IP/IPv4-IPv6 failover.
        let addrs = if let Ok(ip) = self.origin.host.parse::<std::net::IpAddr>() {
            vec![SocketAddr::new(ip, self.origin.port)]
        } else {
            let host = self.origin.host.clone();
            let port = self.origin.port;
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            match cloud_dns_pool().try_send((host, port, tx)) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "cloud_control DNS worker pool saturated",
                    ));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err(io::Error::other(
                        "cloud_control DNS worker pool unavailable",
                    ));
                }
            }
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(res) => res?,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "cloud_control DNS lookup timed out after 5s",
                    ));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other(
                        "cloud_control DNS helper thread disconnected",
                    ));
                }
            }
        };
        let mut allowed = Vec::with_capacity(addrs.len());
        let mut refused_addr = None;
        for addr in addrs {
            if !self.origin.use_tls
                && !self.allow_public_plaintext
                && crate::config::classify_ip(addr.ip()) == crate::config::UplinkTarget::Public
            {
                refused_addr.get_or_insert(addr);
                continue;
            }
            allowed.push(addr);
        }
        if allowed.is_empty() {
            let bad = refused_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| self.origin.host.clone());
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cloud_control: refusing cleartext HTTP to PUBLICLY ROUTABLE address {bad} without bridge.allow_public_plaintext = true"
                ),
            ));
        }
        Ok(allowed)
    }

    fn connect_stream(&self) -> io::Result<TcpStream> {
        let addrs = self.connect_addrs()?;
        let n = addrs.len().max(1) as u32;
        let per_timeout = (self.timeout / n).max(Duration::from_millis(500));
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, per_timeout) {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no connectable address")))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> anyhow::Result<(u16, Vec<u8>)> {
        if path.bytes().any(|b| b <= 0x20 || b == 0x7f) || self.api_key.bytes().any(|b| b < 0x20) {
            anyhow::bail!("control header/path contains illegal control bytes");
        }
        let stream = self.connect_stream()?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let full_path = if self.origin.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{path}", self.origin.base_path)
        };
        let mut head = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nX-API-Key: {}\r\nUser-Agent: warden/{}\r\nConnection: close\r\n",
            self.origin.host_header,
            self.api_key,
            env!("CARGO_PKG_VERSION"),
        );
        for (k, v) in extra_headers {
            if k.is_empty()
                || k.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':')
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                anyhow::bail!("control extra header contains illegal bytes");
            }
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("x-api-key")
            {
                anyhow::bail!("control extra header overrides reserved header {k:?}");
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");

        let mut resp_bytes = Vec::with_capacity(4096);
        // WRD-23: Enforce an overall wall-clock deadline across the read loop so
        // a Slowloris server trickling 1 byte/sec cannot hang the control thread.
        let deadline = std::time::Instant::now() + self.timeout.max(Duration::from_secs(1));
        // W8-L21: Retain a TcpStream handle to tighten SO_RCVTIMEO per read chunk.
        let timeout_sock = stream.try_clone().ok();
        if let Some(ref tls) = self.tls {
            let sni_host = tls_identity_for_origin(&self.origin.host, self.tls_sni.as_deref());
            let mut tls_stream = tls.connect(stream, sni_host)?;
            tls_stream.write_all(head.as_bytes())?;
            if let Some(b) = body {
                tls_stream.write_all(b)?;
            }
            tls_stream.flush()?;
            read_http_limited(
                &mut tls_stream,
                timeout_sock.as_ref(),
                &mut resp_bytes,
                deadline,
            )?;
        } else {
            let mut tcp = stream;
            tcp.write_all(head.as_bytes())?;
            if let Some(b) = body {
                tcp.write_all(b)?;
            }
            tcp.flush()?;
            read_http_limited(&mut tcp, timeout_sock.as_ref(), &mut resp_bytes, deadline)?;
        }
        parse_http_response(&resp_bytes)
    }

    fn build_full_path(&self, path: &str) -> anyhow::Result<String> {
        if path.bytes().any(|b| b <= 0x20 || b == 0x7f) || self.api_key.bytes().any(|b| b < 0x20) {
            anyhow::bail!("control header/path contains illegal control bytes");
        }
        Ok(if self.origin.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{path}", self.origin.base_path)
        })
    }

    /// Open a persistent SSE stream (`GET /api/v1/agent/stream`) and trigger
    /// `wake` whenever the control plane emits `sync_wake` / `ready` / `revoked`.
    fn stream_sse_until_closed(
        &self,
        path: &str,
        running: &AtomicBool,
        wake: &AtomicBool,
    ) -> anyhow::Result<u16> {
        let full_path = self.build_full_path(path)?;
        let stream = self.connect_stream()?;
        let sse_read_timeout = Duration::from_secs(25);
        stream.set_read_timeout(Some(sse_read_timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let raw_sock = stream.try_clone().ok();

        let req_head = format!(
            "GET {full_path} HTTP/1.1\r\nHost: {}\r\nX-API-Key: {}\r\nAccept: text/event-stream\r\nUser-Agent: warden/{}\r\nConnection: keep-alive\r\n\r\n",
            self.origin.host_header,
            self.api_key,
            env!("CARGO_PKG_VERSION"),
        );

        let mut reader: Box<dyn Read + Send> = if let Some(ref tls) = self.tls {
            let sni_host = tls_identity_for_origin(&self.origin.host, self.tls_sni.as_deref());
            let mut tls_stream = tls.connect(stream, sni_host)?;
            tls_stream.write_all(req_head.as_bytes())?;
            tls_stream.flush()?;
            Box::new(tls_stream)
        } else {
            let mut tcp = stream;
            tcp.write_all(req_head.as_bytes())?;
            tcp.flush()?;
            Box::new(tcp)
        };

        consume_sse_http_stream(&mut reader, raw_sock.as_ref(), running, wake)
    }
}

fn consume_sse_http_stream<R: Read>(
    reader: &mut R,
    _sock: Option<&TcpStream>,
    running: &AtomicBool,
    wake: &AtomicBool,
) -> anyhow::Result<u16> {
    // 1. Read HTTP response headers up to 16 KiB with a bounded wall-clock deadline.
    // R19-T3-06: Enforce strict 15s header deadline and reject bare-LF framing ambiguity.
    let hdr_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut buf = Vec::with_capacity(2048);
    let mut byte_buf = [0u8; 1024];
    let (hdr_end, sep_len) = loop {
        if !running.load(Ordering::Relaxed) {
            return Ok(200);
        }
        if std::time::Instant::now() >= hdr_deadline {
            anyhow::bail!("stream HTTP response headers timed out");
        }
        match reader.read(&mut byte_buf) {
            Ok(0) => anyhow::bail!("stream closed before HTTP headers"),
            Ok(n) => {
                if buf.len() + n > 16 * 1024 {
                    anyhow::bail!("stream HTTP response headers exceeded 16 KiB");
                }
                buf.extend_from_slice(&byte_buf[..n]);
                // R35-T3-04: Require strict RFC 9112 CRLFCRLF header termination (no bare \n\n).
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break (pos, 4usize);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    };

    // R39-T3-02: Reject bare CR or LF inside SSE HTTP response headers per RFC 9112.
    if has_bare_cr_or_lf(&buf[..hdr_end]) {
        anyhow::bail!("malformed stream HTTP response headers (bare CR/LF rejected)");
    }
    let hdr_str = std::str::from_utf8(&buf[..hdr_end])?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing stream HTTP status line"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("missing stream HTTP status code"))?
        .parse()?;
    let mut is_chunked = false;
    let mut has_content_length = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim();
            if kl.eq_ignore_ascii_case("transfer-encoding") {
                // R35-T3-04: Token-level Transfer-Encoding validation (RFC 9112).
                let codings: Vec<&str> = v
                    .split(',')
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .collect();
                if codings.is_empty() {
                    anyhow::bail!("empty Transfer-Encoding header in SSE response");
                }
                let chunked_count = codings
                    .iter()
                    .filter(|c| c.eq_ignore_ascii_case("chunked"))
                    .count();
                if chunked_count > 1 || (is_chunked && chunked_count > 0) {
                    anyhow::bail!("duplicate chunked Transfer-Encoding in SSE response");
                }
                if is_chunked {
                    anyhow::bail!("post-chunked Transfer-Encoding in SSE response");
                }
                if chunked_count == 1 {
                    if !codings
                        .last()
                        .is_some_and(|c| c.eq_ignore_ascii_case("chunked"))
                    {
                        anyhow::bail!("non-final chunked Transfer-Encoding in SSE response");
                    }
                    is_chunked = true;
                }
            } else if kl.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
        }
    }
    if is_chunked && has_content_length {
        anyhow::bail!(
            "ambiguous SSE response with both Transfer-Encoding: chunked and Content-Length"
        );
    }
    if status != 200 {
        return Ok(status);
    }

    let mut raw_rem = buf[hdr_end + sep_len..].to_vec();
    let mut sse_buf = Vec::with_capacity(2048);
    let mut cur_event = String::new();
    // RASA-008: Track only whether `data:` lines were seen for the current SSE
    // frame instead of accumulating unbounded `cur_data` bytes in RAM.
    let mut has_data = false;
    let mut chunk_rem: usize = 0;
    let mut need_chunk_eol = false;
    let mut need_eof_trailer = false;
    let mut eof_chunk = false;

    while running.load(Ordering::Relaxed) {
        if is_chunked {
            // Decode as much chunked payload from raw_rem into sse_buf as possible.
            loop {
                if need_eof_trailer {
                    // R39-T3-02: Validate terminating CRLF or strict CRLF trailer block after 0-chunk.
                    if raw_rem.starts_with(b"\r\n") {
                        raw_rem.drain(..2);
                        eof_chunk = true;
                        need_eof_trailer = false;
                        break;
                    }
                    if let Some(end) = raw_rem.windows(4).position(|w| w == b"\r\n\r\n") {
                        if raw_rem[..end].contains(&0) || has_bare_cr_or_lf(&raw_rem[..end]) {
                            anyhow::bail!("malformed SSE chunked trailer block");
                        }
                        raw_rem.drain(..end + 4);
                        eof_chunk = true;
                        need_eof_trailer = false;
                        break;
                    }
                    // R40-T3-01: Only trim the trailing byte when it is a split `\r`
                    // awaiting `\n`; slicing off the `\n` of a complete `\r\n` falsely
                    // left a bare `\r` and rejected valid split trailer reads.
                    let check_slice = if raw_rem.last() == Some(&b'\r') {
                        &raw_rem[..raw_rem.len() - 1]
                    } else {
                        &raw_rem[..]
                    };
                    if raw_rem.contains(&0) || has_bare_cr_or_lf(check_slice) {
                        anyhow::bail!("malformed SSE chunked terminator");
                    }
                    break;
                }
                if need_chunk_eol {
                    // R35-T3-04: Strict CRLF after chunk payload (no bare \n).
                    if raw_rem.len() < 2 {
                        break;
                    }
                    if !raw_rem.starts_with(b"\r\n") {
                        anyhow::bail!("malformed SSE chunk terminator (expected CRLF)");
                    }
                    raw_rem.drain(..2);
                    need_chunk_eol = false;
                }
                if chunk_rem > 0 {
                    let take = chunk_rem.min(raw_rem.len());
                    if take == 0 {
                        break;
                    }
                    sse_buf.extend_from_slice(&raw_rem[..take]);
                    raw_rem.drain(..take);
                    chunk_rem -= take;
                    if chunk_rem == 0 {
                        need_chunk_eol = true;
                    }
                    continue;
                }
                // R35-T3-04: Strict CRLF chunk-size line delimiter and pure ASCII hex digits.
                let Some(line_end) = raw_rem.windows(2).position(|w| w == b"\r\n") else {
                    if raw_rem.contains(&b'\n') {
                        anyhow::bail!("malformed SSE chunk size line (bare LF rejected)");
                    }
                    break;
                };
                if raw_rem[..line_end].contains(&b'\r') || raw_rem[..line_end].contains(&b'\n') {
                    anyhow::bail!("malformed SSE chunk size line (bare CR/LF rejected)");
                }
                let elen = 2usize;
                let line_str = std::str::from_utf8(&raw_rem[..line_end])?;
                let hex_part = line_str.split(';').next().unwrap_or("").trim();
                if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    anyhow::bail!("malformed chunk size {hex_part:?}");
                }
                let sz = usize::from_str_radix(hex_part, 16)
                    .map_err(|_| anyhow::anyhow!("malformed chunk size {hex_part:?}"))?;
                raw_rem.drain(..line_end + elen);
                if sz == 0 {
                    need_eof_trailer = true;
                    continue;
                }
                chunk_rem = sz;
            }
        } else if !raw_rem.is_empty() {
            sse_buf.append(&mut raw_rem);
        }

        // Process complete lines in sse_buf.
        while let Some(pos) = sse_buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes = sse_buf.drain(..=pos).collect::<Vec<u8>>();
            while matches!(line_bytes.last(), Some(b'\n' | b'\r')) {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if line.is_empty() {
                if !cur_event.is_empty() || has_data {
                    if cur_event == "sync_wake" || cur_event == "revoked" {
                        wake.store(true, Ordering::Release);
                        if cur_event == "revoked" {
                            return Ok(200);
                        }
                    }
                    cur_event.clear();
                    has_data = false;
                }
            } else if let Some(ev) = line.strip_prefix("event:") {
                if cur_event.len() <= 256 {
                    cur_event = ev.trim().chars().take(128).collect();
                }
            } else if line.starts_with("data:") {
                has_data = true;
            }
        }

        if eof_chunk {
            return Ok(200);
        }

        if sse_buf.len() > 256 * 1024 || raw_rem.len() > 256 * 1024 {
            anyhow::bail!("SSE stream buffer exceeded 256 KiB line limit");
        }

        match reader.read(&mut byte_buf) {
            Ok(0) => {
                if need_eof_trailer {
                    anyhow::bail!("truncated SSE chunked terminator");
                }
                break;
            }
            Ok(n) => raw_rem.extend_from_slice(&byte_buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && e.to_string() == "TLS closed" => {
                if need_eof_trailer {
                    anyhow::bail!("truncated SSE chunked terminator");
                }
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(200)
}

/// R39-T3-02 / R39-T3-03: Reject bare `\r` or `\n` (not part of a `\r\n` pair)
/// inside HTTP header blocks or chunked trailer blocks per RFC 9112.
fn has_bare_cr_or_lf(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if bytes.get(i + 1) != Some(&b'\n') {
                    return true;
                }
                i += 2;
            }
            b'\n' => return true,
            _ => i += 1,
        }
    }
    false
}

fn read_http_limited<R: Read>(
    reader: &mut R,
    timeout_sock: Option<&TcpStream>,
    out: &mut Vec<u8>,
    deadline: std::time::Instant,
) -> io::Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "control-plane response exceeded overall wall-clock deadline",
            ));
        }
        if let Some(sock) = timeout_sock {
            let rem = deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(1));
            let _ = sock.set_read_timeout(Some(rem));
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > MAX_CONTROL_BODY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "control-plane response exceeded 20 MiB cap",
                    ));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && e.to_string() == "TLS closed" => {
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn parse_http_response(raw: &[u8]) -> anyhow::Result<(u16, Vec<u8>)> {
    // R22-T3-04: Require strict RFC 9112 CRLFCRLF header termination (no bare LF/LF).
    let (hdr_end, sep_len) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response header (missing CRLFCRLF)"))?;
    // R39-T3-03: Reject bare CR or LF inside HTTP response headers per RFC 9112.
    if has_bare_cr_or_lf(&raw[..hdr_end]) {
        anyhow::bail!("malformed HTTP response header (bare CR/LF rejected)");
    }
    let header_str = std::str::from_utf8(&raw[..hdr_end])?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        anyhow::bail!("invalid HTTP response protocol");
    }
    let code_str = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status code"))?;
    let status: u16 = code_str.parse()?;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim();
            if kl.eq_ignore_ascii_case("transfer-encoding") {
                // R35-T3-03: Mirror bridge.rs strict RFC 9112 TE framing (reject empty TE,
                // duplicate `chunked`, or codings after `chunked`).
                let codings: Vec<&str> = v
                    .split(',')
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .collect();
                if codings.is_empty() {
                    anyhow::bail!("empty Transfer-Encoding header rejected");
                }
                let chunked_count = codings
                    .iter()
                    .filter(|c| c.eq_ignore_ascii_case("chunked"))
                    .count();
                if chunked_count > 1 || (is_chunked && chunked_count > 0) {
                    anyhow::bail!("duplicate chunked Transfer-Encoding rejected");
                }
                if is_chunked {
                    anyhow::bail!("Transfer-Encoding coding after chunked rejected");
                }
                if chunked_count == 1 {
                    if !codings
                        .last()
                        .is_some_and(|c| c.eq_ignore_ascii_case("chunked"))
                    {
                        anyhow::bail!("non-final chunked Transfer-Encoding rejected");
                    }
                    is_chunked = true;
                }
            } else if kl.eq_ignore_ascii_case("content-length") {
                let cl_str = v.trim();
                // R22-T3-04: Reject '+'-prefixed or non-ASCII-digit Content-Length values.
                if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
                    anyhow::bail!("invalid Content-Length header");
                }
                let parsed = cl_str
                    .parse::<usize>()
                    .map_err(|_| anyhow::anyhow!("invalid Content-Length header"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        anyhow::bail!("conflicting Content-Length headers");
                    }
                }
                content_length = Some(parsed);
            }
        }
    }
    if is_chunked && content_length.is_some() {
        anyhow::bail!(
            "ambiguous HTTP response with both Transfer-Encoding: chunked and Content-Length"
        );
    }
    let raw_body = &raw[hdr_end + sep_len..];
    if !is_chunked {
        if let Some(cl) = content_length {
            if raw_body.len() < cl {
                anyhow::bail!(
                    "truncated HTTP response body (got {} bytes, Content-Length {cl})",
                    raw_body.len()
                );
            }
            return Ok((status, raw_body[..cl].to_vec()));
        }
        return Ok((status, raw_body.to_vec()));
    }
    let decoded = decode_chunked_bytes(raw_body)
        .ok_or_else(|| anyhow::anyhow!("malformed chunked response body"))?;
    Ok((status, decoded))
}

fn decode_chunked_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    // R35-T3-03: Strict RFC 9112 chunked decoder (CRLF-only delimiters, pure ASCII hex,
    // and mandatory trailing CRLF / trailer termination after the 0-chunk).
    let mut out = Vec::new();
    let mut rem = raw;
    loop {
        let line_end = rem.windows(2).position(|w| w == b"\r\n")?;
        if rem[..line_end].contains(&b'\r') || rem[..line_end].contains(&b'\n') {
            return None;
        }
        let size_line = std::str::from_utf8(&rem[..line_end]).ok()?.trim();
        let hex_part = size_line.split(';').next()?.trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        rem = &rem[line_end + 2..];
        if size == 0 {
            // Consume optional trailer headers ending in CRLFCRLF or empty trailer CRLF.
            if rem.starts_with(b"\r\n") {
                return Some(out);
            }
            if let Some(end) = rem.windows(4).position(|w| w == b"\r\n\r\n") {
                if !rem[..end].contains(&0) && !has_bare_cr_or_lf(&rem[..end]) {
                    return Some(out);
                }
            }
            return None;
        }
        if rem.len() < size {
            return None;
        }
        out.extend_from_slice(&rem[..size]);
        rem = rem[size..].strip_prefix(b"\r\n")?;
    }
}

/// Spawn the background WardenCloud Phase 4 control-plane poller when enabled.
pub fn spawn(cfg: &CloudControl, bridge: &Bridge) -> anyhow::Result<CloudControlHandle> {
    let origin = OriginTarget::from_bridge(bridge)?;
    let tls = if origin.use_tls {
        let ca = bridge
            .tls_ca_file
            .as_deref()
            .unwrap_or_else(|| Path::new(""));
        let cert = bridge
            .tls_cert_file
            .as_deref()
            .unwrap_or_else(|| Path::new(""));
        let key = bridge
            .tls_key_file
            .as_deref()
            .unwrap_or_else(|| Path::new(""));
        Some(Arc::new(TlsContext::new(ca, cert, key)?))
    } else {
        None
    };

    let client = ControlHttpClient {
        origin,
        api_key: bridge.api_key.clone(),
        timeout: Duration::from_millis(bridge.timeout_ms.max(1000)),
        tls,
        tls_sni: bridge.tls_sni.clone(),
        allow_public_plaintext: bridge.allow_public_plaintext,
    };

    let (updates_tx, updates_rx) = mpsc::sync_channel::<ControlPlaneUpdate>(CONTROL_CHANNEL_CAP);
    let (ack_tx, ack_rx) = mpsc::channel::<CommandAck>();
    let (receipt_tx, receipt_rx) = mpsc::channel::<ApplyReceipt>();
    let (digest_tx, digest_rx) = mpsc::sync_channel::<crate::net_sketch::NetworkTelemetryDigest>(8);
    let (posture_tx, posture_rx) = mpsc::sync_channel::<PostureUploadPayload>(4);
    let posture_resync_requested = Arc::new(AtomicBool::new(false));
    let posture_resync_c = Arc::clone(&posture_resync_requested);
    let cfg_clone = cfg.clone();

    let running = Arc::new(AtomicBool::new(true));
    let running_c = Arc::clone(&running);
    let join = thread::Builder::new()
        .name("warden-cloud".into())
        .spawn(move || {
            run_poller(
                client,
                cfg_clone,
                updates_tx,
                ack_rx,
                receipt_rx,
                digest_rx,
                posture_rx,
                posture_resync_c,
                running_c,
            );
        })?;

    Ok(CloudControlHandle {
        updates_rx,
        ack_tx,
        receipt_tx,
        digest_tx,
        posture_tx,
        posture_resync_requested,
        running,
        join: Some(join),
    })
}

/// Durable pending-apply state tracking in-flight Bundle & Shun Delta across crashes (P0 #1, P0 #2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApplyState {
    #[serde(default)]
    pub pending_bundle_version: Option<i64>,
    #[serde(default)]
    pub pending_bundle_etag: Option<String>,
    #[serde(default)]
    pub pending_shun_version: Option<u64>,
    #[serde(default)]
    pub pending_shun_etag: Option<String>,
}

/// One ACK entry inside the unified single-file transactional [`AckJournal`] (P0 #8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrackedAck {
    ack: CommandAck,
    tries: u32,
    #[serde(default)]
    replay_cycles: u32,
    /// W8-M29: Epoch timestamp captured once when the ACK is enqueued so retries
    /// keep a stable key while distinct attempts/commands never collide.
    #[serde(default)]
    attempt_epoch: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AckJournalDisk {
    active: VecDeque<TrackedAck>,
    dead_letter: VecDeque<TrackedAck>,
    metrics: crate::stage3_hardening::OutboxDeliveryMetrics,
}

/// Single-file transactional ACK Outbox + Dead-Letter journal (P0 #8).
///
/// Every transition (`enqueue`, `commit_delivered`, `rotate_retry`,
/// `move_front_to_deadletter`, `promote_deadletter_bounded`) serializes the
/// ENTIRE state and commits it in ONE atomic write + rename + parent-dir fsync,
/// eliminating any crash window between deleting from Outbox and writing to Dead-Letter.
#[derive(Debug)]
pub(crate) struct AckJournal {
    path: PathBuf,
    active_cap: usize,
    dead_cap: usize,
    data: AckJournalDisk,
}

impl AckJournal {
    pub(crate) fn open_strict(
        path: PathBuf,
        active_cap: usize,
        dead_cap: usize,
    ) -> Result<Self, crate::blind_spots::StateLoadError> {
        let data = match crate::blind_spots::read_state_file_strict(
            &path,
            crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
        ) {
            Ok(bytes) => {
                if bytes.is_empty() {
                    return Err(crate::blind_spots::StateLoadError::CorruptedFormat(
                        "zero-byte ack journal".to_string(),
                    ));
                }
                serde_json::from_slice::<AckJournalDisk>(&bytes).map_err(|e| {
                    crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                        "invalid ack journal JSON: {e}"
                    ))
                })?
            }
            Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => AckJournalDisk::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path,
            active_cap: active_cap.max(1),
            dead_cap: dead_cap.max(1),
            data,
        })
    }

    fn commit_candidate(
        &mut self,
        mut candidate: AckJournalDisk,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        // RASA-092: Keep serialized journal strictly below DEFAULT_STATE_FILE_MAX_BYTES
        // so restart recovery (`open_strict`) can never refuse our own committed file.
        const ACK_JOURNAL_MAX_BYTES: usize =
            crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES - 64 * 1024;
        let mut bytes = serde_json::to_vec(&candidate)
            .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
        while bytes.len() > ACK_JOURNAL_MAX_BYTES && !candidate.dead_letter.is_empty() {
            let _ = candidate.dead_letter.pop_front();
            bytes = serde_json::to_vec(&candidate)
                .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
        }
        if bytes.len() > ACK_JOURNAL_MAX_BYTES {
            return Err(crate::blind_spots::SpoolError::Serialization(format!(
                "ack journal size {} exceeds {} byte safety ceiling",
                bytes.len(),
                ACK_JOURNAL_MAX_BYTES
            )));
        }
        if self
            .path
            .parent()
            .is_some_and(|p| !p.as_os_str().is_empty())
        {
            crate::secure_fs::ensure_secure_parent_dir(
                &self.path,
                crate::secure_fs::TrustPolicy::spool(),
            )
            .map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(io::Error::other(format!(
                        "{e:#}"
                    ))),
                )
            })?;
        }
        crate::blind_spots::atomic_write_0600_nofollow_strict(&self.path, &bytes)
            .map_err(crate::blind_spots::SpoolError::Persistence)?;
        self.data = candidate;
        Ok(())
    }

    pub(crate) fn active_len(&self) -> usize {
        self.data.active.len()
    }

    pub(crate) fn dead_letter_len(&self) -> usize {
        self.data.dead_letter.len()
    }

    pub(crate) fn peek_active(&self) -> Option<&TrackedAck> {
        self.data.active.front()
    }

    /// Enqueue a new ACK; if active queue is full, atomically moves oldest active
    /// ACK into `dead_letter` inside the exact same file commit (P0 #8).
    pub(crate) fn enqueue(
        &mut self,
        ack: CommandAck,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        if cand.active.len() >= self.active_cap {
            if let Some(evicted) = cand.active.pop_front() {
                if cand.dead_letter.len() >= self.dead_cap {
                    let _ = cand.dead_letter.pop_front();
                }
                cand.dead_letter.push_back(evicted);
                cand.metrics.evicted_total = cand.metrics.evicted_total.saturating_add(1);
                cand.metrics.dead_lettered_total =
                    cand.metrics.dead_lettered_total.saturating_add(1);
            }
        }
        let attempt_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        cand.active.push_back(TrackedAck {
            ack,
            tries: 0,
            replay_cycles: 0,
            attempt_epoch,
        });
        cand.metrics.enqueued_total = cand.metrics.enqueued_total.saturating_add(1);
        self.commit_candidate(cand)
    }

    /// Commit delivery of front active ACK after remote 2xx confirmation.
    pub(crate) fn commit_delivered(&mut self) -> Result<(), crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        if cand.active.pop_front().is_some() {
            cand.metrics.delivered_total = cand.metrics.delivered_total.saturating_add(1);
        }
        self.commit_candidate(cand)
    }

    /// Atomically rotate front active ACK to back with incremented `tries`.
    pub(crate) fn rotate_retry(&mut self) -> Result<(), crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        if let Some(mut item) = cand.active.pop_front() {
            item.tries = item.tries.saturating_add(1);
            cand.active.push_back(item);
            cand.metrics.retried_total = cand.metrics.retried_total.saturating_add(1);
        }
        self.commit_candidate(cand)
    }

    /// Atomically move front active ACK into `dead_letter` in ONE file commit (P0 #8).
    pub(crate) fn move_front_to_deadletter(
        &mut self,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        if let Some(item) = cand.active.pop_front() {
            if cand.dead_letter.len() >= self.dead_cap {
                let _ = cand.dead_letter.pop_front();
            }
            cand.dead_letter.push_back(item);
            cand.metrics.dead_lettered_total = cand.metrics.dead_lettered_total.saturating_add(1);
        }
        self.commit_candidate(cand)
    }

    /// Atomically promote up to `max_promote` eligible dead-letter ACKs (whose
    /// `replay_cycles < max_replay_cycles`) back into `active` in ONE file commit (P0 #8).
    pub(crate) fn promote_deadletter_bounded(
        &mut self,
        max_promote: usize,
        max_replay_cycles: u32,
    ) -> Result<usize, crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        let mut promoted = 0usize;
        let mut remaining_dead = VecDeque::with_capacity(cand.dead_letter.len());
        while let Some(mut item) = cand.dead_letter.pop_front() {
            if promoted < max_promote
                && cand.active.len() < self.active_cap
                && item.replay_cycles < max_replay_cycles
            {
                item.tries = 0;
                item.replay_cycles = item.replay_cycles.saturating_add(1);
                cand.active.push_back(item);
                promoted += 1;
            } else {
                remaining_dead.push_back(item);
            }
        }
        cand.dead_letter = remaining_dead;
        if promoted > 0 {
            self.commit_candidate(cand)?;
        }
        Ok(promoted)
    }
}

/// Durable lifecycle state for each verified remote command in [`DurableCommandInbox`].
/// Eliminates the crash window between persisting the Replay Ledger and completing execution/ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandInboxStatus {
    Received,
    Executing,
    Succeeded,
    Failed,
}

/// Single persisted command record inside [`DurableCommandInbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandInboxEntry {
    pub command: VerifiedCommand,
    pub status: CommandInboxStatus,
    pub received_at_unix: i64,
    pub updated_at_unix: i64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub last_summary: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CommandInboxDisk {
    entries: VecDeque<CommandInboxEntry>,
}

/// Crash-safe durable command inbox (`RECEIVED -> EXECUTING -> SUCCEEDED / FAILED`).
///
/// Persists verified remote commands atomically (`0600`, dirfd-anchored `openat`/`renameat`)
/// BEFORE dispatch so a crash between Replay Ledger commit and command execution/ACK
/// recovers and idempotently re-dispatches unexpired `Received`/`Executing` commands on restart.
#[derive(Debug)]
pub struct DurableCommandInbox {
    path: PathBuf,
    max_entries: usize,
    data: CommandInboxDisk,
}

impl DurableCommandInbox {
    pub fn open_strict(
        path: PathBuf,
        max_entries: usize,
    ) -> Result<Self, crate::blind_spots::StateLoadError> {
        let data = match crate::blind_spots::read_state_file_strict(
            &path,
            crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
        ) {
            Ok(bytes) => {
                if bytes.is_empty() {
                    return Err(crate::blind_spots::StateLoadError::CorruptedFormat(
                        "zero-byte command inbox file".to_string(),
                    ));
                }
                serde_json::from_slice::<CommandInboxDisk>(&bytes).map_err(|e| {
                    crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                        "invalid command inbox JSON: {e}"
                    ))
                })?
            }
            Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => {
                CommandInboxDisk::default()
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            path,
            max_entries: max_entries.max(1),
            data,
        })
    }

    fn commit_candidate(
        &mut self,
        mut candidate: CommandInboxDisk,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        // R19-T3-05: Enforce the same byte cap that `open_strict` uses so we
        // can never persist an inbox file that fails closed on restart.
        const COMMAND_INBOX_MAX_BYTES: usize = crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES;
        let mut bytes = serde_json::to_vec(&candidate)
            .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
        while bytes.len() > COMMAND_INBOX_MAX_BYTES {
            if let Some(pos) = candidate.entries.iter().position(|e| {
                matches!(
                    e.status,
                    CommandInboxStatus::Succeeded | CommandInboxStatus::Failed
                )
            }) {
                candidate.entries.remove(pos);
                bytes = serde_json::to_vec(&candidate)
                    .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
            } else {
                return Err(crate::blind_spots::SpoolError::Serialization(format!(
                    "command inbox serialized size ({} bytes) exceeds cap ({COMMAND_INBOX_MAX_BYTES})",
                    bytes.len()
                )));
            }
        }
        if self
            .path
            .parent()
            .is_some_and(|p| !p.as_os_str().is_empty())
        {
            crate::secure_fs::ensure_secure_parent_dir(
                &self.path,
                crate::secure_fs::TrustPolicy::spool(),
            )
            .map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(io::Error::other(format!(
                        "{e:#}"
                    ))),
                )
            })?;
        }
        crate::blind_spots::atomic_write_0600_nofollow_strict(&self.path, &bytes)
            .map_err(crate::blind_spots::SpoolError::Persistence)?;
        self.data = candidate;
        Ok(())
    }

    /// Record a verified command as `RECEIVED` durably before execution dispatch.
    /// Idempotent if the command ID already exists.
    pub fn record_received(
        &mut self,
        command: VerifiedCommand,
        now_unix: i64,
    ) -> Result<bool, crate::blind_spots::SpoolError> {
        if self.data.entries.iter().any(|e| e.command.id == command.id) {
            return Ok(false);
        }
        let mut cand = self.data.clone();
        while cand.entries.len() >= self.max_entries {
            // Prefer evicting oldest terminal (Succeeded/Failed) entries first.
            if let Some(pos) = cand.entries.iter().position(|e| {
                matches!(
                    e.status,
                    CommandInboxStatus::Succeeded | CommandInboxStatus::Failed
                )
            }) {
                let _ = cand.entries.remove(pos);
            } else {
                // All entries are in-flight/uncompleted: fail closed instead of dropping pending commands.
                return Err(crate::blind_spots::SpoolError::Serialization(
                    "command inbox full of uncompleted commands".to_string(),
                ));
            }
        }
        cand.entries.push_back(CommandInboxEntry {
            command,
            status: CommandInboxStatus::Received,
            received_at_unix: now_unix,
            updated_at_unix: now_unix,
            attempts: 0,
            last_summary: None,
        });
        self.commit_candidate(cand)?;
        Ok(true)
    }

    /// WARDEN-V6-12: Roll back a `RECEIVED` entry if the subsequent replay-ledger
    /// commit fails, so crash recovery cannot dispatch a command absent from the replay ledger.
    pub fn rollback_received(
        &mut self,
        cmd_id: &str,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        let before = cand.entries.len();
        cand.entries.retain(|e| e.command.id != cmd_id);
        if cand.entries.len() == before {
            return Ok(());
        }
        self.commit_candidate(cand)
    }

    /// Transition a command to `EXECUTING` and increment its durable attempt counter.
    pub fn mark_executing(
        &mut self,
        command_id: &str,
        now_unix: i64,
    ) -> Result<bool, crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        let Some(entry) = cand.entries.iter_mut().find(|e| e.command.id == command_id) else {
            return Ok(false);
        };
        if matches!(
            entry.status,
            CommandInboxStatus::Succeeded | CommandInboxStatus::Failed
        ) {
            return Ok(false);
        }
        entry.status = CommandInboxStatus::Executing;
        entry.updated_at_unix = now_unix;
        entry.attempts = entry.attempts.saturating_add(1);
        self.commit_candidate(cand)?;
        Ok(true)
    }

    /// Transition a command to terminal `SUCCEEDED` or `FAILED` once its execution ACK arrives.
    pub fn mark_completed(
        &mut self,
        ack: &CommandAck,
        now_unix: i64,
    ) -> Result<bool, crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        let Some(entry) = cand
            .entries
            .iter_mut()
            .find(|e| e.command.id == ack.command_id)
        else {
            return Ok(false);
        };
        entry.status = if ack.succeeded {
            CommandInboxStatus::Succeeded
        } else {
            CommandInboxStatus::Failed
        };
        entry.updated_at_unix = now_unix;
        entry.last_summary = Some(ack.summary.clone());
        self.commit_candidate(cand)?;
        Ok(true)
    }

    /// Return all unexpired `RECEIVED` or `EXECUTING` commands eligible for crash recovery / dispatch.
    pub fn recoverable_commands(&self, now_unix: i64) -> Vec<VerifiedCommand> {
        self.data
            .entries
            .iter()
            .filter(|e| {
                matches!(
                    e.status,
                    CommandInboxStatus::Received | CommandInboxStatus::Executing
                ) && e.command.expires_at_unix > now_unix
            })
            .map(|e| e.command.clone())
            .collect()
    }

    /// Mark any expired `RECEIVED`/`EXECUTING` commands as `FAILED` and emit failure ACKs so
    /// the control plane receives deterministic closure after a prolonged outage/crash.
    pub fn expire_stale_pending(
        &mut self,
        now_unix: i64,
    ) -> Result<Vec<CommandAck>, crate::blind_spots::SpoolError> {
        let mut cand = self.data.clone();
        let mut expired_acks = Vec::new();
        for entry in &mut cand.entries {
            if matches!(
                entry.status,
                CommandInboxStatus::Received | CommandInboxStatus::Executing
            ) && entry.command.expires_at_unix <= now_unix
            {
                entry.status = CommandInboxStatus::Failed;
                entry.updated_at_unix = now_unix;
                entry.last_summary = Some("expired_during_crash_recovery".to_string());
                expired_acks.push(CommandAck {
                    command_id: entry.command.id.clone(),
                    succeeded: false,
                    summary: "expired_during_crash_recovery".to_string(),
                });
            }
        }
        if !expired_acks.is_empty() {
            self.commit_candidate(cand)?;
        }
        Ok(expired_acks)
    }

    #[allow(dead_code)]
    pub fn status_of(&self, command_id: &str) -> Option<CommandInboxStatus> {
        self.data
            .entries
            .iter()
            .find(|e| e.command.id == command_id)
            .map(|e| e.status)
    }
}

/// Live signed control-plane response from `GET /api/v1/agent/fleet-security`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetSecurityUpdate {
    #[serde(default)]
    pub rotation: Option<crate::stage3_hardening::KeyRotationEnvelope>,
    #[serde(default)]
    pub rotations: Vec<crate::stage3_hardening::KeyRotationEnvelope>,
    #[serde(default)]
    pub revocation: Option<crate::stage3_hardening::RevocationEnvelope>,
}

/// Collect all currently trusted Ed25519 verification keys (active key plus any
/// in-grace previous key) while failing closed if the node identity is revoked.
pub(crate) fn trusted_verification_keys(
    fleet_identity: &Option<crate::stage3_hardening::FleetIdentityState>,
    trusted_pub_hex: &Option<String>,
    now_unix: i64,
) -> Vec<String> {
    // SEC-01: Once a durable FleetIdentityState exists, it is the sole
    // authoritative source of trusted keys (active + in-grace, minus revoked).
    // The static bootstrap `pinned_public_key_hex` is used ONLY before first
    // enrollment/rotation so a revoked or rotated-out bootstrap key can never
    // be resurrected across daemon restarts.
    if let Some(ref fi) = fleet_identity {
        return fi.trusted_public_keys(now_unix);
    }
    let mut keys = Vec::new();
    if let Some(ref pinned) = trusted_pub_hex {
        let clean = pinned.trim().to_ascii_lowercase();
        if !clean.is_empty() {
            keys.push(clean);
        }
    }
    keys
}

/// Verify Ed25519 signature(s) on a [`FleetSecurityUpdate`], persist updated
/// [`crate::stage3_hardening::FleetIdentityState`] atomically BEFORE updating
/// in-memory trust state, and return `Ok(true)` if state changed.
#[allow(clippy::too_many_arguments)]
pub fn apply_signed_fleet_security_update(
    fleet_identity: &mut Option<crate::stage3_hardening::FleetIdentityState>,
    fleet_id_path: &Path,
    trusted_pub_hex: &mut Option<String>,
    node_id: Option<&str>,
    tenant_id: Option<&str>,
    scope_id: Option<&str>,
    now_unix: i64,
    update: &FleetSecurityUpdate,
) -> Result<bool, String> {
    if update.rotation.is_none() && update.rotations.is_empty() && update.revocation.is_none() {
        return Ok(false);
    }

    let verify_keys = trusted_verification_keys(fleet_identity, trusted_pub_hex, now_unix);
    if verify_keys.is_empty() {
        return Err("no_trusted_verification_key_available".to_string());
    }

    let first_rot = update.rotations.first().or(update.rotation.as_ref());
    // FINDING-001 / W8-M27 / RC7-077: On a fresh bootstrap node (no persisted
    // FleetIdentityState yet), ONLY bind `active_key_id` from a cryptographically
    // chained rotation's `old_key_id` (which proves `old_key_id` corresponds to
    // our pinned `active_pub_hex`). NEVER bind `"initial"` to a standalone
    // `RevocationEnvelope`'s `revoke_key_id` — an unrelated revocation for another
    // key ID would otherwise falsely match and revoke our own active key, bricking
    // the node.
    let mut cand = match fleet_identity.clone() {
        Some(fi) => fi,
        None => crate::stage3_hardening::FleetIdentityState {
            node_id: node_id.unwrap_or("").to_string(),
            tenant_id: tenant_id.unwrap_or("").to_string(),
            scope_id: scope_id.map(|s| s.to_string()),
            enrolled_at_unix: now_unix,
            // R7-H-01: Start with sentinel `"initial"` until `first_rot` is
            // cryptographically verified against `active_authority_key()`.
            active_key_id: "initial".to_string(),
            active_pub_hex: verify_keys[0].clone(),
            ..Default::default()
        },
    };

    // W8-M27 / R7-H-01: On TOFU-enrolled nodes still carrying the sentinel `"initial"`
    // key ID, if a verified rotation chain is co-delivered, bind `active_key_id` to
    // `first_rot.old_key_id` ONLY after verifying its signature strictly against
    // `active_authority_key()` (and rejecting any already-revoked `old_key_id`).
    let expected_tenant: Option<String> = tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let ct = cand.tenant_id.trim();
            (!ct.is_empty()).then(|| ct.to_string())
        });

    if cand.active_key_id == "initial" {
        if let Some(first) = first_rot {
            if cand.revoked_key_ids.contains(&first.old_key_id) {
                return Err("rotation_rejected:old_key_id_already_revoked".to_string());
            }
            let auth_key = cand.active_authority_key();
            let rot_msg = first.canonical_sign_payload();
            if !auth_key
                .as_deref()
                .is_some_and(|pk| verify_ed25519_hex(pk, rot_msg.as_bytes(), &first.signature_hex))
            {
                return Err("rotation_rejected:unverified_bootstrap_old_key_id".to_string());
            }
            // R36-T3-04: Validate fields and enforce tenant scope BEFORE adopting
            // `first.old_key_id` during TOFU sentinel `"initial"` bootstrap.
            first.validate_fields(now_unix).map_err(str::to_string)?;
            let got_t = first
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (expected_tenant.as_deref(), got_t) {
                (Some(want_t), Some(g)) if g == want_t => {}
                (Some(_), Some(_)) => {
                    return Err("rotation_rejected:tenant_id_mismatch".to_string());
                }
                (Some(_), None) => {
                    return Err("rotation_rejected:tenant_id_missing".to_string());
                }
                (None, Some(_)) => {
                    return Err("rotation_rejected:tenant_id_mismatch".to_string());
                }
                (None, None) => {}
            }
            cand.active_key_id = first.old_key_id.clone();
        }
    }

    let mut changed = false;
    // Track whether the revocation was already durably committed. A rotation
    // envelope co-served in the same response must never be able to abort the
    // save and silently discard a verified revocation (defect D1).
    let mut revocation_persisted = false;
    let mut rotation_applied = false;

    if let Some(ref rev) = update.revocation {
        rev.validate_fields(now_unix).map_err(str::to_string)?;
        // R22-T3-01 / R32-T3-03: Reject missing or cross-tenant revocation envelopes
        // whenever this node is tenant-scoped.
        if let Some(want_t) = expected_tenant.as_deref() {
            match rev
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(got_t) if got_t == want_t => {}
                Some(_) => return Err("revocation_rejected:tenant_id_mismatch".to_string()),
                None => return Err("revocation_rejected:tenant_id_missing".to_string()),
            }
        }
        let msg = rev.canonical_sign_payload();
        // WARDEN-V6-02: Revocation envelopes MUST be signed by the active authority key,
        // never by a retiring grace-window `previous_pub_hex`.
        let rev_auth_key = cand.active_authority_key();
        let sig_ok = rev_auth_key
            .as_deref()
            .is_some_and(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &rev.signature_hex));
        if !sig_ok {
            return Err("invalid_revocation_ed25519_signature".to_string());
        }
        // RC7-077: Never overwrite sentinel `"initial"` with an unrelated standalone
        // `RevocationEnvelope`'s `revoke_key_id`; only a verified rotation chain
        // cryptographically binds `"initial"` to `first_rot.old_key_id`.
        let before = cand.clone();
        cand.apply_verified_revocation(rev);
        if cand != before {
            changed = true;
            // Persist and publish the revocation immediately, before the
            // rotation block can fail.
            cand.save(fleet_id_path)
                .map_err(|e| format!("fleet_identity_persist_failed:{e}"))?;
            revocation_persisted = true;
            let next_key = cand.trusted_public_keys(now_unix).into_iter().next();
            *fleet_identity = Some(cand.clone());
            *trusted_pub_hex = next_key;
        }
    }

    let chain: Vec<&crate::stage3_hardening::KeyRotationEnvelope> = if !update.rotations.is_empty()
    {
        update.rotations.iter().collect()
    } else {
        update.rotation.iter().collect()
    };

    if !chain.is_empty() {
        // A revoked node has no reason to adopt a new signing key, and the
        // rotation envelope must not veto the revocation already persisted
        // above. Treat it as a benign no-op.
        if cand.node_revoked {
            log::debug!(
                "cloud_control: ignoring {} rotation envelope(s): node is revoked",
                chain.len(),
            );
            return Ok(changed);
        }

        // FINDING-001 / R12-M-15: If a prior node-only update persisted the sentinel
        // `"initial"` key ID before the first rotation arrived, adopt
        // `chain[0].old_key_id` ONLY if it is not already revoked and `chain[0]`
        // verifies strictly under `active_authority_key()` (never arbitrary
        // `trusted_public_keys`).
        if cand.active_key_id == "initial" && !chain.is_empty() {
            let first = chain[0];
            if cand.revoked_key_ids.contains(&first.old_key_id) {
                return Err("rotation_rejected:old_key_id_already_revoked".to_string());
            }
            let auth_key = cand.active_authority_key();
            let msg = first.canonical_sign_payload();
            if auth_key
                .as_deref()
                .is_some_and(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &first.signature_hex))
            {
                cand.active_key_id = first.old_key_id.clone();
            } else {
                return Err("rotation_rejected:initial_adoption_requires_authority_key".to_string());
            }
        }

        if let Some(start_idx) = chain
            .iter()
            .position(|r| r.old_key_id == cand.active_key_id)
        {
            for rot in &chain[start_idx..] {
                rot.validate_fields(now_unix).map_err(str::to_string)?;
                // R22-T3-01 / R32-T3-03: Reject missing or cross-tenant rotation envelopes
                // whenever this node is tenant-scoped.
                if let Some(want_t) = expected_tenant.as_deref() {
                    match rot
                        .tenant_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(got_t) if got_t == want_t => {}
                        Some(_) => return Err("rotation_rejected:tenant_id_mismatch".to_string()),
                        None => return Err("rotation_rejected:tenant_id_missing".to_string()),
                    }
                }
                // SEC-02 / WARDEN-V6-02: Verify each rotation strictly against the
                // post-revocation ACTIVE authority key of `cand`, never a retiring
                // grace-window `previous_pub_hex` or a just-revoked key.
                let auth_key = cand.active_authority_key();
                let msg = rot.canonical_sign_payload();
                let sig_ok = auth_key
                    .as_deref()
                    .is_some_and(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &rot.signature_hex));
                if !sig_ok {
                    return Err("invalid_rotation_ed25519_signature".to_string());
                }
                match cand.apply_verified_rotation(rot, now_unix) {
                    Ok(()) => {
                        changed = true;
                        rotation_applied = true;
                    }
                    Err(e) => return Err(format!("rotation_rejected:{e}")),
                }
            }
        } else if let Some(applied_rot) = chain.iter().rfind(|r| r.new_key_id == cand.active_key_id)
        {
            // RC7-265: At-least-once delivery for an already-applied rotation chain.
            // Require the delivered envelope's `new_pub_hex` to match our persisted
            // `active_pub_hex` AND accept either a currently trusted key or the
            // recorded `previous_pub_hex` (provided it is not revoked) so expired
            // grace windows never wedge idempotent re-delivery.
            let same_new_pub = ct_eq(
                applied_rot
                    .new_pub_hex
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes(),
                cand.active_pub_hex.trim().to_ascii_lowercase().as_bytes(),
            );
            if !same_new_pub {
                return Err("rotation_rejected:already_applied_new_pub_mismatch".to_string());
            }
            let mut step_keys = cand.trusted_public_keys(now_unix);
            if let Some(prev_pk) = cand.previous_pub_hex.as_ref() {
                let prev_id_revoked = cand
                    .previous_key_id
                    .as_ref()
                    .is_some_and(|id| cand.revoked_key_ids.contains(id));
                let prev_pk_lower = prev_pk.trim().to_ascii_lowercase();
                let prev_pk_revoked = cand.revoked_pub_keys_hex.contains(&prev_pk_lower);
                if !prev_id_revoked && !prev_pk_revoked && !step_keys.contains(&prev_pk_lower) {
                    step_keys.push(prev_pk_lower);
                }
            }
            let msg = applied_rot.canonical_sign_payload();
            let sig_ok = step_keys
                .iter()
                .any(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &applied_rot.signature_hex));
            if !sig_ok {
                return Err("invalid_rotation_ed25519_signature".to_string());
            }
            log::debug!(
                "cloud_control: rotation chain up to {} already applied",
                cand.active_key_id
            );
        } else {
            let rot = chain[0];
            let msg = rot.canonical_sign_payload();
            let sig_ok = verify_keys
                .iter()
                .any(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &rot.signature_hex));
            if !sig_ok {
                return Err("invalid_rotation_ed25519_signature".to_string());
            }
            return Err("rotation_rejected:old_key_id_mismatch".to_string());
        }
    }

    if changed && (!revocation_persisted || rotation_applied) {
        cand.save(fleet_id_path)
            .map_err(|e| format!("fleet_identity_persist_failed:{e}"))?;
    }
    if changed {
        let next_key = cand.trusted_public_keys(now_unix).into_iter().next();
        *fleet_identity = Some(cand);
        *trusted_pub_hex = next_key;
    }

    Ok(changed)
}

/// Whether this tick should poll `GET /api/v1/agent/fleet-security`.
///
/// A revoked identity exposes no trusted keys by design, so an update could
/// never verify against it; polling would only log
/// `no_trusted_verification_key_available` once per interval. Revocation is
/// terminal, so a revoked node stops using the rotation/revocation channel.
pub(crate) fn should_poll_fleet_security(
    fleet_identity: &Option<crate::stage3_hardening::FleetIdentityState>,
    trusted_pub_hex: &Option<String>,
    now_unix: i64,
) -> bool {
    if fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked) {
        return false;
    }
    trusted_pub_hex.is_some()
        || fleet_identity
            .as_ref()
            .is_some_and(|fi| !fi.trusted_public_keys(now_unix).is_empty())
}

/// Archive a poison digest to `deadletter` and ONLY commit removal from `primary`
/// after `deadletter` durably succeeds (prevents data loss on dead-letter disk/fsync error).
pub(crate) fn archive_poison_digest(
    primary: &mut crate::blind_spots::DurableSpool<crate::net_sketch::NetworkTelemetryDigest>,
    deadletter: &mut crate::blind_spots::DurableSpool<crate::net_sketch::NetworkTelemetryDigest>,
    digest: crate::net_sketch::NetworkTelemetryDigest,
) -> Result<(), crate::blind_spots::SpoolError> {
    deadletter.try_push_back(digest)?;
    primary.try_commit_front()?;
    Ok(())
}

/// W8-M30: Deferred durable anti-rollback commits queued when a transient disk
/// error (`ENOSPC`/ROFS) fails `persist_anti_rollback_state_strict` inside
/// `apply_receipt`, retried automatically on subsequent ticks so polling never
/// wedges permanently until daemon restart.
#[derive(Debug, Default, Clone)]
pub struct PendingAntiRollbackCommits {
    pub bundle: Option<(String, i64, String)>,
    pub shun: Option<(String, u64, String)>,
    /// R44-T3-01: Receipts deferred on transient verified-cache write failures,
    /// retried on subsequent poller ticks so polling never permanently deadlocks.
    pub bundle_cache_rcpt: Option<ApplyReceipt>,
    pub shun_cache_rcpt: Option<ApplyReceipt>,
}

/// W8-M30: Retry any deferred anti-rollback commits from prior transient I/O errors.
#[allow(clippy::too_many_arguments)]
pub fn retry_pending_anti_rollback_commits(
    deferred: &mut PendingAntiRollbackCommits,
    last_etag: &mut Option<String>,
    last_bundle_version: &mut Option<i64>,
    last_shun_etag: &mut Option<String>,
    last_shun_version: &mut Option<u64>,
    anti_rollback: &mut AntiRollbackState,
    anti_rollback_path: &std::path::Path,
    pending_apply: &mut PendingApplyState,
    pending_apply_path: &std::path::Path,
) {
    if let Some((bundle_id, version, etag)) = deferred.bundle.clone() {
        let mut next_ar = anti_rollback.clone();
        next_ar.last_bundle_version = Some(version);
        if persist_anti_rollback_state_strict(anti_rollback_path, &next_ar).is_ok() {
            *anti_rollback = next_ar;
            *last_bundle_version = Some(version);
            *last_etag = Some(etag);
            pending_apply.pending_bundle_version = None;
            pending_apply.pending_bundle_etag = None;
            let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
            deferred.bundle = None;
            log::info!(
                "cloud_control: recovered deferred anti-rollback commit for bundle {bundle_id} v{version}"
            );
        }
    }
    if let Some((delta_id, version, etag)) = deferred.shun.clone() {
        let mut next_ar = anti_rollback.clone();
        next_ar.last_shun_version = Some(version);
        if persist_anti_rollback_state_strict(anti_rollback_path, &next_ar).is_ok() {
            *anti_rollback = next_ar;
            *last_shun_version = Some(version);
            *last_shun_etag = Some(etag);
            pending_apply.pending_shun_version = None;
            pending_apply.pending_shun_etag = None;
            let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
            deferred.shun = None;
            log::info!(
                "cloud_control: recovered deferred anti-rollback commit for ShunDelta {delta_id} v{version}"
            );
        }
    }
}

/// Apply one receipt from `main.rs` into the poller's authoritative high-water state (P0 #1, P0 #2).
#[allow(clippy::too_many_arguments)]
pub fn apply_receipt_with_retry(
    receipt: ApplyReceipt,
    last_etag: &mut Option<String>,
    last_bundle_version: &mut Option<i64>,
    last_shun_etag: &mut Option<String>,
    last_shun_version: &mut Option<u64>,
    anti_rollback: &mut AntiRollbackState,
    anti_rollback_path: &std::path::Path,
    pending_apply: &mut PendingApplyState,
    pending_apply_path: &std::path::Path,
    deferred: &mut PendingAntiRollbackCommits,
) {
    match receipt {
        ApplyReceipt::Bundle {
            bundle_id,
            version,
            etag,
            succeeded,
            error,
        } => {
            if succeeded {
                let mut next_ar = anti_rollback.clone();
                next_ar.last_bundle_version = Some(version);
                match persist_anti_rollback_state_strict(anti_rollback_path, &next_ar) {
                    Ok(()) => {
                        *anti_rollback = next_ar;
                        *last_bundle_version = Some(version);
                        *last_etag = Some(etag);
                        pending_apply.pending_bundle_version = None;
                        pending_apply.pending_bundle_etag = None;
                        deferred.bundle = None;
                        let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                        log::info!(
                            "cloud_control: committed applied bundle {bundle_id} v{version} to durable anti-rollback state"
                        );
                    }
                    Err(e) => {
                        deferred.bundle = Some((bundle_id.clone(), version, etag));
                        log::error!(
                            "cloud_control: bundle {bundle_id} v{version} applied but durable anti-rollback commit failed ({e}); queued for automatic retry"
                        );
                    }
                }
            } else {
                // P0 #1: Never advance version or ETag on failed policy application.
                pending_apply.pending_bundle_version = None;
                pending_apply.pending_bundle_etag = None;
                deferred.bundle = None;
                let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                log::error!(
                    "cloud_control: bundle {bundle_id} v{version} FAILED to apply ({:?}); high-water version & ETag NOT advanced",
                    error
                );
            }
        }
        ApplyReceipt::ShunDelta {
            delta_id,
            version,
            etag,
            status,
            applied_entries,
            total_entries,
        } => match status {
            ShunApplyStatus::Applied => {
                let mut next_ar = anti_rollback.clone();
                next_ar.last_shun_version = Some(version);
                match persist_anti_rollback_state_strict(anti_rollback_path, &next_ar) {
                    Ok(()) => {
                        *anti_rollback = next_ar;
                        *last_shun_version = Some(version);
                        *last_shun_etag = Some(etag);
                        pending_apply.pending_shun_version = None;
                        pending_apply.pending_shun_etag = None;
                        deferred.shun = None;
                        let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                        log::info!(
                            "cloud_control: committed ShunDelta {delta_id} v{version} ({applied_entries}/{total_entries} CIDRs applied)"
                        );
                    }
                    Err(e) => {
                        deferred.shun = Some((delta_id.clone(), version, etag));
                        log::error!(
                            "cloud_control: ShunDelta {delta_id} v{version} applied but durable commit failed ({e}); queued for automatic retry"
                        );
                    }
                }
            }
            ShunApplyStatus::Deferred => {
                // P0 #2: XDP disabled or Emergency Disarm active -> DEFERRED, never mark applied.
                pending_apply.pending_shun_version = None;
                pending_apply.pending_shun_etag = None;
                deferred.shun = None;
                let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                log::warn!(
                    "cloud_control: ShunDelta {delta_id} v{version} DEFERRED (XDP disabled or Emergency Disarm active); version & ETag NOT advanced"
                );
            }
            ShunApplyStatus::PartialFailed => {
                // P0 #2: Partial CIDR failure -> do NOT advance version/ETag so delta can be retried.
                pending_apply.pending_shun_version = None;
                pending_apply.pending_shun_etag = None;
                deferred.shun = None;
                let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                log::error!(
                    "cloud_control: ShunDelta {delta_id} v{version} PARTIAL FAILURE ({applied_entries}/{total_entries} CIDRs); version & ETag NOT advanced"
                );
            }
        },
    }
}

#[allow(clippy::too_many_arguments, dead_code)]
fn apply_receipt(
    receipt: ApplyReceipt,
    last_etag: &mut Option<String>,
    last_bundle_version: &mut Option<i64>,
    last_shun_etag: &mut Option<String>,
    last_shun_version: &mut Option<u64>,
    anti_rollback: &mut AntiRollbackState,
    anti_rollback_path: &std::path::Path,
    pending_apply: &mut PendingApplyState,
    pending_apply_path: &std::path::Path,
) {
    let mut deferred = PendingAntiRollbackCommits::default();
    apply_receipt_with_retry(
        receipt,
        last_etag,
        last_bundle_version,
        last_shun_etag,
        last_shun_version,
        anti_rollback,
        anti_rollback_path,
        pending_apply,
        pending_apply_path,
        &mut deferred,
    );
}

/// V9-H01: Unified apply-receipt processor used across ALL receipt-drain paths
/// (main poll loop, 250ms sleep-slice fast-ACK drain, and final shutdown drain)
/// so active signed bundle/shun caches are ALWAYS persisted atomically whenever
/// anti-rollback advances.
#[allow(clippy::too_many_arguments)]
pub fn process_apply_receipt(
    rcpt: ApplyReceipt,
    state_dir: &std::path::Path,
    pending_bundle_raw: &mut Option<(i64, Vec<u8>)>,
    pending_shun_raw: &mut Option<(u64, Vec<u8>)>,
    last_etag: &mut Option<String>,
    last_bundle_version: &mut Option<i64>,
    last_shun_etag: &mut Option<String>,
    last_shun_version: &mut Option<u64>,
    anti_rollback: &mut AntiRollbackState,
    anti_rollback_path: &std::path::Path,
    pending_apply: &mut PendingApplyState,
    pending_apply_path: &std::path::Path,
    deferred_ar_commits: &mut PendingAntiRollbackCommits,
) {
    match &rcpt {
        ApplyReceipt::Bundle {
            version,
            succeeded: true,
            ..
        } => {
            // RC7-257: Persist the verified cache BEFORE advancing `cloud_anti_rollback.json`
            // and keep `pending_bundle_raw` on failure so an ephemeral disk error never
            // permanently strands the node at a higher watermark without a cached bundle.
            if let Some((pv, raw)) = pending_bundle_raw.as_ref() {
                if pv == version {
                    match persist_verified_bundle_cache(state_dir, raw) {
                        Ok(()) => {
                            *pending_bundle_raw = None;
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.contains("exceeds maximum") {
                                log::error!(
                                    "cloud_control: permanent bundle cache size-cap error v{version} ({msg}); clearing pending bundle apply without advancing anti-rollback"
                                );
                                *pending_bundle_raw = None;
                                pending_apply.pending_bundle_version = None;
                                let _ =
                                    persist_pending_apply_state(pending_apply_path, pending_apply);
                            } else {
                                log::error!(
                                    "cloud_control: failed to persist active signed bundle cache v{version} ({msg}); queueing deferred cache+anti-rollback retry"
                                );
                                deferred_ar_commits.bundle_cache_rcpt = Some(rcpt);
                            }
                            return;
                        }
                    }
                }
            }
        }
        ApplyReceipt::Bundle {
            version,
            succeeded: false,
            ..
        } => {
            if pending_bundle_raw
                .as_ref()
                .is_some_and(|(pv, _)| *pv == *version)
            {
                *pending_bundle_raw = None;
            }
        }
        ApplyReceipt::ShunDelta {
            version,
            status: ShunApplyStatus::Applied,
            ..
        } => {
            if let Some((pv, raw)) = pending_shun_raw.as_ref() {
                if pv == version {
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    match persist_verified_shun_cache(state_dir, raw, now_unix) {
                        Ok(()) => {
                            *pending_shun_raw = None;
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.contains("exceeds maximum") {
                                log::error!(
                                    "cloud_control: permanent shun cache size-cap error v{version} ({msg}); clearing pending shun apply without advancing anti-rollback"
                                );
                                *pending_shun_raw = None;
                                pending_apply.pending_shun_version = None;
                                let _ =
                                    persist_pending_apply_state(pending_apply_path, pending_apply);
                            } else {
                                log::error!(
                                    "cloud_control: failed to persist active signed shun cache v{version} ({msg}); queueing deferred cache+anti-rollback retry"
                                );
                                deferred_ar_commits.shun_cache_rcpt = Some(rcpt);
                            }
                            return;
                        }
                    }
                }
            }
        }
        ApplyReceipt::ShunDelta { version, .. } => {
            if pending_shun_raw
                .as_ref()
                .is_some_and(|(pv, _)| *pv == *version)
            {
                *pending_shun_raw = None;
            }
        }
    }
    apply_receipt_with_retry(
        rcpt,
        last_etag,
        last_bundle_version,
        last_shun_etag,
        last_shun_version,
        anti_rollback,
        anti_rollback_path,
        pending_apply,
        pending_apply_path,
        deferred_ar_commits,
    );
}

/// W8-M31: Persist terminal command completion in `command_inbox`; keep `cmd_id`
/// in `in_flight_cmd_ids` and queue in `pending_completions` if persistence fails
/// so crash recovery never re-dispatches an already-executed command.
pub fn record_command_completion_durable(
    ack: &CommandAck,
    now_ack: i64,
    command_inbox: &mut DurableCommandInbox,
    in_flight_cmd_ids: &mut HashSet<String>,
    pending_completions: &mut std::collections::HashMap<String, (CommandAck, i64)>,
) {
    match command_inbox.mark_completed(ack, now_ack) {
        Ok(_) => {
            in_flight_cmd_ids.remove(&ack.command_id);
            pending_completions.remove(&ack.command_id);
        }
        Err(e) => {
            log::error!(
                "cloud_control: command inbox mark_completed failed for {} ({e}); retaining in-flight guard until disk persistence succeeds",
                ack.command_id
            );
            in_flight_cmd_ids.insert(ack.command_id.clone());
            pending_completions.insert(ack.command_id.clone(), (ack.clone(), now_ack));
        }
    }
}

/// W8-M31: Retry any deferred `command_inbox.mark_completed` writes before crash-recovery dispatch.
pub fn retry_pending_command_completions(
    command_inbox: &mut DurableCommandInbox,
    in_flight_cmd_ids: &mut HashSet<String>,
    pending_completions: &mut std::collections::HashMap<String, (CommandAck, i64)>,
) {
    let keys: Vec<String> = pending_completions.keys().cloned().collect();
    for cmd_id in keys {
        if let Some((ack, ts)) = pending_completions.get(&cmd_id).cloned() {
            if command_inbox.mark_completed(&ack, ts).is_ok() {
                pending_completions.remove(&cmd_id);
                in_flight_cmd_ids.remove(&cmd_id);
                log::info!("cloud_control: recovered deferred command completion for {cmd_id}");
            }
        }
    }
}

/// W8-M29: Collision-free deterministic SHA-256 `X-Idempotency-Key` for command ACKs
/// derived from `(node_id, command_id, terminal_state, attempt_epoch)`.
pub fn compute_ack_idempotency_key(
    node_id: &str,
    command_id: &str,
    succeeded: bool,
    attempt_epoch: u64,
) -> String {
    let terminal_state = if succeeded { "succeeded" } else { "failed" };
    let canonical = format!(
        "ack-v2|{}:{}|{}:{}|{}:{}|{}",
        node_id.len(),
        node_id,
        command_id.len(),
        command_id,
        terminal_state.len(),
        terminal_state,
        attempt_epoch
    );
    let hash = crate::hmac::sha256(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in &hash {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("ack-{hex}")
}

/// W8-M26: Durable fail-closed lock file written whenever persistent control-plane
/// state is quarantined due to corruption, preventing automatic recovery across restarts.
pub const STATE_DEGRADED_LOCK_FILE: &str = "state_degraded.lock";

/// W8-M26: Atomically persist `state_degraded.lock` (0600) in `state_dir`.
pub fn write_state_degraded_lock(state_dir: &Path, reason: &str) -> io::Result<PathBuf> {
    let lock_path = state_dir.join(STATE_DEGRADED_LOCK_FILE);
    let payload = format!("state_degraded: {reason}\n");
    crate::blind_spots::atomic_write_0600_nofollow_strict(&lock_path, payload.as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(lock_path)
}

/// W8-M26 + R20-T2-01: Returns true if `state_degraded.lock` is present OR
/// cannot be stated (fail-closed on EACCES/ELOOP/symlink/I/O errors; only
/// genuine `NotFound` unlocks).
pub fn is_state_degraded_locked(state_dir: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(state_dir.join(STATE_DEGRADED_LOCK_FILE)),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

#[allow(clippy::too_many_arguments)]
fn run_poller(
    client: ControlHttpClient,
    cfg: CloudControl,
    updates_tx: SyncSender<ControlPlaneUpdate>,
    ack_rx: Receiver<CommandAck>,
    receipt_rx: Receiver<ApplyReceipt>,
    digest_rx: Receiver<crate::net_sketch::NetworkTelemetryDigest>,
    posture_rx: Receiver<PostureUploadPayload>,
    posture_resync_requested: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
) {
    let poll_interval = Duration::from_secs(cfg.poll_interval_secs.max(5));
    let mut trusted_pub_hex = cfg
        .pinned_public_key_hex
        .as_ref()
        .map(|s| s.to_ascii_lowercase());
    const MAX_SEEN_COMMANDS: usize = 16_384;
    const MAX_PENDING_ACKS: usize = 128;
    const MAX_DEAD_ACKS: usize = 1024;
    const MAX_ACK_RETRIES: u32 = 20;
    const MAX_DEADLETTER_REPLAY_CYCLES: u32 = 3;
    const MAX_PENDING_DIGESTS: usize = 64;

    let mut last_etag: Option<String> = None;
    let mut last_shun_etag: Option<String> = None;

    // Always resolve a durable disk path (defaulting to /var/lib/warden/cloud_replay_ledger.txt).
    let effective_replay_path = cfg
        .replay_state_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden/cloud_replay_ledger.txt"));
    let replay_ref = Some(effective_replay_path.as_path());
    let state_dir = effective_replay_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden"));

    let anti_rollback_path = state_dir.join("cloud_anti_rollback.json");
    let pending_apply_path = state_dir.join("cloud_pending_apply.json");
    let ack_journal_path = state_dir.join("cloud_ack_journal.json");
    let digest_spool_path = state_dir.join("cloud_digest_spool.jsonl");
    let digest_deadletter_path = state_dir.join("cloud_digest_deadletter.jsonl");

    // P0 #5 + W8-M26: Fail-closed state loading — NEVER silently turn corrupted
    // state into empty state, and keep `state_degraded` latched across restarts
    // via a durable `state_degraded.lock` marker until operator remediation.
    let mut state_degraded = is_state_degraded_locked(&state_dir);
    if state_degraded {
        log::error!(
            "cloud_control: durable {} is present — starting in FAIL-CLOSED state_degraded mode;              inspect quarantined state files and remove {} to re-enable remote control",
            state_dir.join(STATE_DEGRADED_LOCK_FILE).display(),
            STATE_DEGRADED_LOCK_FILE
        );
    }
    let mut anti_rollback = match load_anti_rollback_state_strict(&anti_rollback_path) {
        Ok(st) => st,
        Err(e) => {
            // RC7-243: Lock BEFORE quarantining so a concurrent reader/restart can
            // never observe quarantined absence without `state_degraded.lock`.
            if !is_state_degraded_locked(&state_dir) {
                if let Err(le) = write_state_degraded_lock(
                    &state_dir,
                    "corrupted anti-rollback state detected on startup",
                ) {
                    log::error!(
                        "cloud_control: aborting poller FAIL-CLOSED: cannot persist {} before quarantining anti-rollback state ({le})",
                        STATE_DEGRADED_LOCK_FILE
                    );
                    return;
                }
            }
            let q = crate::blind_spots::quarantine_corrupted_state(&anti_rollback_path);
            log::error!(
                "cloud_control: CRITICAL anti-rollback state load failed ({e}); quarantined={q:?}; entering FAIL-CLOSED state_degraded mode"
            );
            state_degraded = true;
            AntiRollbackState::default()
        }
    };
    let mut pending_apply = load_pending_apply_state(&pending_apply_path);
    if pending_apply.pending_bundle_version.is_some()
        || pending_apply.pending_shun_version.is_some()
    {
        log::warn!(
            "cloud_control: recovered interrupted pending apply state after crash (bundle={:?}, shun={:?}); high-water marks remain uncommitted for safe idempotent re-apply",
            pending_apply.pending_bundle_version,
            pending_apply.pending_shun_version
        );
        pending_apply = PendingApplyState::default();
        let _ = persist_pending_apply_state(&pending_apply_path, &pending_apply);
    }

    let mut last_bundle_version: Option<i64> = anti_rollback.last_bundle_version;
    let mut last_shun_version: Option<u64> = anti_rollback.last_shun_version;

    let (mut seen_cmd_queue, mut seen_cmd_set) = match load_replay_ledger_strict(
        &effective_replay_path,
        MAX_SEEN_COMMANDS,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            if !is_state_degraded_locked(&state_dir) {
                if let Err(le) = write_state_degraded_lock(
                    &state_dir,
                    "corrupted replay ledger detected on startup",
                ) {
                    log::error!(
                        "cloud_control: aborting poller FAIL-CLOSED: cannot persist {} before quarantining replay ledger ({le})",
                        STATE_DEGRADED_LOCK_FILE
                    );
                    return;
                }
            }
            let q = crate::blind_spots::quarantine_corrupted_state(&effective_replay_path);
            log::error!(
                    "cloud_control: CRITICAL replay ledger load failed ({e}); quarantined={q:?}; entering FAIL-CLOSED state_degraded mode"
                );
            state_degraded = true;
            (VecDeque::new(), HashSet::new())
        }
    };

    let mut ack_journal = match AckJournal::open_strict(
        ack_journal_path.clone(),
        MAX_PENDING_ACKS,
        MAX_DEAD_ACKS,
    ) {
        Ok(j) => j,
        Err(e) => {
            if !is_state_degraded_locked(&state_dir) {
                if let Err(le) = write_state_degraded_lock(
                    &state_dir,
                    "corrupted ACK journal detected on startup",
                ) {
                    log::error!(
                        "cloud_control: aborting poller FAIL-CLOSED: cannot persist {} before quarantining ACK journal ({le})",
                        STATE_DEGRADED_LOCK_FILE
                    );
                    return;
                }
            }
            let q = crate::blind_spots::quarantine_corrupted_state(&ack_journal_path);
            log::error!(
                "cloud_control: CRITICAL ACK journal load failed ({e}); quarantined={q:?}; entering FAIL-CLOSED state_degraded mode"
            );
            state_degraded = true;
            AckJournal {
                path: ack_journal_path,
                active_cap: MAX_PENDING_ACKS,
                dead_cap: MAX_DEAD_ACKS,
                data: AckJournalDisk::default(),
            }
        }
    };

    let mut pending_digests: crate::blind_spots::DurableSpool<
        crate::net_sketch::NetworkTelemetryDigest,
    > = match crate::blind_spots::DurableSpool::open_strict(
        digest_spool_path.clone(),
        MAX_PENDING_DIGESTS,
    ) {
        Ok(sp) => sp,
        Err(e) => {
            let q = crate::blind_spots::quarantine_corrupted_state(&digest_spool_path);
            log::warn!(
                "cloud_control: digest spool corrupted ({e}); quarantined={q:?}; resetting telemetry digest spool only"
            );
            crate::blind_spots::DurableSpool::open(Some(digest_spool_path), MAX_PENDING_DIGESTS)
        }
    };

    let command_inbox_path = state_dir.join("cloud_command_inbox.json");
    let mut command_inbox = match DurableCommandInbox::open_strict(command_inbox_path.clone(), 256)
    {
        Ok(inbox) => inbox,
        Err(e) => {
            if !is_state_degraded_locked(&state_dir) {
                if let Err(le) = write_state_degraded_lock(
                    &state_dir,
                    "corrupted command inbox detected on startup",
                ) {
                    log::error!(
                        "cloud_control: aborting poller FAIL-CLOSED: cannot persist {} before quarantining command inbox ({le})",
                        STATE_DEGRADED_LOCK_FILE
                    );
                    return;
                }
            }
            let q = crate::blind_spots::quarantine_corrupted_state(&command_inbox_path);
            log::error!(
                "cloud_control: CRITICAL command inbox load failed ({e}); quarantined={q:?}; entering FAIL-CLOSED state_degraded mode"
            );
            state_degraded = true;
            DurableCommandInbox {
                path: command_inbox_path,
                max_entries: 256,
                data: CommandInboxDisk::default(),
            }
        }
    };
    let mut in_flight_cmd_ids: HashSet<String> = HashSet::new();
    let mut pending_completions: std::collections::HashMap<String, (CommandAck, i64)> =
        std::collections::HashMap::new();
    let mut deferred_ar_commits = PendingAntiRollbackCommits::default();

    // Finding #3: Fail-closed FleetIdentityState loading (corrupted file MUST NOT degrade to None).
    let fleet_id_path = crate::stage3_hardening::FleetIdentityState::derive_path(replay_ref)
        .unwrap_or_else(|| state_dir.join("cloud_fleet_identity.json"));
    let mut fleet_identity = match crate::stage3_hardening::FleetIdentityState::load_strict(
        &fleet_id_path,
    ) {
        Ok(fi) => Some(fi),
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => None,
        Err(e) => {
            if !is_state_degraded_locked(&state_dir) {
                if let Err(le) = write_state_degraded_lock(
                    &state_dir,
                    "corrupted fleet identity state detected on startup",
                ) {
                    log::error!(
                        "cloud_control: aborting poller FAIL-CLOSED: cannot persist {} before quarantining fleet identity ({le})",
                        STATE_DEGRADED_LOCK_FILE
                    );
                    return;
                }
            }
            let q = crate::blind_spots::quarantine_corrupted_state(&fleet_id_path);
            log::error!(
                "cloud_control: CRITICAL fleet identity state load failed ({e}); quarantined={q:?}; entering FAIL-CLOSED state_degraded mode"
            );
            state_degraded = true;
            None
        }
    };
    if let Some(ref fi) = fleet_identity {
        if fi.node_revoked {
            log::error!(
                "cloud_control: local fleet identity marks this node REVOKED; refusing remote control fail-closed"
            );
            trusted_pub_hex = None;
        } else {
            // SEC-01: Always supersede the static config bootstrap key with the
            // persisted FleetIdentityState active/trusted key on restart.
            let now_init = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            trusted_pub_hex = fi.trusted_public_keys(now_init).into_iter().next();
        }
    }
    let mut digest_deadletter: crate::blind_spots::DurableSpool<
        crate::net_sketch::NetworkTelemetryDigest,
    > = crate::blind_spots::DurableSpool::open(Some(digest_deadletter_path), 256);
    let mut digest_backoff_ticks: u32 = 0;
    let mut digest_consecutive_failures: u32 = 0;
    let mut dropped_digests: u64 = 0;
    let mut pending_posture: Option<PostureUploadPayload> = None;
    let mut posture_backoff_ticks: u32 = 0;
    let mut posture_failures: u32 = 0;
    let mut warned_http_key_refusal = false;
    if state_degraded && !is_state_degraded_locked(&state_dir) {
        if let Err(e) = write_state_degraded_lock(
            &state_dir,
            "corrupted persistent control-plane state quarantined at startup",
        ) {
            log::error!(
                "cloud_control: failed to persist {}: {e}",
                STATE_DEGRADED_LOCK_FILE
            );
        }
    }
    // W8-H19: Retain raw signed envelopes while awaiting apply receipts so we
    // can atomically persist verified active bundles & shuns on commit and
    // re-hydrate them across daemon restarts and SIGHUP reloads.
    let mut pending_bundle_raw: Option<(i64, Vec<u8>)> = None;
    let mut pending_shun_raw: Option<(u64, Vec<u8>)> = None;
    let stream_wake = Arc::new(AtomicBool::new(false));

    if cfg.stream_enabled && !state_degraded {
        let stream_client = client.clone();
        let stream_running = Arc::clone(&running);
        let stream_wake_c = Arc::clone(&stream_wake);
        if let Err(e) = thread::Builder::new()
            .name("warden-cloud-stream".into())
            .spawn(move || {
                let mut backoff = Duration::from_secs(1);
                while stream_running.load(Ordering::Relaxed) {
                    match stream_client.stream_sse_until_closed(
                        "/api/v1/agent/stream",
                        &stream_running,
                        &stream_wake_c,
                    ) {
                        Ok(200) => {
                            backoff = Duration::from_secs(1);
                        }
                        Ok(404 | 405 | 501) => {
                            log::info!(
                                "cloud_stream: server does not expose /api/v1/agent/stream; polling fallback active"
                            );
                            backoff = Duration::from_secs(60);
                        }
                        Ok(code @ (401 | 403)) => {
                            log::warn!("cloud_stream: HTTP {code} from /api/v1/agent/stream");
                            backoff = Duration::from_secs(30);
                        }
                        Ok(code) => {
                            log::debug!("cloud_stream: HTTP {code}; retrying in {}s", backoff.as_secs());
                        }
                        Err(e) => {
                            log::debug!("cloud_stream: disconnected ({e}); retrying in {}s", backoff.as_secs());
                        }
                    }
                    let mut slept = Duration::ZERO;
                    while slept < backoff && stream_running.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(250));
                        slept += Duration::from_millis(250);
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            })
        {
            log::warn!("cloud_control: failed to spawn stream listener thread: {e}");
        }
    }

    while running.load(Ordering::Relaxed) {
        // R44-T3-01: Retry any deferred bundle/shun cache-write receipts before
        // anti-rollback retries and polling so transient disk errors never wedge updates.
        if let Some(rcpt) = deferred_ar_commits.bundle_cache_rcpt.take() {
            process_apply_receipt(
                rcpt,
                &state_dir,
                &mut pending_bundle_raw,
                &mut pending_shun_raw,
                &mut last_etag,
                &mut last_bundle_version,
                &mut last_shun_etag,
                &mut last_shun_version,
                &mut anti_rollback,
                &anti_rollback_path,
                &mut pending_apply,
                &pending_apply_path,
                &mut deferred_ar_commits,
            );
        }
        if let Some(rcpt) = deferred_ar_commits.shun_cache_rcpt.take() {
            process_apply_receipt(
                rcpt,
                &state_dir,
                &mut pending_bundle_raw,
                &mut pending_shun_raw,
                &mut last_etag,
                &mut last_bundle_version,
                &mut last_shun_etag,
                &mut last_shun_version,
                &mut anti_rollback,
                &anti_rollback_path,
                &mut pending_apply,
                &pending_apply_path,
                &mut deferred_ar_commits,
            );
        }
        // W8-M30 / W8-M31: Retry any deferred durable commits before polling or crash-recovery dispatch.
        retry_pending_anti_rollback_commits(
            &mut deferred_ar_commits,
            &mut last_etag,
            &mut last_bundle_version,
            &mut last_shun_etag,
            &mut last_shun_version,
            &mut anti_rollback,
            &anti_rollback_path,
            &mut pending_apply,
            &pending_apply_path,
        );
        retry_pending_command_completions(
            &mut command_inbox,
            &mut in_flight_cmd_ids,
            &mut pending_completions,
        );
        // 0. Drain apply receipts from main.rs FIRST so committed versions/ETags are up to date (P0 #1, P0 #2, V9-H01).
        while let Ok(rcpt) = receipt_rx.try_recv() {
            process_apply_receipt(
                rcpt,
                &state_dir,
                &mut pending_bundle_raw,
                &mut pending_shun_raw,
                &mut last_etag,
                &mut last_bundle_version,
                &mut last_shun_etag,
                &mut last_shun_version,
                &mut anti_rollback,
                &anti_rollback_path,
                &mut pending_apply,
                &pending_apply_path,
                &mut deferred_ar_commits,
            );
        }

        // 1. Drain new command ACKs into the single-file transactional AckJournal & CommandInbox (P0 #8, Finding #4).
        while let Ok(ack) = ack_rx.try_recv() {
            if ack
                .command_id
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
            {
                continue;
            }
            let now_ack = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            record_command_completion_durable(
                &ack,
                now_ack,
                &mut command_inbox,
                &mut in_flight_cmd_ids,
                &mut pending_completions,
            );
            if let Err(e) = ack_journal.enqueue(ack) {
                log::error!("cloud_control: transactional ACK journal enqueue failed: {e}");
            }
        }
        flush_ack_journal(
            &client,
            cfg.node_id.as_deref().unwrap_or(""),
            &mut ack_journal,
            MAX_ACK_RETRIES,
            MAX_DEADLETTER_REPLAY_CYCLES,
        );

        // A revoked identity is fail-closed and terminal: it exposes no trusted
        // verification keys by design. Re-pinning a key from the server or
        // polling the rotation/revocation channel again can only produce a
        // verification that cannot succeed, so gate both on this fact instead
        // of flooding the journal with `no_trusted_verification_key_available`
        // every poll (the follow-on to D1/D2: the old `rotation_rejected:
        // node_is_revoked` flood moved rather than disappeared).
        let node_was_revoked = fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked);

        // 2. Discover/pin Ed25519 policy verification key if not statically pinned.
        // W8-M26: Never re-open a TOFU window when `state_degraded` is active
        // (e.g. after FleetIdentityState corruption/quarantine).
        if !state_degraded && trusted_pub_hex.is_none() && !node_was_revoked {
            if !client.origin.use_tls {
                if !warned_http_key_refusal {
                    log::error!(
                        "cloud_control: refusing to auto-fetch Ed25519 signing key over plaintext HTTP; \
                         configure TLS or set cloud_control.pinned_public_key_hex"
                    );
                    warned_http_key_refusal = true;
                }
            } else {
                match client.request("GET", "/api/v1/policies/public-key", &[], None) {
                    Ok((200, body)) => {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                            if let Some(pk) = v.get("public_key").and_then(|x| x.as_str()) {
                                let clean = pk.trim().to_ascii_lowercase();
                                if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())
                                {
                                    // WRD-07: Persist TOFU-pinned key atomically to FleetIdentityState
                                    // on disk so subsequent daemon restarts never re-open the TOFU window.
                                    if fleet_identity.is_none() {
                                        let enrolled_at = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs() as i64)
                                            .unwrap_or(0);
                                        let fetched_key_id = v
                                            .get("key_id")
                                            .and_then(|x| x.as_str())
                                            .map(str::trim)
                                            .filter(|k| {
                                                !k.is_empty()
                                                    && k.len() <= 128
                                                    && !k.contains('|')
                                                    && !k.contains('\n')
                                                    && !k.contains('\r')
                                            })
                                            .map(str::to_string)
                                            .unwrap_or_else(|| "initial".to_string());
                                        let pinned = crate::stage3_hardening::FleetIdentityState {
                                            node_id: cfg.node_id.clone().unwrap_or_default(),
                                            tenant_id: cfg.tenant_id.clone().unwrap_or_default(),
                                            scope_id: cfg.scope_id.clone(),
                                            enrolled_at_unix: enrolled_at,
                                            active_key_id: fetched_key_id,
                                            active_pub_hex: clean.clone(),
                                            previous_key_id: None,
                                            previous_pub_hex: None,
                                            grace_until_unix: 0,
                                            revoked_key_ids: std::collections::BTreeSet::new(),
                                            revoked_pub_keys_hex: std::collections::BTreeSet::new(),
                                            node_revoked: false,
                                        };
                                        match pinned.save(&fleet_id_path) {
                                            Ok(()) => {
                                                fleet_identity = Some(pinned);
                                                trusted_pub_hex = Some(clean);
                                                log::info!(
                                                    "cloud_control: pinned WardenCloud Ed25519 signing key"
                                                );
                                            }
                                            Err(e) => {
                                                log::error!(
                                                    "cloud_control: failed to persist TOFU key to {} ({e}); refusing in-memory trust",
                                                    fleet_id_path.display()
                                                );
                                            }
                                        }
                                    } else {
                                        trusted_pub_hex = Some(clean);
                                        log::info!(
                                            "cloud_control: pinned WardenCloud Ed25519 signing key"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Ok((code, _)) => {
                        log::debug!("cloud_control: public-key fetch returned HTTP {code}");
                    }
                    Err(e) => {
                        log::debug!("cloud_control: public-key fetch failed: {e}");
                    }
                }
            }
        }

        // P0 #5: If persistent security state was corrupted on startup, refuse new remote
        // policies, shun deltas, and commands fail-closed until operator intervention.
        if !state_degraded {
            let now_tick = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            // 2b. Finding #3: Live Ed25519-verified Key Rotation & Revocation polling.
            // A revoked node stops polling (see `should_poll_fleet_security`).
            if should_poll_fleet_security(&fleet_identity, &trusted_pub_hex, now_tick) {
                match client.request("GET", "/api/v1/agent/fleet-security", &[], None) {
                    Ok((200, body)) => match serde_json::from_slice::<FleetSecurityUpdate>(&body) {
                        Ok(sec_upd) => match apply_signed_fleet_security_update(
                            &mut fleet_identity,
                            &fleet_id_path,
                            &mut trusted_pub_hex,
                            cfg.node_id.as_deref(),
                            cfg.tenant_id.as_deref(),
                            cfg.scope_id.as_deref(),
                            now_tick,
                            &sec_upd,
                        ) {
                            Ok(true) => {
                                log::warn!(
                                    "cloud_control: applied & persisted signed fleet-security update (node_revoked={})",
                                    fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked)
                                );
                            }
                            Ok(false) => {}
                            Err(e) => {
                                log::error!(
                                    "cloud_control: REJECTED fleet-security rotation/revocation update: {e}"
                                );
                            }
                        },
                        Err(e) => {
                            log::warn!("cloud_control: malformed fleet-security JSON: {e}");
                        }
                    },
                    Ok((204 | 304 | 404, _)) => {}
                    Ok((code, _)) => {
                        log::debug!("cloud_control: fleet-security poll returned HTTP {code}");
                    }
                    Err(e) => {
                        log::debug!("cloud_control: fleet-security poll error: {e}");
                    }
                }
            }

            let node_revoked = fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked);

            // 2c. Finding #4: Crash-recovery re-dispatch for unexpired RECEIVED/EXECUTING commands.
            if cfg.allow_remote_commands && !node_revoked {
                match command_inbox.expire_stale_pending(now_tick) {
                    Ok(stale_acks) => {
                        for stale_ack in stale_acks {
                            in_flight_cmd_ids.remove(&stale_ack.command_id);
                            let _ = ack_journal.enqueue(stale_ack);
                        }
                    }
                    Err(e) => {
                        log::error!(
                            "cloud_control: command inbox stale expiration commit failed: {e}"
                        );
                    }
                }
                for rec_cmd in command_inbox.recoverable_commands(now_tick) {
                    if in_flight_cmd_ids.contains(&rec_cmd.id) {
                        continue;
                    }
                    // WARDEN-V6-12: Never crash-recover a command that was not durably
                    // committed to the fail-closed replay ledger.
                    if !seen_cmd_set.contains(&rec_cmd.id) {
                        log::error!(
                            "cloud_control: refusing crash-recovery dispatch for command {} absent from replay ledger",
                            rec_cmd.id
                        );
                        continue;
                    }
                    let rec_id = rec_cmd.id.clone();
                    match updates_tx.try_send(ControlPlaneUpdate::Command(rec_cmd)) {
                        Ok(()) => {
                            if let Err(e) = command_inbox.mark_executing(&rec_id, now_tick) {
                                log::error!(
                                    "cloud_control: failed to mark recovered command {rec_id} EXECUTING: {e}"
                                );
                            }
                            in_flight_cmd_ids.insert(rec_id.clone());
                            log::info!(
                                "cloud_control: crash-recovered & re-dispatched pending command {rec_id}"
                            );
                        }
                        Err(mpsc::TrySendError::Full(_)) => break,
                        Err(mpsc::TrySendError::Disconnected(_)) => return,
                    }
                }
            }

            // 3. Pull & Ed25519-verify signed policy/IoC/exception bundle (P0 #1: PENDING until receipt).
            if cfg.apply_signed_bundles
                && !node_revoked
                && pending_apply.pending_bundle_version.is_none()
            {
                let verify_keys =
                    trusted_verification_keys(&fleet_identity, &trusted_pub_hex, now_tick);
                if !verify_keys.is_empty() {
                    let mut hdrs = Vec::new();
                    if let Some(ref etag) = last_etag {
                        hdrs.push(("If-None-Match", etag.as_str()));
                    }
                    match client.request("GET", "/api/v1/agent/bundle", &hdrs, None) {
                        Ok((200, body)) => {
                            match verify_and_parse_bundle_scoped_with_keys_with_policy(
                                &verify_keys,
                                cfg.tenant_id.as_deref(),
                                cfg.scope_id.as_deref(),
                                last_bundle_version,
                                &body,
                                cfg.require_sig_v2,
                            ) {
                                Ok(vb) => {
                                    let next_etag = format!("\"{}\"", vb.sha256_hex);
                                    let next_ver = vb.version;
                                    // Persist PENDING state BEFORE handoff; do NOT advance high-water version yet!
                                    let mut next_pending = pending_apply.clone();
                                    next_pending.pending_bundle_version = Some(next_ver);
                                    next_pending.pending_bundle_etag = Some(next_etag);
                                    if let Err(e) = persist_pending_apply_state(
                                        &pending_apply_path,
                                        &next_pending,
                                    ) {
                                        log::error!("cloud_control: failed to persist pending bundle v{next_ver}: {e}; deferring");
                                    } else {
                                        match updates_tx.try_send(ControlPlaneUpdate::Bundle(vb)) {
                                            Ok(()) => {
                                                pending_apply = next_pending;
                                                pending_bundle_raw = Some((next_ver, body));
                                            }
                                            Err(mpsc::TrySendError::Full(_)) => {
                                                let _ = persist_pending_apply_state(
                                                    &pending_apply_path,
                                                    &pending_apply,
                                                );
                                                log::warn!("cloud_control: update channel full; bundle v{next_ver} retry next tick");
                                            }
                                            Err(mpsc::TrySendError::Disconnected(_)) => return,
                                        }
                                    }
                                }
                                Err(e) => {
                                    log::error!(
                                        "cloud_control: REJECTED untrusted policy bundle: {e}"
                                    );
                                }
                            }
                        }
                        Ok((204 | 304, _)) => {}
                        Ok((code, _)) => {
                            log::warn!("cloud_control: bundle fetch returned HTTP {code}");
                        }
                        Err(e) => {
                            log::debug!("cloud_control: bundle fetch error: {e}");
                        }
                    }
                }
            }

            // 4. Poll & Ed25519-verify allowlisted remote commands
            // (P0 #6, P0 #7, Finding #4: DurableCommandInbox RECEIVED -> Replay Ledger -> EXECUTING).
            if cfg.allow_remote_commands && !node_revoked {
                let verify_keys =
                    trusted_verification_keys(&fleet_identity, &trusted_pub_hex, now_tick);
                if !verify_keys.is_empty() {
                    match client.request("GET", "/api/v1/agent/commands", &[], None) {
                        Ok((200, body)) => {
                            let now_unix = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            match verify_and_parse_commands_with_keys(
                                &verify_keys,
                                cfg.node_id.as_deref(),
                                cfg.tenant_id.as_deref(),
                                now_unix,
                                &body,
                                cfg.require_sig_v2,
                            ) {
                                Ok(cmds) => {
                                    // R25-T3-04: Batch replay-ledger persistence once per poll
                                    // batch (after recording all accepted commands in the durable
                                    // inbox and before dispatching any of them), preserving P0 #6 /
                                    // Finding #4 crash-safety while eliminating O(N^2) disk rewrites.
                                    prune_expired_replay_entries(
                                        &mut seen_cmd_queue,
                                        &mut seen_cmd_set,
                                        now_unix,
                                    );
                                    let mut cand_q = seen_cmd_queue.clone();
                                    let mut batch_seen = std::collections::HashSet::new();
                                    let mut accepted = Vec::new();
                                    for cmd in cmds {
                                        if seen_cmd_set.contains(&cmd.id)
                                            || !batch_seen.insert(cmd.id.clone())
                                        {
                                            log::debug!(
                                                "cloud_control: skipping replayed command_id {}",
                                                cmd.id
                                            );
                                            continue;
                                        }
                                        if cand_q.len() >= MAX_SEEN_COMMANDS {
                                            log::error!(
                                                "cloud_control: replay ledger at capacity ({MAX_SEEN_COMMANDS}) with all entries unexpired; refusing command {} fail-closed (P0 #7)",
                                                cmd.id
                                            );
                                            break;
                                        }
                                        // Finding #4: Persist command durably in RECEIVED state FIRST so a crash
                                        // after Replay Ledger commit never loses the command.
                                        if let Err(e) =
                                            command_inbox.record_received(cmd.clone(), now_unix)
                                        {
                                            log::error!(
                                                "cloud_control: CRITICAL failed to persist command {} in DurableCommandInbox: {e}; command REFUSED fail-closed",
                                                cmd.id
                                            );
                                            break;
                                        }
                                        cand_q.push_back((cmd.id.clone(), cmd.expires_at_unix));
                                        accepted.push(cmd);
                                    }
                                    if !accepted.is_empty() {
                                        // P0 #6: Persist replay ledger durably ONCE for the entire
                                        // accepted batch BEFORE sending any command for execution.
                                        if let Err(e) = persist_replay_ledger_strict(
                                            &effective_replay_path,
                                            &cand_q,
                                        ) {
                                            log::error!(
                                                "cloud_control: CRITICAL failed to persist replay ledger BEFORE executing {} command(s): {e}; rolling back DurableCommandInbox fail-closed",
                                                accepted.len()
                                            );
                                            for cmd in &accepted {
                                                if let Err(rb_err) =
                                                    command_inbox.rollback_received(&cmd.id)
                                                {
                                                    log::error!(
                                                        "cloud_control: failed to roll back command {} from DurableCommandInbox: {rb_err}",
                                                        cmd.id
                                                    );
                                                }
                                            }
                                            accepted.clear();
                                        } else {
                                            for cmd in &accepted {
                                                seen_cmd_set.insert(cmd.id.clone());
                                            }
                                            seen_cmd_queue = cand_q;
                                        }
                                    }
                                    for cmd in accepted {
                                        let cmd_id = cmd.id.clone();
                                        match updates_tx.try_send(ControlPlaneUpdate::Command(cmd))
                                        {
                                            Ok(()) => {
                                                if let Err(e) =
                                                    command_inbox.mark_executing(&cmd_id, now_unix)
                                                {
                                                    log::error!(
                                                        "cloud_control: failed to mark command {cmd_id} EXECUTING: {e}"
                                                    );
                                                }
                                                in_flight_cmd_ids.insert(cmd_id);
                                            }
                                            Err(mpsc::TrySendError::Full(_)) => {
                                                // Command remains durably persisted in CommandInbox as RECEIVED and
                                                // will be dispatched automatically on the next tick or after restart.
                                                log::warn!(
                                                    "cloud_control: updates queue full; command {cmd_id} retained durably in RECEIVED inbox state for retry"
                                                );
                                                break;
                                            }
                                            Err(mpsc::TrySendError::Disconnected(_)) => return,
                                        }
                                    }
                                }
                                Err(e) => {
                                    log::error!(
                                        "cloud_control: command poll verification error: {e}"
                                    )
                                }
                            }
                        }
                        Ok((code, _)) => {
                            log::warn!("cloud_control: command poll returned HTTP {code}");
                        }
                        Err(e) => {
                            log::debug!("cloud_control: command poll error: {e}");
                        }
                    }
                }
            }
        }

        // 5. Buffer and push bounded NetworkTelemetryDigest snapshots with crash-safe peek/commit.
        while let Ok(digest) = digest_rx.try_recv() {
            match pending_digests.try_push_back(digest) {
                Ok(Some(_)) => {
                    dropped_digests = dropped_digests.saturating_add(1);
                    log::warn!(
                        "cloud_control: net-telemetry retry queue full ({MAX_PENDING_DIGESTS}); total dropped={dropped_digests}"
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    log::warn!("cloud_control: digest spool push failed: {e}");
                }
            }
        }
        // P1 #9: Separate permanent 4xx poison digests (dead-lettered without blocking
        // subsequent healthy digests) from transient 429/5xx/network failures (backoff).
        if digest_backoff_ticks > 0 {
            digest_backoff_ticks -= 1;
        } else {
            let mut dig_budget = pending_digests.len();
            while dig_budget > 0 {
                dig_budget -= 1;
                let Some(digest) = pending_digests.peek_front().cloned() else {
                    break;
                };
                match serde_json::to_vec(&digest) {
                    Ok(json_bytes) => {
                        let dig_idem =
                            crate::stage3_hardening::compute_idempotency_key("digest", &json_bytes);
                        let dig_hdr = [("X-Idempotency-Key", dig_idem.as_str())];
                        match client.request(
                            "POST",
                            "/api/v1/agent/net-telemetry",
                            &dig_hdr,
                            Some(&json_bytes),
                        ) {
                            Ok((code, _)) if (200..300).contains(&code) => {
                                digest_consecutive_failures = 0;
                                if let Err(e) = pending_digests.try_commit_front() {
                                    log::warn!("cloud_control: digest commit_front failed: {e}");
                                    break;
                                }
                            }
                            Ok((code, _)) if is_permanent_http_error(code) => {
                                // Finding #1: ONLY remove from pending_digests after dead-letter
                                // persistence durably succeeds; otherwise keep in primary queue.
                                match archive_poison_digest(
                                    &mut pending_digests,
                                    &mut digest_deadletter,
                                    digest,
                                ) {
                                    Ok(()) => {
                                        log::error!(
                                            "cloud_control: poison net-telemetry digest rejected with permanent HTTP {code}; moved to dead-letter (dead_letter_len={}); continuing queue",
                                            digest_deadletter.len()
                                        );
                                    }
                                    Err(e) => {
                                        log::error!(
                                            "cloud_control: FAILED to archive poison net-telemetry digest (HTTP {code}) to dead-letter: {e}; keeping digest in primary queue to prevent data loss"
                                        );
                                        break;
                                    }
                                }
                            }
                            Ok((code, _)) => {
                                digest_consecutive_failures =
                                    digest_consecutive_failures.saturating_add(1);
                                digest_backoff_ticks = compute_backoff_ticks(
                                    digest_consecutive_failures,
                                    pending_digests.len() as u64,
                                );
                                log::warn!(
                                    "cloud_control: net-telemetry push transient HTTP {code}; backing off {digest_backoff_ticks} tick(s) (queued={}, dropped_total={dropped_digests})",
                                    pending_digests.len()
                                );
                                break;
                            }
                            Err(e) => {
                                digest_consecutive_failures =
                                    digest_consecutive_failures.saturating_add(1);
                                digest_backoff_ticks = compute_backoff_ticks(
                                    digest_consecutive_failures,
                                    pending_digests.len() as u64,
                                );
                                log::warn!(
                                    "cloud_control: net-telemetry push failed ({e}); backing off {digest_backoff_ticks} tick(s) (queued={}, dropped_total={dropped_digests})",
                                    pending_digests.len()
                                );
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = pending_digests.try_commit_front();
                    }
                }
            }
        }

        // 5b. Upload latest Phase 2 OS/Delta Inventory + CIS Posture report.
        flush_posture_queue(
            &client,
            &posture_rx,
            &mut pending_posture,
            &mut posture_backoff_ticks,
            &mut posture_failures,
            &posture_resync_requested,
        );

        // 6. Poll Ed25519-verified Ephemeral Shun Deltas (P0 #2: PENDING until Applied receipt!).
        // W8-M33: Gate ShunDelta ingestion on explicit bundle/shun opt-in.
        let node_revoked_for_shun = fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked);
        if (cfg.apply_signed_bundles || cfg.apply_signed_shuns)
            && !state_degraded
            && !node_revoked_for_shun
            && pending_apply.pending_shun_version.is_none()
        {
            let now_shun_tick = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let verify_keys =
                trusted_verification_keys(&fleet_identity, &trusted_pub_hex, now_shun_tick);
            if !verify_keys.is_empty() {
                let mut hdrs = Vec::new();
                if let Some(ref etag) = last_shun_etag {
                    hdrs.push(("If-None-Match", etag.as_str()));
                }
                match client.request("GET", "/api/v1/agent/shun-deltas", &hdrs, None) {
                    Ok((200, body)) => {
                        match verify_and_parse_shun_delta_scoped_with_keys_with_policy(
                            &verify_keys,
                            cfg.tenant_id.as_deref(),
                            last_shun_version,
                            &body,
                            cfg.require_sig_v2,
                        ) {
                            Ok(delta) => {
                                let next_etag = format!("\"shun-v{}\"", delta.version);
                                let next_ver = delta.version;
                                let mut next_pending = pending_apply.clone();
                                next_pending.pending_shun_version = Some(next_ver);
                                next_pending.pending_shun_etag = Some(next_etag);
                                if let Err(e) =
                                    persist_pending_apply_state(&pending_apply_path, &next_pending)
                                {
                                    log::error!("cloud_control: failed to persist pending shun-delta v{next_ver}: {e}; deferring");
                                } else {
                                    match updates_tx.try_send(ControlPlaneUpdate::ShunDelta(delta))
                                    {
                                        Ok(()) => {
                                            pending_apply = next_pending;
                                            pending_shun_raw = Some((next_ver, body));
                                        }
                                        Err(mpsc::TrySendError::Full(_)) => {
                                            let _ = persist_pending_apply_state(
                                                &pending_apply_path,
                                                &pending_apply,
                                            );
                                            log::warn!(
                                            "cloud_control: updates queue full; deferring shun-delta v{next_ver} (ETag unchanged)"
                                        );
                                        }
                                        Err(mpsc::TrySendError::Disconnected(_)) => return,
                                    }
                                }
                            }
                            Err(e) => {
                                log::error!("cloud_control: REJECTED untrusted shun-delta: {e}");
                            }
                        }
                    }
                    Ok((204 | 304 | 404, _)) => {}
                    Ok((code, _)) => {
                        log::debug!("cloud_control: shun-delta poll returned HTTP {code}");
                    }
                    Err(e) => {
                        log::debug!("cloud_control: shun-delta poll error: {e}");
                    }
                }
            }
        }

        // Sleep in small slices so ACKs, apply receipts, real-time stream wakeups,
        // and shutdown are processed immediately.
        let mut waited = Duration::ZERO;
        while waited < poll_interval && running.load(Ordering::Relaxed) {
            while let Ok(rcpt) = receipt_rx.try_recv() {
                process_apply_receipt(
                    rcpt,
                    &state_dir,
                    &mut pending_bundle_raw,
                    &mut pending_shun_raw,
                    &mut last_etag,
                    &mut last_bundle_version,
                    &mut last_shun_etag,
                    &mut last_shun_version,
                    &mut anti_rollback,
                    &anti_rollback_path,
                    &mut pending_apply,
                    &pending_apply_path,
                    &mut deferred_ar_commits,
                );
            }
            if stream_wake.swap(false, Ordering::AcqRel) {
                break;
            }
            if let Ok(p) = posture_rx.try_recv() {
                pending_posture = Some(p);
                posture_backoff_ticks = 0;
                flush_posture_queue(
                    &client,
                    &posture_rx,
                    &mut pending_posture,
                    &mut posture_backoff_ticks,
                    &mut posture_failures,
                    &posture_resync_requested,
                );
            }
            match ack_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(ack) => {
                    if ack
                        .command_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        let now_ack = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        record_command_completion_durable(
                            &ack,
                            now_ack,
                            &mut command_inbox,
                            &mut in_flight_cmd_ids,
                            &mut pending_completions,
                        );
                        if let Err(e) = ack_journal.enqueue(ack) {
                            log::error!("cloud_control: ACK journal enqueue failed: {e}");
                        }
                        flush_ack_journal(
                            &client,
                            cfg.node_id.as_deref().unwrap_or(""),
                            &mut ack_journal,
                            MAX_ACK_RETRIES,
                            MAX_DEADLETTER_REPLAY_CYCLES,
                        );
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    // W8-L23: Break cleanly out of the poller when the main loop
                    // drops the ACK channel sender during shutdown.
                    running.store(false, Ordering::Relaxed);
                    break;
                }
            }
            if stream_wake.swap(false, Ordering::AcqRel) {
                break;
            }
            if let Ok(p) = posture_rx.try_recv() {
                pending_posture = Some(p);
                posture_backoff_ticks = 0;
                flush_posture_queue(
                    &client,
                    &posture_rx,
                    &mut pending_posture,
                    &mut posture_backoff_ticks,
                    &mut posture_failures,
                    &posture_resync_requested,
                );
            }
            waited += Duration::from_millis(50);
        }
    }

    // W8-M32: Final shutdown drain — persist any remaining apply receipts and
    // command ACKs before exiting so state files are never truncated mid-write.
    while let Ok(rcpt) = receipt_rx.try_recv() {
        process_apply_receipt(
            rcpt,
            &state_dir,
            &mut pending_bundle_raw,
            &mut pending_shun_raw,
            &mut last_etag,
            &mut last_bundle_version,
            &mut last_shun_etag,
            &mut last_shun_version,
            &mut anti_rollback,
            &anti_rollback_path,
            &mut pending_apply,
            &pending_apply_path,
            &mut deferred_ar_commits,
        );
    }
    while let Ok(ack) = ack_rx.try_recv() {
        if ack
            .command_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            let now_ack = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let _ = command_inbox.mark_completed(&ack, now_ack);
            in_flight_cmd_ids.remove(&ack.command_id);
            let _ = ack_journal.enqueue(ack);
        }
    }
    log::info!("cloud_control: poller thread stopped cleanly");
}

/// Persistent anti-rollback high-water marks stored on disk across restarts (WZ-06, P0 #5).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AntiRollbackState {
    #[serde(default)]
    pub last_bundle_version: Option<i64>,
    #[serde(default)]
    pub last_shun_version: Option<u64>,
}

/// Strict fail-closed loader for `AntiRollbackState` (P0 #5).
fn load_anti_rollback_state_strict(
    path: &std::path::Path,
) -> Result<AntiRollbackState, crate::blind_spots::StateLoadError> {
    match crate::blind_spots::read_state_file_strict(
        path,
        crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
    ) {
        Ok(bytes) => {
            if bytes.is_empty() {
                return Err(crate::blind_spots::StateLoadError::CorruptedFormat(
                    "zero-byte anti-rollback state file".to_string(),
                ));
            }
            serde_json::from_slice(&bytes).map_err(|e| {
                crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                    "invalid anti-rollback JSON: {e}"
                ))
            })
        }
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => {
            Ok(AntiRollbackState::default())
        }
        Err(e) => Err(e),
    }
}

#[allow(dead_code)]
fn load_anti_rollback_state(path: Option<&std::path::Path>) -> AntiRollbackState {
    path.and_then(|p| load_anti_rollback_state_strict(p).ok())
        .unwrap_or_default()
}

fn persist_anti_rollback_state_strict(
    path: &std::path::Path,
    state: &AntiRollbackState,
) -> Result<(), crate::blind_spots::SpoolError> {
    if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        crate::secure_fs::ensure_secure_parent_dir(path, crate::secure_fs::TrustPolicy::spool())
            .map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(io::Error::other(format!(
                        "{e:#}"
                    ))),
                )
            })?;
    }
    let bytes = serde_json::to_vec(state)
        .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
    crate::blind_spots::atomic_write_0600_nofollow_strict(path, &bytes)
        .map_err(crate::blind_spots::SpoolError::Persistence)
}

#[allow(dead_code)]
fn persist_anti_rollback_state(path: Option<&std::path::Path>, state: &AntiRollbackState) {
    if let Some(p) = path {
        if let Err(e) = persist_anti_rollback_state_strict(p, state) {
            log::warn!(
                "cloud_control: failed to persist anti-rollback state to {}: {e}",
                p.display()
            );
        }
    }
}

fn load_pending_apply_state(path: &std::path::Path) -> PendingApplyState {
    crate::blind_spots::read_state_file_strict(
        path,
        crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
    )
    .ok()
    .and_then(|b| serde_json::from_slice(&b).ok())
    .unwrap_or_default()
}

fn persist_pending_apply_state(
    path: &std::path::Path,
    state: &PendingApplyState,
) -> Result<(), crate::blind_spots::SpoolError> {
    if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        crate::secure_fs::ensure_secure_parent_dir(path, crate::secure_fs::TrustPolicy::spool())
            .map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(io::Error::other(format!(
                        "{e:#}"
                    ))),
                )
            })?;
    }
    let bytes = serde_json::to_vec(state)
        .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
    crate::blind_spots::atomic_write_0600_nofollow_strict(path, &bytes)
        .map_err(crate::blind_spots::SpoolError::Persistence)
}

/// Returns true for permanent HTTP client errors that should NOT be retried (P0 #8, P1 #9).
fn is_permanent_http_error(code: u16) -> bool {
    matches!(code, 400 | 401 | 403 | 404 | 405 | 410 | 422)
}

/// Exponential backoff with deterministic bounded jitter (1..=16 ticks) for 429/5xx failures (P1 #9).
fn compute_backoff_ticks(consecutive_failures: u32, jitter_seed: u64) -> u32 {
    let exp = 1u32 << consecutive_failures.saturating_sub(1).min(3); // 1, 2, 4, 8
    let jitter = (jitter_seed % 3) as u32;
    (exp + jitter).min(16)
}

fn flush_posture_queue(
    client: &ControlHttpClient,
    posture_rx: &Receiver<PostureUploadPayload>,
    pending_posture: &mut Option<PostureUploadPayload>,
    backoff_ticks: &mut u32,
    failures: &mut u32,
    resync_requested: &Arc<AtomicBool>,
) {
    while let Ok(p) = posture_rx.try_recv() {
        *pending_posture = Some(p);
        *backoff_ticks = 0;
    }
    if *backoff_ticks > 0 {
        *backoff_ticks -= 1;
        return;
    }
    let Some(ref p) = pending_posture else {
        return;
    };
    let Ok(json_bytes) = serde_json::to_vec(p) else {
        *pending_posture = None;
        return;
    };
    let idem = crate::stage3_hardening::compute_idempotency_key("posture", &json_bytes);
    let hdr = [("X-Idempotency-Key", idem.as_str())];
    match client.request("POST", "/api/v1/agent/posture", &hdr, Some(&json_bytes)) {
        Ok((code, resp_body)) if (200..300).contains(&code) => {
            *failures = 0;
            if serde_json::from_slice::<serde_json::Value>(&resp_body)
                .ok()
                .and_then(|v| v.get("resync_required").and_then(|b| b.as_bool()))
                == Some(true)
            {
                resync_requested.store(true, Ordering::Release);
            }
            *pending_posture = None;
        }
        Ok((code, _)) if is_permanent_http_error(code) => {
            log::warn!(
                "cloud_control: posture report rejected with permanent HTTP {code}; dropping stale report"
            );
            *pending_posture = None;
            *failures = 0;
        }
        Ok((code, _)) => {
            *failures = failures.saturating_add(1);
            *backoff_ticks = compute_backoff_ticks(*failures, json_bytes.len() as u64);
            log::warn!(
                "cloud_control: posture push HTTP {code}; backing off {} tick(s)",
                *backoff_ticks
            );
        }
        Err(e) => {
            *failures = failures.saturating_add(1);
            *backoff_ticks = compute_backoff_ticks(*failures, json_bytes.len() as u64);
            log::warn!(
                "cloud_control: posture push failed ({e}); backing off {} tick(s)",
                *backoff_ticks
            );
        }
    }
}

/// Transactional ACK delivery loop operating on the single-file [`AckJournal`] (P0 #8).
fn flush_ack_journal(
    client: &ControlHttpClient,
    node_id: &str,
    journal: &mut AckJournal,
    max_retries: u32,
    max_replay_cycles: u32,
) {
    let mut uplink_healthy = false;
    let mut attempts = journal.active_len();
    while attempts > 0 {
        attempts -= 1;
        let Some(tracked) = journal.peek_active().cloned() else {
            break;
        };
        let path = format!("/api/v1/agent/commands/{}/ack", tracked.ack.command_id);
        let body = serde_json::json!({
            "succeeded": tracked.ack.succeeded,
            "summary": tracked.ack.summary,
        })
        .to_string();
        let idem_key = compute_ack_idempotency_key(
            node_id,
            &tracked.ack.command_id,
            tracked.ack.succeeded,
            tracked.attempt_epoch,
        );
        let idem_hdr = [("X-Idempotency-Key", idem_key.as_str())];
        match client.request("POST", &path, &idem_hdr, Some(body.as_bytes())) {
            Ok((code, _)) if (200..300).contains(&code) => {
                if let Err(e) = journal.commit_delivered() {
                    log::error!("cloud_control: ACK commit_delivered failed: {e}");
                    break;
                }
                uplink_healthy = true;
            }
            Ok((code, _)) if is_permanent_http_error(code) => {
                log::error!(
                    "cloud_control: command ack {} rejected with permanent HTTP {code}; moving atomically to dead-letter",
                    tracked.ack.command_id
                );
                if let Err(e) = journal.move_front_to_deadletter() {
                    log::error!("cloud_control: ACK move_front_to_deadletter failed: {e}");
                    break;
                }
            }
            Ok((code, _)) => {
                if tracked.tries + 1 < max_retries {
                    log::warn!(
                        "cloud_control: command ack {} transient HTTP {code} (attempt {}/{}); rotated",
                        tracked.ack.command_id,
                        tracked.tries + 1,
                        max_retries
                    );
                    if let Err(e) = journal.rotate_retry() {
                        log::error!("cloud_control: ACK rotate_retry failed: {e}");
                        break;
                    }
                } else {
                    log::error!(
                        "cloud_control: command ack {} exhausted {max_retries} retries (HTTP {code}); moving atomically to dead-letter",
                        tracked.ack.command_id
                    );
                    if let Err(e) = journal.move_front_to_deadletter() {
                        log::error!("cloud_control: ACK move_front_to_deadletter failed: {e}");
                        break;
                    }
                }
            }
            Err(e) => {
                if tracked.tries + 1 < max_retries {
                    log::warn!(
                        "cloud_control: command ack {} network error ({e}); rotated (attempt {}/{})",
                        tracked.ack.command_id,
                        tracked.tries + 1,
                        max_retries
                    );
                    let _ = journal.rotate_retry();
                } else {
                    log::error!(
                        "cloud_control: command ack {} exhausted {max_retries} retries: {e}; moving atomically to dead-letter",
                        tracked.ack.command_id
                    );
                    let _ = journal.move_front_to_deadletter();
                }
                break;
            }
        }
    }
    if uplink_healthy && journal.dead_letter_len() > 0 {
        match journal.promote_deadletter_bounded(8, max_replay_cycles) {
            Ok(promoted) if promoted > 0 => {
                log::info!(
                    "cloud_control: uplink recovered; atomically promoted {promoted} dead-letter ACK(s) back to active outbox"
                );
            }
            Ok(_) => {}
            Err(e) => {
                log::error!("cloud_control: dead-letter promotion failed: {e}");
            }
        }
    }
}

/// Prune ONLY replay ledger entries whose `expires_at_unix + MAX_CLOCK_SKEW_SECS < now_unix` (P0 #7).
fn prune_expired_replay_entries(
    queue: &mut VecDeque<(String, i64)>,
    set: &mut HashSet<String>,
    now_unix: i64,
) {
    let mut kept = VecDeque::with_capacity(queue.len());
    while let Some((id, exp_unix)) = queue.pop_front() {
        if exp_unix > 0 && exp_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < now_unix {
            set.remove(&id);
        } else {
            kept.push_back((id, exp_unix));
        }
    }
    *queue = kept;
}

/// R20-T2-02: Validate IP or CIDR remote command arguments fail-closed.
fn is_valid_ip_or_cidr_arg(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if let Some((ip_part, pfx_part)) = s.split_once('/') {
        let Ok(ip) = ip_part.parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(pfx) = pfx_part.parse::<u8>() else {
            return false;
        };
        match ip {
            std::net::IpAddr::V4(_) => pfx <= 32,
            std::net::IpAddr::V6(_) => pfx <= 128,
        }
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}

/// R20-T2-02: Reject traversal segments, control bytes, and oversized cgroup paths.
fn is_safe_cgroup_arg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !s.split('/').any(|seg| seg == "..")
}

/// Strict fail-closed replay ledger loader (P0 #5, P0 #7).
#[allow(clippy::type_complexity)]
fn load_replay_ledger_strict(
    path: &std::path::Path,
    cap: usize,
) -> Result<(VecDeque<(String, i64)>, HashSet<String>), crate::blind_spots::StateLoadError> {
    let mut q = VecDeque::with_capacity(cap.min(1024));
    let mut set = HashSet::with_capacity(cap.min(1024));
    match crate::blind_spots::read_state_file_strict(
        path,
        crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
    ) {
        Ok(bytes) => {
            let raw = std::str::from_utf8(&bytes)
                .map_err(|_| crate::blind_spots::StateLoadError::InvalidUtf8)?;
            // R18-T2-05: Hoist `now_unix` once outside the line loop.
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            for (lineno, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (id, exp_ts) = match trimmed.split_once('\t') {
                    Some((i, t)) => {
                        let parsed = t.trim().parse::<i64>().map_err(|_| {
                            crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                                "replay ledger line {} invalid timestamp",
                                lineno + 1
                            ))
                        })?;
                        (i.trim(), parsed)
                    }
                    None => (trimmed, 0),
                };
                if id.is_empty()
                    || id
                        .bytes()
                        .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
                {
                    return Err(crate::blind_spots::StateLoadError::CorruptedFormat(
                        format!("replay ledger line {} invalid command id", lineno + 1),
                    ));
                }
                if set.contains(id) {
                    continue;
                }
                if q.len() >= cap {
                    q.retain(|(cid, ts): &(String, i64)| {
                        // R17-T2-01: Match `prune_expired_replay_entries` by retaining
                        // entries within `MAX_CLOCK_SKEW_SECS` across restarts.
                        let keep = *ts <= 0 || ts.saturating_add(MAX_CLOCK_SKEW_SECS) >= now_unix;
                        if !keep {
                            set.remove(cid);
                        }
                        keep
                    });
                    if q.len() >= cap {
                        return Err(crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                            "replay ledger at capacity ({cap}) with all entries unexpired at line {}; failing closed",
                            lineno + 1
                        )));
                    }
                }
                set.insert(id.to_string());
                q.push_back((id.to_string(), exp_ts));
            }
            Ok((q, set))
        }
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => Ok((q, set)),
        Err(e) => Err(e),
    }
}

#[allow(dead_code)]
fn load_replay_ledger(
    path: Option<&std::path::Path>,
    cap: usize,
) -> (VecDeque<(String, i64)>, HashSet<String>) {
    path.and_then(|p| load_replay_ledger_strict(p, cap).ok())
        .unwrap_or_default()
}

fn persist_replay_ledger_strict(
    path: &std::path::Path,
    queue: &VecDeque<(String, i64)>,
) -> Result<(), crate::blind_spots::SpoolError> {
    if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        crate::secure_fs::ensure_secure_parent_dir(path, crate::secure_fs::TrustPolicy::spool())
            .map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(io::Error::other(format!(
                        "{e:#}"
                    ))),
                )
            })?;
    }
    let mut buf = String::new();
    for (id, exp_ts) in queue {
        buf.push_str(id);
        buf.push('\t');
        buf.push_str(&exp_ts.to_string());
        buf.push('\n');
    }
    crate::blind_spots::atomic_write_0600_nofollow_strict(path, buf.as_bytes())
        .map_err(crate::blind_spots::SpoolError::Persistence)
}

#[allow(dead_code)]
fn persist_replay_ledger(path: Option<&std::path::Path>, queue: &VecDeque<(String, i64)>) {
    if let Some(p) = path {
        if let Err(e) = persist_replay_ledger_strict(p, queue) {
            log::warn!(
                "cloud_control: failed to persist replay ledger to {}: {e}",
                p.display()
            );
        }
    }
}

#[allow(dead_code)]
fn verify_and_parse_bundle(pub_hex: &str, body: &[u8]) -> anyhow::Result<VerifiedBundle> {
    verify_and_parse_bundle_scoped(pub_hex, None, None, None, body)
}

fn verify_and_parse_bundle_scoped(
    pub_hex: &str,
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    last_applied_version: Option<i64>,
    body: &[u8],
) -> anyhow::Result<VerifiedBundle> {
    verify_and_parse_bundle_scoped_with_keys(
        &[pub_hex.to_string()],
        expected_tenant_id,
        expected_scope_id,
        last_applied_version,
        body,
    )
}

fn verify_and_parse_bundle_scoped_with_keys(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    last_applied_version: Option<i64>,
    body: &[u8],
) -> anyhow::Result<VerifiedBundle> {
    verify_and_parse_bundle_scoped_with_keys_with_policy(
        trusted_keys,
        expected_tenant_id,
        expected_scope_id,
        last_applied_version,
        body,
        true,
    )
}

fn verify_and_parse_bundle_scoped_with_keys_with_policy(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    last_applied_version: Option<i64>,
    body: &[u8],
    require_sig_v2: bool,
) -> anyhow::Result<VerifiedBundle> {
    verify_and_parse_bundle_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        expected_scope_id,
        last_applied_version,
        false,
        require_sig_v2,
        body,
    )
}

fn verify_and_parse_bundle_scoped_with_keys_inner(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    last_applied_version: Option<i64>,
    allow_exact_version: bool,
    require_sig_v2: bool,
    body: &[u8],
) -> anyhow::Result<VerifiedBundle> {
    if trusted_keys.is_empty() {
        anyhow::bail!("no trusted Ed25519 verification keys available for bundle");
    }
    let body_str = std::str::from_utf8(body)?;
    let wire: WireBundle = serde_json::from_str(body_str)?;
    if !wire.active {
        anyhow::bail!("received inactive bundle {}", wire.id);
    }
    if let Some(want_tenant) = expected_tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if wire.tenant_id != want_tenant {
            anyhow::bail!(
                "bundle {} tenant_id mismatch (got '{}', expected '{}'); refusing cross-tenant bundle",
                wire.id,
                wire.tenant_id,
                want_tenant
            );
        }
    }
    if let Some(want_scope) = expected_scope_id.map(str::trim).filter(|s| !s.is_empty()) {
        // WARDEN-V6-25: Scoped nodes must reject unscoped/empty scope_id bundles
        // so a rogue mirror cannot downgrade a scoped policy to an unscoped one.
        if wire.scope_id != want_scope {
            anyhow::bail!(
                "bundle {} scope_id mismatch (got '{}', expected '{}'); refusing out-of-scope or unscoped bundle",
                wire.id,
                wire.scope_id,
                want_scope
            );
        }
    }
    if let Some(prev_ver) = last_applied_version {
        // WARDEN-V6-25: Strictly monotonic version check rejects equal-version replay
        // on live network polls; W8-H19 permits exact equality (`==`) strictly for
        // local verified cache hydration on startup/SIGHUP.
        let rejected = if allow_exact_version {
            wire.version < prev_ver
        } else {
            wire.version <= prev_ver
        };
        if rejected {
            anyhow::bail!(
                "bundle {} version rollback rejected (got v{}, last applied v{prev_ver})",
                wire.id,
                wire.version
            );
        }
    }
    let wire_pk_lower = wire.public_key_ed25519.trim().to_ascii_lowercase();
    let candidate_keys: Vec<&str> = if wire_pk_lower.is_empty() {
        trusted_keys.iter().map(String::as_str).collect()
    } else {
        trusted_keys
            .iter()
            .map(String::as_str)
            .filter(|pk| {
                ct_eq(
                    wire_pk_lower.as_bytes(),
                    pk.trim().to_ascii_lowercase().as_bytes(),
                )
            })
            .collect()
    };
    if candidate_keys.is_empty() {
        anyhow::bail!("bundle signer public key mismatch against trusted key");
    }

    // WRD-06: Reject digest delimiter injection (`|`, `\0`, `\r`, `\n`) in
    // header fields and NUL bytes in payload sections so two distinct bundles
    // can never collide onto the same `compute_bundle_digest` preimage.
    let bad_hdr = |s: &str| {
        s.bytes()
            .any(|b| b == b'|' || b == 0 || b == b'\r' || b == b'\n')
    };
    if bad_hdr(&wire.tenant_id) || bad_hdr(&wire.scope_type) || bad_hdr(&wire.scope_id) {
        anyhow::bail!(
            "bundle {} header field contains illegal digest delimiter characters",
            wire.id
        );
    }
    let raw_exc = extract_raw_json_field(body_str, "exceptions_json")?.unwrap_or_else(|| {
        serde_json::to_string(&wire.exceptions_json).unwrap_or_else(|_| "[]".into())
    });
    if wire.rules_toml.as_bytes().contains(&0)
        || wire.ioc_csv.as_bytes().contains(&0)
        || raw_exc.as_bytes().contains(&0)
    {
        anyhow::bail!(
            "bundle {} payload contains illegal NUL byte delimiter",
            wire.id
        );
    }
    let computed = match wire.sig_version.as_deref() {
        Some("v2") => compute_bundle_digest_v2(
            &wire.id,
            &wire.tenant_id,
            wire.version,
            &wire.scope_type,
            &wire.scope_id,
            &wire.rules_toml,
            &wire.ioc_csv,
            &raw_exc,
        ),
        Some("v1") | Some("") | None if !require_sig_v2 => {
            // MH-02: only explicit legacy mode accepts v1/absent sig_version.
            // Default policy rejects the downgrade surface where bundle id and
            // tenant id were outside the signed preimage.
            compute_bundle_digest(
                &wire.tenant_id,
                wire.version,
                &wire.scope_type,
                &wire.scope_id,
                &wire.rules_toml,
                &wire.ioc_csv,
                &raw_exc,
            )
        }
        Some("v1") | Some("") => {
            anyhow::bail!(
                "bundle {} uses legacy sig_version {:?}; v2 is required (MH-02)",
                wire.id,
                wire.sig_version
            )
        }
        None => anyhow::bail!(
            "bundle {} has no sig_version; v2 is required (MH-02)",
            wire.id
        ),
        Some(other) => anyhow::bail!("unsupported bundle sig_version {:?}", other),
    };
    if !ct_eq(
        computed.as_bytes(),
        wire.sha256_hex.to_ascii_lowercase().as_bytes(),
    ) {
        anyhow::bail!("bundle SHA-256 digest mismatch");
    }
    if !candidate_keys
        .iter()
        .any(|pk| verify_ed25519_hex(pk, computed.as_bytes(), &wire.signature_ed25519))
    {
        anyhow::bail!("bundle Ed25519 signature verification FAILED");
    }
    // Parse exceptions directly from the verified `raw_exc` bytes so the
    // authenticated representation and the executed value can never diverge.
    let verified_exceptions: serde_json::Value = serde_json::from_str(&raw_exc)?;
    Ok(VerifiedBundle {
        bundle_id: wire.id,
        tenant_id: wire.tenant_id,
        version: wire.version,
        scope_type: wire.scope_type,
        scope_id: wire.scope_id,
        sha256_hex: computed,
        rules_toml: wire.rules_toml,
        ioc_csv: wire.ioc_csv,
        exceptions_json: verified_exceptions,
    })
}

fn canonical_payload_sha256(payload: &serde_json::Value) -> anyhow::Result<String> {
    let serialized = if payload.is_null() {
        "null".to_string()
    } else if let Some(obj) = payload.as_object() {
        // Go `encoding/json` sorts map keys lexicographically with no spaces.
        let ordered: BTreeMap<&String, &serde_json::Value> = obj.iter().collect();
        serde_json::to_string(&ordered)?
    } else {
        serde_json::to_string(payload)?
    };
    Ok(hex(&sha256(serialized.as_bytes())))
}

#[allow(dead_code)]
fn verify_and_parse_commands(
    pub_hex: &str,
    expected_node_id: Option<&str>,
    now_unix: i64,
    body: &[u8],
) -> anyhow::Result<Vec<VerifiedCommand>> {
    verify_and_parse_commands_with_keys(
        &[pub_hex.to_string()],
        expected_node_id,
        None,
        now_unix,
        body,
        true,
    )
}

fn verify_and_parse_commands_with_keys(
    trusted_keys: &[String],
    expected_node_id: Option<&str>,
    expected_tenant_id: Option<&str>,
    now_unix: i64,
    body: &[u8],
    require_sig_v2: bool,
) -> anyhow::Result<Vec<VerifiedCommand>> {
    if trusted_keys.is_empty() {
        anyhow::bail!("no trusted Ed25519 verification keys available for commands");
    }
    // BUG-08: Fail closed if no local node_id is configured — never execute
    // unbound remote commands on an unidentified host.
    let expected = expected_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("refusing remote commands without a configured [cloud_control].node_id")
        })?;
    // MH-02: bind command signatures to the configured local tenant. In the
    // default v2-only policy a missing local tenant is a hard failure, and each
    // v2 command must carry a matching non-empty `tenant_id` inside its signed
    // preimage. Explicit legacy mode (`require_sig_v2 = false`) preserves the
    // old v1 preimage for compatibility.
    let expected_tenant = expected_tenant_id.map(str::trim).filter(|s| !s.is_empty());
    if require_sig_v2 && expected_tenant.is_none() {
        anyhow::bail!(
            "refusing remote commands without a configured [cloud_control].tenant_id (MH-02)"
        );
    }
    let list: WireCommandList = serde_json::from_slice(body)?;
    let mut out = Vec::new();
    for cmd in list.commands {
        if cmd.id.is_empty()
            || cmd.id.len() > 128
            || cmd
                .id
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
        {
            log::error!(
                "cloud_control: REJECTED command with illegal command id {:?}",
                cmd.id
            );
            continue;
        }
        if cmd.node_id != expected {
            log::warn!(
                "cloud_control: skipping command {} addressed to other node_id",
                cmd.id
            );
            continue;
        }
        let Some(exp_unix) = parse_rfc3339_unix(&cmd.expires_at) else {
            log::warn!(
                "cloud_control: skipping command {} with unparseable expires_at",
                cmd.id
            );
            continue;
        };
        if now_unix > exp_unix {
            log::warn!("cloud_control: ignoring expired command {}", cmd.id);
            continue;
        }
        // P0 #7: Reject commands with excessive TTL so replay retention always outlives command validity.
        if exp_unix > now_unix.saturating_add(MAX_COMMAND_TTL_SECS) {
            log::error!(
                "cloud_control: REJECTED command {} (expires_at exceeds MAX_COMMAND_TTL_SECS={MAX_COMMAND_TTL_SECS})",
                cmd.id
            );
            continue;
        }
        let payload_hash = canonical_payload_sha256(&cmd.payload)?;
        let expected_hash = cmd.payload_sha256.to_ascii_lowercase();
        let empty_obj_match = cmd.payload.is_null()
            && ct_eq(hex(&sha256(b"{}")).as_bytes(), expected_hash.as_bytes());
        if !ct_eq(payload_hash.as_bytes(), expected_hash.as_bytes()) && !empty_obj_match {
            log::error!(
                "cloud_control: REJECTED command {} (payload SHA-256 mismatch)",
                cmd.id
            );
            continue;
        }
        let sign_bytes: Vec<u8> = match cmd.sig_version.as_deref() {
            Some("v2") => {
                let cmd_tenant = cmd.tenant_id.as_deref().filter(|s| !s.trim().is_empty());
                let Some(cmd_tenant) = cmd_tenant else {
                    log::error!(
                        "cloud_control: REJECTED command {} (v2 command missing signed tenant_id; MH-02)",
                        cmd.id
                    );
                    continue;
                };
                if let Some(want_tenant) = expected_tenant {
                    if cmd_tenant != want_tenant {
                        log::error!(
                            "cloud_control: REJECTED command {} (tenant_id mismatch: got '{}', expected '{}'; MH-02)",
                            crate::safe_log::sanitize_log_field(&cmd.id, 128),
                            crate::safe_log::sanitize_log_field(cmd_tenant, 128),
                            crate::safe_log::sanitize_log_field(want_tenant, 128)
                        );
                        continue;
                    }
                }
                let exp_str = exp_unix.to_string();
                let payload_sha_lower = cmd.payload_sha256.to_ascii_lowercase();
                build_len_prefixed_preimage(
                    "warden-cmd-v2",
                    &[
                        cmd.id.as_bytes(),
                        cmd.node_id.as_bytes(),
                        cmd_tenant.as_bytes(),
                        cmd.action.as_bytes(),
                        payload_sha_lower.as_bytes(),
                        exp_str.as_bytes(),
                    ],
                )
            }
            None | Some("v1") | Some("") if !require_sig_v2 => {
                // L4-02: The legacy pipe-delimited preimage must never allow a
                // wire-supplied node_id/action to inject an extra `|` field.
                if cmd.node_id.contains('|') || cmd.action.contains('|') {
                    log::error!(
                        "cloud_control: REJECTED command {} (legacy v1 node_id/action contains forbidden '|' delimiter)",
                        crate::safe_log::sanitize_log_field(&cmd.id, 128)
                    );
                    continue;
                }
                format!(
                    "{}|{}|{}|{}|{}",
                    cmd.id,
                    cmd.node_id,
                    cmd.action,
                    cmd.payload_sha256.to_ascii_lowercase(),
                    exp_unix
                )
                .into_bytes()
            }
            None | Some("v1") | Some("") => {
                log::error!(
                    "cloud_control: REJECTED command {} (legacy sig_version {:?} refused; v2 required by MH-02)",
                    cmd.id,
                    cmd.sig_version
                );
                continue;
            }
            Some(other) => {
                log::error!(
                    "cloud_control: REJECTED command {} (unsupported sig_version {:?})",
                    cmd.id,
                    other
                );
                continue;
            }
        };
        if !trusted_keys
            .iter()
            .any(|pk| verify_ed25519_hex(pk, &sign_bytes, &cmd.signature_ed25519))
        {
            log::error!(
                "cloud_control: REJECTED command {} (invalid Ed25519 signature)",
                cmd.id
            );
            continue;
        }
        let action = match cmd.action.as_str() {
            "reload_policy" => RemoteAction::ReloadPolicy,
            "emergency_disarm" => RemoteAction::EmergencyDisarm,
            "collect_diagnostics" => RemoteAction::CollectDiagnostics,
            "quarantine_ip" => {
                let ip = cmd
                    .payload
                    .get("ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let ttl_secs = cmd
                    .payload
                    .get("ttl_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(900)
                    .clamp(60, 86_400);
                if !is_valid_ip_or_cidr_arg(&ip) {
                    continue;
                }
                RemoteAction::QuarantineIp { ip, ttl_secs }
            }
            "unquarantine_ip" => {
                let ip = cmd
                    .payload
                    .get("ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !is_valid_ip_or_cidr_arg(&ip) {
                    continue;
                }
                RemoteAction::UnquarantineIp { ip }
            }
            "contain_host" => {
                let reason = cmd
                    .payload
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if reason.is_empty() || reason.len() > 256 || reason.as_bytes().contains(&0) {
                    continue;
                }
                let kill_sessions = cmd
                    .payload
                    .get("kill_sessions")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let auto_lift_secs = cmd
                    .payload
                    .get("auto_lift_secs")
                    .and_then(|v| v.as_u64())
                    .map(|n| if n == 0 { 0 } else { n.clamp(60, 86_400) })
                    .unwrap_or(0);
                let lifeline_cidrs = cmd
                    .payload
                    .get("lifeline_cidrs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| is_valid_ip_or_cidr_arg(s))
                            .take(16)
                            .collect()
                    })
                    .unwrap_or_default();
                RemoteAction::ContainHost {
                    reason,
                    kill_sessions,
                    auto_lift_secs,
                    lifeline_cidrs,
                }
            }
            "lift_containment" => {
                let reason = cmd
                    .payload
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("operator_lifted")
                    .trim()
                    .to_string();
                // R36-T3-07: Align lift_containment.reason bounds with contain_host.
                if reason.is_empty() || reason.len() > 256 || reason.as_bytes().contains(&0) {
                    continue;
                }
                RemoteAction::LiftContainment { reason }
            }
            "kill_process" => {
                let Some(pid_u64) = cmd.payload.get("pid").and_then(|v| v.as_u64()) else {
                    continue;
                };
                let Ok(pid) = u32::try_from(pid_u64) else {
                    continue;
                };
                if pid <= 1 {
                    continue;
                }
                // R36-T3-07: Require anchored start_time on remote kill_process commands.
                let Some(start_time) = cmd
                    .payload
                    .get("start_time")
                    .and_then(|v| v.as_u64())
                    .filter(|&st| st > 0)
                else {
                    continue;
                };
                let start_time = Some(start_time);
                let signal = cmd
                    .payload
                    .get("signal")
                    .and_then(|v| v.as_str())
                    .unwrap_or("kill")
                    .trim()
                    .to_ascii_lowercase();
                if !matches!(
                    signal.as_str(),
                    "kill" | "sigkill" | "term" | "sigterm" | "stop" | "sigstop"
                ) {
                    continue;
                }
                RemoteAction::KillProcess {
                    pid,
                    start_time,
                    signal,
                }
            }
            "freeze_cgroup" => {
                let cgroup = cmd
                    .payload
                    .get("cgroup")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !is_safe_cgroup_arg(&cgroup) {
                    continue;
                }
                RemoteAction::FreezeCgroup { cgroup }
            }
            "thaw_cgroup" => {
                let cgroup = cmd
                    .payload
                    .get("cgroup")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !is_safe_cgroup_arg(&cgroup) {
                    continue;
                }
                RemoteAction::ThawCgroup { cgroup }
            }
            "quarantine_file" => {
                let path = cmd
                    .payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if path.is_empty()
                    || !path.starts_with('/')
                    || path.len() > 1024
                    || path.bytes().any(|b| b < 0x20 || b == 0x7f)
                    || path.split('/').any(|seg| seg == "..")
                {
                    continue;
                }
                RemoteAction::QuarantineFile { path }
            }
            "fetch_forensics" => {
                let pid = cmd
                    .payload
                    .get("pid")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|&p| p > 0);
                let include_sockets = cmd
                    .payload
                    .get("include_sockets")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                RemoteAction::FetchForensics {
                    pid,
                    include_sockets,
                }
            }
            "set_posture" => {
                let profile = cmd
                    .payload
                    .get("profile")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !matches!(profile.as_str(), "observe" | "balanced" | "lockdown") {
                    continue;
                }
                RemoteAction::SetPosture { profile }
            }
            "scan_posture" => {
                let full_inventory = cmd
                    .payload
                    .get("full_inventory")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                RemoteAction::ScanPosture { full_inventory }
            }
            other => {
                log::warn!("cloud_control: rejected non-allowlisted action {other:?}");
                continue;
            }
        };
        out.push(VerifiedCommand {
            id: cmd.id,
            node_id: cmd.node_id,
            expires_at_unix: exp_unix,
            action,
        });
    }
    Ok(out)
}

fn compute_shun_delta_digest_v2(
    delta_id: &str,
    tenant_id: &str,
    version: u64,
    entries: &[WireShunEntry],
) -> String {
    // R25-T3-01: Write length-prefixed preimage into a single flat buffer with
    // zero per-entry Vec<u8> allocations, matching `build_len_prefixed_preimage`
    // byte-for-byte.
    let domain = "warden-shun-delta-v2";
    let mut out = Vec::with_capacity(64 + delta_id.len() + tenant_id.len() + entries.len() * 64);
    let mut push_field = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    push_field(domain.as_bytes());
    push_field(delta_id.as_bytes());
    push_field(tenant_id.as_bytes());
    let ver_str = version.to_string();
    push_field(ver_str.as_bytes());
    for e in entries {
        let ttl_str = e.ttl_secs.to_string();
        push_field(e.cidr.trim().as_bytes());
        push_field(ttl_str.as_bytes());
        push_field(e.reason.trim().as_bytes());
    }
    hex(&sha256(&out))
}

fn compute_shun_delta_digest(tenant_id: &str, version: u64, entries: &[WireShunEntry]) -> String {
    let mut buf = format!("warden-shun-delta-v1\n{tenant_id}\n{version}\n");
    for e in entries {
        buf.push_str(&format!(
            "{}|{}|{}\n",
            e.cidr.trim(),
            e.ttl_secs,
            e.reason.trim()
        ));
    }
    hex(&sha256(buf.as_bytes()))
}

#[allow(dead_code)]
fn verify_and_parse_shun_delta(pub_hex: &str, body: &[u8]) -> anyhow::Result<VerifiedShunDelta> {
    verify_and_parse_shun_delta_scoped(pub_hex, None, None, body)
}

fn verify_and_parse_shun_delta_scoped(
    pub_hex: &str,
    expected_tenant_id: Option<&str>,
    last_applied_version: Option<u64>,
    body: &[u8],
) -> anyhow::Result<VerifiedShunDelta> {
    verify_and_parse_shun_delta_scoped_with_keys(
        &[pub_hex.to_string()],
        expected_tenant_id,
        last_applied_version,
        body,
    )
}

fn verify_and_parse_shun_delta_scoped_with_keys(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    last_applied_version: Option<u64>,
    body: &[u8],
) -> anyhow::Result<VerifiedShunDelta> {
    verify_and_parse_shun_delta_scoped_with_keys_with_policy(
        trusted_keys,
        expected_tenant_id,
        last_applied_version,
        body,
        true,
    )
}

fn verify_and_parse_shun_delta_scoped_with_keys_with_policy(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    last_applied_version: Option<u64>,
    body: &[u8],
    require_sig_v2: bool,
) -> anyhow::Result<VerifiedShunDelta> {
    verify_and_parse_shun_delta_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        last_applied_version,
        false,
        require_sig_v2,
        body,
    )
}

fn verify_and_parse_shun_delta_scoped_with_keys_inner(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    last_applied_version: Option<u64>,
    allow_exact_version: bool,
    require_sig_v2: bool,
    body: &[u8],
) -> anyhow::Result<VerifiedShunDelta> {
    if trusted_keys.is_empty() {
        anyhow::bail!("no trusted Ed25519 verification keys available for shun-delta");
    }
    let body_str = std::str::from_utf8(body)?;
    let wire: WireShunDelta = serde_json::from_str(body_str)?;
    if let Some(want_tenant) = expected_tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if wire.tenant_id != want_tenant {
            anyhow::bail!(
                "shun-delta {} tenant_id mismatch (got '{}', expected '{}'); refusing cross-tenant shun",
                wire.id,
                wire.tenant_id,
                want_tenant
            );
        }
    }
    if let Some(prev_ver) = last_applied_version {
        // WARDEN-V6-25: Strictly monotonic version check rejects equal-version replay
        // on live network polls; W8-H19 permits exact equality (`==`) strictly for
        // local verified cache hydration on startup/SIGHUP.
        let rejected = if allow_exact_version {
            wire.version < prev_ver
        } else {
            wire.version <= prev_ver
        };
        if rejected {
            anyhow::bail!(
                "shun-delta {} version rollback/replay rejected (got v{}, last applied v{prev_ver})",
                wire.id,
                wire.version
            );
        }
    }
    let wire_pk_lower = wire.public_key_ed25519.trim().to_ascii_lowercase();
    let candidate_keys: Vec<&str> = if wire_pk_lower.is_empty() {
        trusted_keys.iter().map(String::as_str).collect()
    } else {
        trusted_keys
            .iter()
            .map(String::as_str)
            .filter(|pk| {
                ct_eq(
                    wire_pk_lower.as_bytes(),
                    pk.trim().to_ascii_lowercase().as_bytes(),
                )
            })
            .collect()
    };
    if candidate_keys.is_empty() {
        anyhow::bail!("shun-delta public_key mismatch against trusted Ed25519 key");
    }
    // WRD-06: Reject digest delimiter injection (`|`, `\n`, `\r`, `\0`) in
    // shun-delta fields so an entry cannot forge additional CIDR lines in the
    // canonical preimage.
    let bad_shun_field = |s: &str| {
        s.bytes()
            .any(|b| b == b'|' || b == b'\n' || b == b'\r' || b == 0)
    };
    if bad_shun_field(&wire.tenant_id)
        || wire
            .entries
            .iter()
            .any(|e| bad_shun_field(&e.cidr) || bad_shun_field(&e.reason))
    {
        anyhow::bail!(
            "shun-delta {} contains illegal digest delimiter characters",
            wire.id
        );
    }
    let mut is_v1_shun = false;
    let expected_digest = match wire.sig_version.as_deref() {
        Some("v2") => {
            compute_shun_delta_digest_v2(&wire.id, &wire.tenant_id, wire.version, &wire.entries)
        }
        None | Some("v1") | Some("") if !require_sig_v2 => {
            is_v1_shun = true;
            compute_shun_delta_digest(&wire.tenant_id, wire.version, &wire.entries)
        }
        None | Some("v1") | Some("") => {
            anyhow::bail!(
                "shun-delta {} uses legacy sig_version {:?}; v2 is required (MH-02)",
                wire.id,
                wire.sig_version
            )
        }
        Some(other) => anyhow::bail!("unsupported shun-delta sig_version {:?}", other),
    };
    if !ct_eq(
        wire.sha256_hex.to_ascii_lowercase().as_bytes(),
        expected_digest.as_bytes(),
    ) {
        anyhow::bail!("shun-delta SHA-256 digest mismatch");
    }
    if !candidate_keys
        .iter()
        .any(|pk| verify_ed25519_hex(pk, expected_digest.as_bytes(), &wire.signature_ed25519))
    {
        anyhow::bail!("shun-delta Ed25519 signature verification failed");
    }
    // RASA-057: Reject oversized shun deltas instead of silently truncating
    // entries past 256 while advancing anti-rollback version/etag state.
    if wire.entries.len() > 256 {
        anyhow::bail!(
            "shun-delta {} has {} entries (max 256 supported); refusing partial apply",
            wire.id,
            wire.entries.len()
        );
    }
    let mut out = Vec::with_capacity(wire.entries.len());
    for e in wire.entries {
        let parsed = crate::xdp::parse_cidr(&e.cidr)?;
        let ttl = e.ttl_secs.clamp(60, 3600);
        out.push((parsed, ttl, e.reason));
    }
    Ok(VerifiedShunDelta {
        // R37-T3-05: Legacy v1 digest omits `wire.id`; clear it so callers never trust an unauthenticated id.
        id: if is_v1_shun { String::new() } else { wire.id },
        tenant_id: wire.tenant_id,
        version: wire.version,
        entries: out,
    })
}

// ── W8-H19: Durable Signed Cloud Policy Bundle & Fleet Shun Cache ───────────

const CLOUD_ACTIVE_BUNDLE_FILE: &str = "cloud_active_bundle.json";
const CLOUD_ACTIVE_SHUN_FILE: &str = "cloud_active_shun.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedShunCache {
    /// R25-T3-02: Store UTF-8 JSON envelopes as a compact JSON string instead of
    /// a `Vec<u8>` integer array (~4x expansion). Retain `raw_envelope` fallback
    /// for backward compatibility with legacy persisted caches or non-UTF-8 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_envelope_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    raw_envelope: Vec<u8>,
    applied_at_unix: i64,
}

/// Atomically persist the raw signed policy bundle envelope in `state_dir` (0600)
/// so daemon restarts and `SIGHUP` reloads can re-verify and re-hydrate it.
pub fn persist_verified_bundle_cache(
    state_dir: &std::path::Path,
    raw_envelope: &[u8],
) -> anyhow::Result<()> {
    if raw_envelope.len() > MAX_CONTROL_BODY_BYTES {
        anyhow::bail!(
            "cloud bundle cache envelope ({} bytes) exceeds MAX_CONTROL_BODY_BYTES ({MAX_CONTROL_BODY_BYTES})",
            raw_envelope.len()
        );
    }
    let path = state_dir.join(CLOUD_ACTIVE_BUNDLE_FILE);
    crate::secure_fs::ensure_secure_parent_dir(&path, crate::secure_fs::TrustPolicy::spool())?;
    crate::blind_spots::atomic_write_0600_nofollow_strict(&path, raw_envelope)
        .map_err(|e| anyhow::anyhow!("atomic write {}: {e}", path.display()))
}

/// Re-verify and hydrate the persisted signed policy bundle from `state_dir`.
/// Permits `wire.version == anti_rollback_version` strictly for local cache hydration,
/// while rejecting older versions, bad Ed25519 signatures, or tenant/scope mismatches.
pub fn hydrate_cached_bundle(
    state_dir: &std::path::Path,
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    anti_rollback_version: Option<i64>,
) -> anyhow::Result<Option<VerifiedBundle>> {
    hydrate_cached_bundle_with_policy(
        state_dir,
        trusted_keys,
        expected_tenant_id,
        expected_scope_id,
        anti_rollback_version,
        true,
    )
}

fn hydrate_cached_bundle_with_policy(
    state_dir: &std::path::Path,
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    anti_rollback_version: Option<i64>,
    require_sig_v2: bool,
) -> anyhow::Result<Option<VerifiedBundle>> {
    let path = state_dir.join(CLOUD_ACTIVE_BUNDLE_FILE);
    let raw = match crate::blind_spots::read_state_file_strict(&path, MAX_CONTROL_BODY_BYTES) {
        Ok(b) => b,
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", path.display())),
    };
    let vb = verify_and_parse_bundle_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        expected_scope_id,
        anti_rollback_version,
        true,
        require_sig_v2,
        &raw,
    )?;
    Ok(Some(vb))
}

/// Atomically persist the raw signed fleet shun-delta envelope and its application
/// timestamp in `state_dir` (0600) so non-expired shuns survive restarts & `SIGHUP`.
pub fn persist_verified_shun_cache(
    state_dir: &std::path::Path,
    raw_envelope: &[u8],
    applied_at_unix: i64,
) -> anyhow::Result<()> {
    if raw_envelope.len() > MAX_CONTROL_BODY_BYTES {
        anyhow::bail!(
            "cloud shun cache envelope ({} bytes) exceeds MAX_CONTROL_BODY_BYTES ({MAX_CONTROL_BODY_BYTES})",
            raw_envelope.len()
        );
    }
    let path = state_dir.join(CLOUD_ACTIVE_SHUN_FILE);
    crate::secure_fs::ensure_secure_parent_dir(&path, crate::secure_fs::TrustPolicy::spool())?;
    let cache = match std::str::from_utf8(raw_envelope) {
        Ok(s) => PersistedShunCache {
            raw_envelope_utf8: Some(s.to_string()),
            raw_envelope: Vec::new(),
            applied_at_unix,
        },
        Err(_) => PersistedShunCache {
            raw_envelope_utf8: None,
            raw_envelope: raw_envelope.to_vec(),
            applied_at_unix,
        },
    };
    let bytes = serde_json::to_vec(&cache)?;
    // R32-T3-02: Enforce the serialized cache size against the hydration read cap
    // (21 MiB) so JSON escaping cannot produce an un-hydratable cache file.
    let max_persisted = MAX_CONTROL_BODY_BYTES + 1024 * 1024;
    if bytes.len() > max_persisted {
        anyhow::bail!(
            "serialized cloud shun cache ({} bytes) exceeds hydration cap ({max_persisted})",
            bytes.len()
        );
    }
    crate::blind_spots::atomic_write_0600_nofollow_strict(&path, &bytes)
        .map_err(|e| anyhow::anyhow!("atomic write {}: {e}", path.display()))
}

/// Re-verify and hydrate non-expired fleet XDP shuns from `state_dir`, subtracting
/// elapsed wall-clock seconds from each entry's TTL and dropping expired entries.
pub fn hydrate_cached_shun_delta(
    state_dir: &std::path::Path,
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    anti_rollback_version: Option<u64>,
    now_unix: i64,
) -> anyhow::Result<Option<VerifiedShunDelta>> {
    hydrate_cached_shun_delta_with_policy(
        state_dir,
        trusted_keys,
        expected_tenant_id,
        anti_rollback_version,
        now_unix,
        true,
    )
}

fn hydrate_cached_shun_delta_with_policy(
    state_dir: &std::path::Path,
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    anti_rollback_version: Option<u64>,
    now_unix: i64,
    require_sig_v2: bool,
) -> anyhow::Result<Option<VerifiedShunDelta>> {
    let path = state_dir.join(CLOUD_ACTIVE_SHUN_FILE);
    let raw = match crate::blind_spots::read_state_file_strict(
        &path,
        MAX_CONTROL_BODY_BYTES + 1024 * 1024,
    ) {
        Ok(b) => b,
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", path.display())),
    };
    let cache: PersistedShunCache = serde_json::from_slice(&raw)?;
    let envelope_bytes: &[u8] = match cache.raw_envelope_utf8.as_deref() {
        Some(s) => s.as_bytes(),
        None => &cache.raw_envelope,
    };
    let mut delta = verify_and_parse_shun_delta_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        anti_rollback_version,
        true,
        require_sig_v2,
        envelope_bytes,
    )?;
    let elapsed = now_unix.saturating_sub(cache.applied_at_unix).max(0) as u64;
    delta.entries.retain_mut(|(_cidr, ttl_secs, _reason)| {
        if *ttl_secs <= elapsed {
            false
        } else {
            *ttl_secs -= elapsed;
            true
        }
    });
    if delta.entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(delta))
}

/// Hydrate active signed cloud bundle and non-expired fleet XDP shuns from the
/// configured state directory on daemon startup or `SIGHUP` policy reload.
pub fn hydrate_active_cloud_state_from_disk(
    cfg: &CloudControl,
    now_unix: i64,
) -> (Option<VerifiedBundle>, Option<VerifiedShunDelta>) {
    let effective_replay_path = cfg
        .replay_state_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden/cloud_replay_ledger.txt"));
    let state_dir = effective_replay_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/warden"));

    // V9-M02: Refuse cached cloud-state hydration while persistent anti-rollback /
    // replay state is degraded-locked.
    if is_state_degraded_locked(&state_dir) {
        log::warn!(
            "cloud_control: state directory is degraded-locked; refusing cached cloud-state hydration"
        );
        return (None, None);
    }

    let anti_rollback_path = state_dir.join("cloud_anti_rollback.json");
    let anti_rollback = match load_anti_rollback_state_strict(&anti_rollback_path) {
        Ok(ar) => ar,
        Err(e) => {
            log::error!(
                "cloud_control: refusing cached cloud-state hydration because anti-rollback state is unreadable: {e}"
            );
            return (None, None);
        }
    };

    let fleet_id_path =
        crate::stage3_hardening::FleetIdentityState::derive_path(Some(&effective_replay_path))
            .unwrap_or_else(|| state_dir.join("cloud_fleet_identity.json"));
    let fleet_identity = match crate::stage3_hardening::FleetIdentityState::load_strict(
        &fleet_id_path,
    ) {
        Ok(fi) => Some(fi),
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => None,
        Err(e) => {
            log::error!(
                "cloud_control: refusing cached cloud-state hydration because fleet identity state is corrupted/unreadable ({e})"
            );
            return (None, None);
        }
    };
    if fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked) {
        log::warn!("cloud_control: node is revoked; skipping cached cloud-state hydration");
        return (None, None);
    }
    let pinned_hex = cfg
        .pinned_public_key_hex
        .as_ref()
        .map(|s| s.to_ascii_lowercase());
    let verify_keys = trusted_verification_keys(&fleet_identity, &pinned_hex, now_unix);
    if verify_keys.is_empty() {
        return (None, None);
    }

    let bundle = if cfg.apply_signed_bundles {
        match hydrate_cached_bundle_with_policy(
            &state_dir,
            &verify_keys,
            cfg.tenant_id.as_deref(),
            cfg.scope_id.as_deref(),
            anti_rollback.last_bundle_version,
            cfg.require_sig_v2,
        ) {
            Ok(b) => b,
            Err(e) => {
                log::error!("cloud_control: REJECTED cached policy bundle during hydration: {e}");
                None
            }
        }
    } else {
        None
    };

    // Keep cached ShunDelta hydration aligned with live Step 6 polling gate
    // (`apply_signed_bundles || apply_signed_shuns`) so committed versions never
    // strand active fleet XDP shuns across restarts or SIGHUP reloads.
    let shun = if cfg.apply_signed_bundles || cfg.apply_signed_shuns {
        match hydrate_cached_shun_delta_with_policy(
            &state_dir,
            &verify_keys,
            cfg.tenant_id.as_deref(),
            anti_rollback.last_shun_version,
            now_unix,
            cfg.require_sig_v2,
        ) {
            Ok(sd) => sd,
            Err(e) => {
                log::error!("cloud_control: REJECTED cached shun-delta during hydration: {e}");
                None
            }
        }
    } else {
        None
    };

    (bundle, shun)
}

#[cfg(test)]
mod tests;

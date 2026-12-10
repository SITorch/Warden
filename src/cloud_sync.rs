//! cloud_sync.rs — WardenCloud Phase 4 Bidirectional Control-Plane Client.
//!
//! Connects an enrolled Warden agent to WardenCloud's control-plane endpoints
//! using the same origin and Phase 8 mTLS credentials configured in `[bridge]`:
//!
//! 1. **Ed25519 Key Verification** (`/api/v1/policies/public-key` or pinned hex):
//!    Verifies policy bundle and remote-command signatures via system OpenSSL 3
//!    `libcrypto` (`EVP_PKEY_ED25519` + `EVP_DigestVerify`) — zero new crates.
//! 2. **Signed Policy/IoC Bundle Sync** (`GET /api/v1/agent/bundle` with `ETag`):
//!    Verifies SHA-256 `bundleDigest` and Ed25519 signature before delivering
//!    `rules_toml`, `ioc_csv`, and `exceptions_json` for hot reload in `Detector`.
//! 3. **Allowlisted Remote Control** (`GET /api/v1/agent/commands` + `/ack`):
//!    Verifies `node_id`, non-expired TTL, payload SHA-256, and Ed25519
//!    signature for strictly allowlisted defensive commands only
//!    (`reload_policy`, `quarantine_ip`, `unquarantine_ip`, `emergency_disarm`,
//!    `collect_diagnostics`). Arbitrary command execution is structurally absent.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::c_int;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::path::PathBuf;
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Bridge, CloudControl};
use crate::hmac::{ct_eq, hex, sha256};
use crate::tls::TlsContext;

const NID_ED25519: c_int = 1087;
const MAX_CONTROL_BODY_BYTES: usize = 20 * 1024 * 1024;
const CONTROL_CHANNEL_CAP: usize = 32;

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct EVP_PKEY {
    _private: [u8; 0],
}

#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct EVP_MD_CTX {
    _private: [u8; 0],
}

#[link(name = "crypto")]
extern "C" {
    fn EVP_PKEY_new_raw_public_key(
        key_type: c_int,
        e: *mut c_void,
        key: *const u8,
        keylen: usize,
    ) -> *mut EVP_PKEY;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    fn EVP_DigestVerifyInit(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut c_void,
        md_type: *const c_void,
        e: *mut c_void,
        pkey: *mut EVP_PKEY,
    ) -> c_int;
    fn EVP_DigestVerify(
        ctx: *mut EVP_MD_CTX,
        sigret: *const u8,
        siglen: usize,
        tbs: *const u8,
        tbslen: usize,
    ) -> c_int;
    fn ERR_clear_error();
}

struct OwnedPkey(*mut EVP_PKEY);
impl Drop for OwnedPkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer created by `EVP_PKEY_new_raw_public_key` and owned exclusively.
            unsafe { EVP_PKEY_free(self.0) };
        }
    }
}

struct OwnedMdCtx(*mut EVP_MD_CTX);
impl Drop for OwnedMdCtx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer created by `EVP_MD_CTX_new` and owned exclusively.
            unsafe { EVP_MD_CTX_free(self.0) };
        }
    }
}

/// Decode a hexadecimal string into raw bytes, rejecting odd lengths or non-hex digits.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.trim().as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verify a detached Ed25519 signature (64-byte hex) over `msg` against a 32-byte
/// Ed25519 public key (hex) using OpenSSL 3 `libcrypto`.
pub fn verify_ed25519_hex(pub_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Some(pub_bytes) = decode_hex(pub_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex(sig_hex) else {
        return false;
    };
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return false;
    }
    // SAFETY: valid non-null slices with verified lengths (32 and 64 bytes).
    unsafe {
        ERR_clear_error();
        let pkey = EVP_PKEY_new_raw_public_key(
            NID_ED25519,
            ptr::null_mut(),
            pub_bytes.as_ptr(),
            pub_bytes.len(),
        );
        if pkey.is_null() {
            ERR_clear_error();
            return false;
        }
        let _pkey_guard = OwnedPkey(pkey);

        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() {
            ERR_clear_error();
            return false;
        }
        let _ctx_guard = OwnedMdCtx(ctx);

        if EVP_DigestVerifyInit(ctx, ptr::null_mut(), ptr::null(), ptr::null_mut(), pkey) != 1 {
            ERR_clear_error();
            return false;
        }
        let ok = EVP_DigestVerify(
            ctx,
            sig_bytes.as_ptr(),
            sig_bytes.len(),
            msg.as_ptr(),
            msg.len(),
        ) == 1;
        ERR_clear_error();
        ok
    }
}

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
    QuarantineIp { ip: String, ttl_secs: u64 },
    UnquarantineIp { ip: String },
    EmergencyDisarm,
    CollectDiagnostics,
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
}

#[derive(Debug, Clone, Deserialize)]
struct WireShunEntry {
    cidr: String,
    ttl_secs: u64,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Clone, Deserialize)]
struct WireShunDelta {
    id: String,
    tenant_id: String,
    version: u64,
    #[serde(default)]
    entries: Vec<WireShunEntry>,
    sha256_hex: String,
    signature_ed25519: String,
    #[serde(default)]
    public_key_ed25519: String,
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
    action: String,
    #[serde(default)]
    payload: serde_json::Value,
    payload_sha256: String,
    signature_ed25519: String,
    expires_at: String,
}

/// Extract a raw JSON value token for `field_name` from a UTF-8 JSON object
/// body so digests computed by Go `json.RawMessage` can be reproduced verbatim.
fn extract_raw_json_field(body: &str, field_name: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let needle = format!("\"{field_name}\"");
    let mut idx = body.find(&needle)? + needle.len();
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if bytes.get(idx).copied() != Some(b':') {
        return None;
    }
    idx += 1;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= bytes.len() {
        return None;
    }
    let start = idx;
    match bytes[idx] {
        b'{' | b'[' => {
            let mut depth = 0i32;
            let mut in_str = false;
            let mut esc = false;
            while idx < bytes.len() {
                let c = bytes[idx];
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
                                return Some(body[start..=idx].to_string());
                            }
                        }
                        _ => {}
                    }
                }
                idx += 1;
            }
            None
        }
        b'"' => {
            idx += 1;
            let mut esc = false;
            while idx < bytes.len() {
                let c = bytes[idx];
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'"' {
                    return Some(body[start..=idx].to_string());
                }
                idx += 1;
            }
            None
        }
        _ => {
            while idx < bytes.len()
                && !matches!(
                    bytes[idx],
                    b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t'
                )
            {
                idx += 1;
            }
            Some(body[start..idx].to_string())
        }
    }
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
}

impl OriginTarget {
    fn from_bridge(bridge: &Bridge) -> anyhow::Result<Self> {
        let trimmed = bridge.url.trim();
        let (use_tls, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://")
        {
            (true, &trimmed[8..])
        } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            (false, &trimmed[7..])
        } else {
            anyhow::bail!("cloud_control: bridge.url must use http:// or https://");
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let default_port = if use_tls { 443 } else { 80 };
        let (host, port) = if let Some(b) = authority.strip_prefix('[') {
            let (h, after) = b
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("malformed IPv6 origin authority"))?;
            let bare = h.split('%').next().unwrap_or(h).to_string();
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>()?
            } else {
                default_port
            };
            (bare, port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                (h.to_string(), p.parse::<u16>()?)
            } else {
                (authority.to_string(), default_port)
            }
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            anyhow::bail!("cloud_control: invalid origin host");
        }
        let host_header = if host.contains(':') {
            format!("[{host}]:{port}")
        } else if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host,
            port,
            use_tls,
            host_header,
        })
    }
}

struct ControlHttpClient {
    origin: OriginTarget,
    api_key: String,
    timeout: Duration,
    tls: Option<TlsContext>,
    tls_sni: Option<String>,
}

/// Never emit a configured hostname SNI when dialing an IP literal (L-2), matching
/// `bridge.rs` / `heartbeat.rs`.
fn tls_identity_for_origin<'a>(host: &'a str, configured_sni: Option<&'a str>) -> &'a str {
    let bare = host.split('%').next().unwrap_or(host);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        host
    } else {
        configured_sni.unwrap_or(host)
    }
}

impl ControlHttpClient {
    fn connect_addr(&self) -> io::Result<SocketAddr> {
        let mut addrs = (self.origin.host.as_str(), self.origin.port).to_socket_addrs()?;
        addrs
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address resolved"))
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
        let addr = self.connect_addr()?;
        let stream = TcpStream::connect_timeout(&addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nX-API-Key: {}\r\nUser-Agent: warden/{}\r\nConnection: close\r\n",
            self.origin.host_header,
            self.api_key,
            env!("CARGO_PKG_VERSION"),
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");

        let mut resp_bytes = Vec::with_capacity(4096);
        if let Some(ref tls) = self.tls {
            let sni_host = tls_identity_for_origin(&self.origin.host, self.tls_sni.as_deref());
            let mut tls_stream = tls.connect(stream, sni_host)?;
            tls_stream.write_all(head.as_bytes())?;
            if let Some(b) = body {
                tls_stream.write_all(b)?;
            }
            tls_stream.flush()?;
            read_http_limited(&mut tls_stream, &mut resp_bytes)?;
        } else {
            let mut tcp = stream;
            tcp.write_all(head.as_bytes())?;
            if let Some(b) = body {
                tcp.write_all(b)?;
            }
            tcp.flush()?;
            read_http_limited(&mut tcp, &mut resp_bytes)?;
        }
        parse_http_response(&resp_bytes)
    }
}

fn read_http_limited<R: Read>(reader: &mut R, out: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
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
    let (hdr_end, sep_len) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response header"))?;
    let header_str = std::str::from_utf8(&raw[..hdr_end])?;
    let mut lines = header_str.lines();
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
    let is_chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[hdr_end + sep_len..];
    if !is_chunked {
        return Ok((status, raw_body.to_vec()));
    }
    let decoded = decode_chunked_bytes(raw_body)
        .ok_or_else(|| anyhow::anyhow!("malformed chunked response body"))?;
    Ok((status, decoded))
}

fn decode_chunked_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rem = raw;
    loop {
        let crlf = rem.windows(2).position(|w| w == b"\r\n");
        let lf = rem.iter().position(|&b| b == b'\n');
        let (line_end, eol_len) = match (crlf, lf) {
            (Some(c), Some(l)) if c < l => (c, 2),
            (_, Some(l)) => (l, 1),
            _ => return None,
        };
        let size_line = std::str::from_utf8(&rem[..line_end]).ok()?.trim();
        let hex_part = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        rem = &rem[line_end + eol_len..];
        if size == 0 {
            return Some(out);
        }
        if rem.len() < size {
            return None;
        }
        out.extend_from_slice(&rem[..size]);
        rem = rem[size..]
            .strip_prefix(b"\r\n")
            .or_else(|| rem[size..].strip_prefix(b"\n"))?;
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
        Some(TlsContext::new(ca, cert, key)?)
    } else {
        None
    };

    let client = ControlHttpClient {
        origin,
        api_key: bridge.api_key.clone(),
        timeout: Duration::from_millis(bridge.timeout_ms.max(1000)),
        tls,
        tls_sni: bridge.tls_sni.clone(),
    };

    let (updates_tx, updates_rx) = mpsc::sync_channel::<ControlPlaneUpdate>(CONTROL_CHANNEL_CAP);
    let (ack_tx, ack_rx) = mpsc::channel::<CommandAck>();
    let (receipt_tx, receipt_rx) = mpsc::channel::<ApplyReceipt>();
    let (digest_tx, digest_rx) = mpsc::sync_channel::<crate::net_sketch::NetworkTelemetryDigest>(8);
    let cfg_clone = cfg.clone();

    thread::Builder::new()
        .name("warden-cloud".into())
        .spawn(move || {
            run_poller(client, cfg_clone, updates_tx, ack_rx, receipt_rx, digest_rx);
        })?;

    Ok(CloudControlHandle {
        updates_rx,
        ack_tx,
        receipt_tx,
        digest_tx,
    })
}

/// Durable pending-apply state tracking in-flight Bundle & Shun Delta across crashes (P0 #1, P0 #2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingApplyState {
    #[serde(default)]
    pending_bundle_version: Option<i64>,
    #[serde(default)]
    pending_bundle_etag: Option<String>,
    #[serde(default)]
    pending_shun_version: Option<u64>,
    #[serde(default)]
    pending_shun_etag: Option<String>,
}

/// One ACK entry inside the unified single-file transactional [`AckJournal`] (P0 #8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrackedAck {
    ack: CommandAck,
    tries: u32,
    #[serde(default)]
    replay_cycles: u32,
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
        candidate: AckJournalDisk,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let bytes = serde_json::to_vec(&candidate)
            .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    crate::blind_spots::SpoolError::Persistence(
                        crate::blind_spots::AtomicWriteError::PreRename(e),
                    )
                })?;
            }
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
        cand.active.push_back(TrackedAck {
            ack,
            tries: 0,
            replay_cycles: 0,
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
        candidate: CommandInboxDisk,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let bytes = serde_json::to_vec(&candidate)
            .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    crate::blind_spots::SpoolError::Persistence(
                        crate::blind_spots::AtomicWriteError::PreRename(e),
                    )
                })?;
            }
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
    if fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked) {
        return Vec::new();
    }
    let mut keys = Vec::new();
    if let Some(ref fi) = fleet_identity {
        keys.extend(fi.trusted_public_keys(now_unix));
    }
    if let Some(ref pinned) = trusted_pub_hex {
        let clean = pinned.trim().to_ascii_lowercase();
        if !clean.is_empty() && !keys.contains(&clean) {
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

    let mut verify_keys: Vec<String> = Vec::new();
    if let Some(ref fi) = fleet_identity {
        verify_keys.extend(fi.trusted_public_keys(now_unix));
    }
    if let Some(ref pinned) = trusted_pub_hex {
        let clean = pinned.trim().to_ascii_lowercase();
        if !clean.is_empty()
            && !verify_keys.contains(&clean)
            && !fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked)
        {
            verify_keys.push(clean);
        }
    }
    if verify_keys.is_empty() {
        return Err("no_trusted_verification_key_available".to_string());
    }

    let first_rot = update.rotations.first().or(update.rotation.as_ref());
    let mut cand = match fleet_identity.clone() {
        Some(fi) => fi,
        None => crate::stage3_hardening::FleetIdentityState {
            node_id: node_id.unwrap_or("").to_string(),
            tenant_id: tenant_id.unwrap_or("").to_string(),
            scope_id: scope_id.map(|s| s.to_string()),
            enrolled_at_unix: now_unix,
            active_key_id: first_rot
                .map(|r| r.old_key_id.clone())
                .unwrap_or_else(|| "initial".to_string()),
            active_pub_hex: verify_keys[0].clone(),
            ..Default::default()
        },
    };

    let mut changed = false;
    // Track whether the revocation was already durably committed. A rotation
    // envelope co-served in the same response must never be able to abort the
    // save and silently discard a verified revocation (defect D1).
    let mut revocation_persisted = false;
    let mut rotation_applied = false;

    if let Some(ref rev) = update.revocation {
        let msg = rev.canonical_sign_payload();
        let sig_ok = verify_keys
            .iter()
            .any(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &rev.signature_hex));
        if !sig_ok {
            return Err("invalid_revocation_ed25519_signature".to_string());
        }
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

        if let Some(start_idx) = chain
            .iter()
            .position(|r| r.old_key_id == cand.active_key_id)
        {
            for rot in &chain[start_idx..] {
                let mut step_keys = cand.trusted_public_keys(now_unix);
                for k in &verify_keys {
                    if !step_keys.contains(k) && !cand.revoked_key_ids.contains(&cand.active_key_id)
                    {
                        step_keys.push(k.clone());
                    }
                }
                let msg = rot.canonical_sign_payload();
                let sig_ok = step_keys
                    .iter()
                    .any(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &rot.signature_hex));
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
            // At-least-once delivery: the agent already sits on `new_key_id`
            // (either the single rotation or the tip/suffix of a rotation chain).
            let msg = applied_rot.canonical_sign_payload();
            let sig_ok = verify_keys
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

/// Apply one receipt from `main.rs` into the poller's authoritative high-water state (P0 #1, P0 #2).
#[allow(clippy::too_many_arguments)]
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
                        let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                        log::info!(
                            "cloud_control: committed applied bundle {bundle_id} v{version} to durable anti-rollback state"
                        );
                    }
                    Err(e) => {
                        log::error!(
                            "cloud_control: bundle {bundle_id} v{version} applied but durable anti-rollback commit failed: {e}"
                        );
                    }
                }
            } else {
                // P0 #1: Never advance version or ETag on failed policy application.
                pending_apply.pending_bundle_version = None;
                pending_apply.pending_bundle_etag = None;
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
                        let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                        log::info!(
                            "cloud_control: committed ShunDelta {delta_id} v{version} ({applied_entries}/{total_entries} CIDRs applied)"
                        );
                    }
                    Err(e) => {
                        log::error!(
                            "cloud_control: ShunDelta {delta_id} v{version} applied but durable commit failed: {e}"
                        );
                    }
                }
            }
            ShunApplyStatus::Deferred => {
                // P0 #2: XDP disabled or Emergency Disarm active -> DEFERRED, never mark applied.
                pending_apply.pending_shun_version = None;
                pending_apply.pending_shun_etag = None;
                let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                log::warn!(
                    "cloud_control: ShunDelta {delta_id} v{version} DEFERRED (XDP disabled or Emergency Disarm active); version & ETag NOT advanced"
                );
            }
            ShunApplyStatus::PartialFailed => {
                // P0 #2: Partial CIDR failure -> do NOT advance version/ETag so delta can be retried.
                pending_apply.pending_shun_version = None;
                pending_apply.pending_shun_etag = None;
                let _ = persist_pending_apply_state(pending_apply_path, pending_apply);
                log::error!(
                    "cloud_control: ShunDelta {delta_id} v{version} PARTIAL FAILURE ({applied_entries}/{total_entries} CIDRs); version & ETag NOT advanced"
                );
            }
        },
    }
}

fn run_poller(
    client: ControlHttpClient,
    cfg: CloudControl,
    updates_tx: SyncSender<ControlPlaneUpdate>,
    ack_rx: Receiver<CommandAck>,
    receipt_rx: Receiver<ApplyReceipt>,
    digest_rx: Receiver<crate::net_sketch::NetworkTelemetryDigest>,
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

    // P0 #5: Fail-closed state loading — NEVER silently turn corrupted state into empty state!
    let mut state_degraded = false;
    let mut anti_rollback = match load_anti_rollback_state_strict(&anti_rollback_path) {
        Ok(st) => st,
        Err(e) => {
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

    // Finding #3: Fail-closed FleetIdentityState loading (corrupted file MUST NOT degrade to None).
    let fleet_id_path = crate::stage3_hardening::FleetIdentityState::derive_path(replay_ref)
        .unwrap_or_else(|| state_dir.join("cloud_fleet_identity.json"));
    let mut fleet_identity = match crate::stage3_hardening::FleetIdentityState::load_strict(
        &fleet_id_path,
    ) {
        Ok(fi) => Some(fi),
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => None,
        Err(e) => {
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
        } else if trusted_pub_hex.is_none() {
            let now_init = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if let Some(k) = fi.trusted_public_keys(now_init).into_iter().next() {
                trusted_pub_hex = Some(k);
            }
        }
    }
    let mut digest_deadletter: crate::blind_spots::DurableSpool<
        crate::net_sketch::NetworkTelemetryDigest,
    > = crate::blind_spots::DurableSpool::open(Some(digest_deadletter_path), 256);
    let mut digest_backoff_ticks: u32 = 0;
    let mut digest_consecutive_failures: u32 = 0;
    let mut dropped_digests: u64 = 0;
    let mut warned_http_key_refusal = false;

    loop {
        // 0. Drain apply receipts from main.rs FIRST so committed versions/ETags are up to date (P0 #1, P0 #2).
        while let Ok(rcpt) = receipt_rx.try_recv() {
            apply_receipt(
                rcpt,
                &mut last_etag,
                &mut last_bundle_version,
                &mut last_shun_etag,
                &mut last_shun_version,
                &mut anti_rollback,
                &anti_rollback_path,
                &mut pending_apply,
                &pending_apply_path,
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
            if let Err(e) = command_inbox.mark_completed(&ack, now_ack) {
                log::error!(
                    "cloud_control: command inbox mark_completed failed for {}: {e}",
                    ack.command_id
                );
            }
            in_flight_cmd_ids.remove(&ack.command_id);
            if let Err(e) = ack_journal.enqueue(ack) {
                log::error!("cloud_control: transactional ACK journal enqueue failed: {e}");
            }
        }
        flush_ack_journal(
            &client,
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
        if trusted_pub_hex.is_none() && !node_was_revoked {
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
                                    trusted_pub_hex = Some(clean);
                                    log::info!(
                                        "cloud_control: pinned WardenCloud Ed25519 signing key"
                                    );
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
                        Ok((200, body)) => match verify_and_parse_bundle_scoped_with_keys(
                            &verify_keys,
                            cfg.tenant_id.as_deref(),
                            cfg.scope_id.as_deref(),
                            last_bundle_version,
                            &body,
                        ) {
                            Ok(vb) => {
                                let next_etag = format!("\"{}\"", vb.sha256_hex);
                                let next_ver = vb.version;
                                // Persist PENDING state BEFORE handoff; do NOT advance high-water version yet!
                                let mut next_pending = pending_apply.clone();
                                next_pending.pending_bundle_version = Some(next_ver);
                                next_pending.pending_bundle_etag = Some(next_etag);
                                if let Err(e) =
                                    persist_pending_apply_state(&pending_apply_path, &next_pending)
                                {
                                    log::error!("cloud_control: failed to persist pending bundle v{next_ver}: {e}; deferring");
                                } else {
                                    match updates_tx.try_send(ControlPlaneUpdate::Bundle(vb)) {
                                        Ok(()) => {
                                            pending_apply = next_pending;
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
                                log::error!("cloud_control: REJECTED untrusted policy bundle: {e}");
                            }
                        },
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
                                now_unix,
                                &body,
                            ) {
                                Ok(cmds) => {
                                    for cmd in cmds {
                                        if seen_cmd_set.contains(&cmd.id) {
                                            log::debug!(
                                                "cloud_control: skipping replayed command_id {}",
                                                cmd.id
                                            );
                                            continue;
                                        }
                                        // P0 #7: Prune ONLY expired replay entries (never evict unexpired IDs).
                                        prune_expired_replay_entries(
                                            &mut seen_cmd_queue,
                                            &mut seen_cmd_set,
                                            now_unix,
                                        );
                                        if seen_cmd_queue.len() >= MAX_SEEN_COMMANDS {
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
                                        // P0 #6: Persist replay ledger durably BEFORE sending command for execution.
                                        let mut cand_q = seen_cmd_queue.clone();
                                        cand_q.push_back((cmd.id.clone(), cmd.expires_at_unix));
                                        if let Err(e) = persist_replay_ledger_strict(
                                            &effective_replay_path,
                                            &cand_q,
                                        ) {
                                            log::error!(
                                                "cloud_control: CRITICAL failed to persist replay ledger BEFORE executing command {}: {e}; command REFUSED fail-closed",
                                                cmd.id
                                            );
                                            break;
                                        }
                                        let cmd_id = cmd.id.clone();
                                        seen_cmd_set.insert(cmd_id.clone());
                                        seen_cmd_queue = cand_q;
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

        // 6. Poll Ed25519-verified Ephemeral Shun Deltas (P0 #2: PENDING until Applied receipt!).
        let node_revoked_for_shun = fleet_identity.as_ref().is_some_and(|fi| fi.node_revoked);
        if !state_degraded && !node_revoked_for_shun && pending_apply.pending_shun_version.is_none()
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
                    Ok((200, body)) => match verify_and_parse_shun_delta_scoped_with_keys(
                        &verify_keys,
                        cfg.tenant_id.as_deref(),
                        last_shun_version,
                        &body,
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
                                match updates_tx.try_send(ControlPlaneUpdate::ShunDelta(delta)) {
                                    Ok(()) => {
                                        pending_apply = next_pending;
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
                    },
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

        // Sleep in small slices so ACKs and apply receipts are processed immediately.
        let mut waited = Duration::ZERO;
        while waited < poll_interval {
            while let Ok(rcpt) = receipt_rx.try_recv() {
                apply_receipt(
                    rcpt,
                    &mut last_etag,
                    &mut last_bundle_version,
                    &mut last_shun_etag,
                    &mut last_shun_version,
                    &mut anti_rollback,
                    &anti_rollback_path,
                    &mut pending_apply,
                    &pending_apply_path,
                );
            }
            if let Ok(ack) = ack_rx.recv_timeout(Duration::from_millis(250)) {
                if ack
                    .command_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    let now_ack = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    if let Err(e) = command_inbox.mark_completed(&ack, now_ack) {
                        log::error!(
                            "cloud_control: command inbox mark_completed failed for {}: {e}",
                            ack.command_id
                        );
                    }
                    in_flight_cmd_ids.remove(&ack.command_id);
                    if let Err(e) = ack_journal.enqueue(ack) {
                        log::error!("cloud_control: ACK journal enqueue failed: {e}");
                    }
                    flush_ack_journal(
                        &client,
                        &mut ack_journal,
                        MAX_ACK_RETRIES,
                        MAX_DEADLETTER_REPLAY_CYCLES,
                    );
                }
            }
            waited += Duration::from_millis(250);
        }
    }
}

/// Persistent anti-rollback high-water marks stored on disk across restarts (WZ-06, P0 #5).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AntiRollbackState {
    #[serde(default)]
    last_bundle_version: Option<i64>,
    #[serde(default)]
    last_shun_version: Option<u64>,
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(e),
                )
            })?;
        }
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(e),
                )
            })?;
        }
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

/// Transactional ACK delivery loop operating on the single-file [`AckJournal`] (P0 #8).
fn flush_ack_journal(
    client: &ControlHttpClient,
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
        let idem_key = crate::stage3_hardening::compute_idempotency_key("ack", body.as_bytes());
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
                    if let Some((old, _)) = q.pop_front() {
                        set.remove(&old);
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::blind_spots::SpoolError::Persistence(
                    crate::blind_spots::AtomicWriteError::PreRename(e),
                )
            })?;
        }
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
        if !wire.scope_id.is_empty() && wire.scope_id != want_scope {
            anyhow::bail!(
                "bundle {} scope_id mismatch (got '{}', expected '{}'); refusing out-of-scope bundle",
                wire.id,
                wire.scope_id,
                want_scope
            );
        }
    }
    if let Some(prev_ver) = last_applied_version {
        if wire.version < prev_ver {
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

    let raw_exc = extract_raw_json_field(body_str, "exceptions_json").unwrap_or_else(|| {
        serde_json::to_string(&wire.exceptions_json).unwrap_or_else(|_| "[]".into())
    });
    let computed = compute_bundle_digest(
        &wire.tenant_id,
        wire.version,
        &wire.scope_type,
        &wire.scope_id,
        &wire.rules_toml,
        &wire.ioc_csv,
        &raw_exc,
    );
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
    Ok(VerifiedBundle {
        bundle_id: wire.id,
        tenant_id: wire.tenant_id,
        version: wire.version,
        scope_type: wire.scope_type,
        scope_id: wire.scope_id,
        sha256_hex: computed,
        rules_toml: wire.rules_toml,
        ioc_csv: wire.ioc_csv,
        exceptions_json: wire.exceptions_json,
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
    verify_and_parse_commands_with_keys(&[pub_hex.to_string()], expected_node_id, now_unix, body)
}

fn verify_and_parse_commands_with_keys(
    trusted_keys: &[String],
    expected_node_id: Option<&str>,
    now_unix: i64,
    body: &[u8],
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
    let list: WireCommandList = serde_json::from_slice(body)?;
    let mut out = Vec::new();
    for cmd in list.commands {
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
        let sign_msg = format!(
            "{}|{}|{}|{}|{}",
            cmd.id,
            cmd.node_id,
            cmd.action,
            cmd.payload_sha256.to_ascii_lowercase(),
            exp_unix
        );
        if !trusted_keys
            .iter()
            .any(|pk| verify_ed25519_hex(pk, sign_msg.as_bytes(), &cmd.signature_ed25519))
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
                if ip.is_empty() {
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
                if ip.is_empty() {
                    continue;
                }
                RemoteAction::UnquarantineIp { ip }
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
        if wire.version < prev_ver {
            anyhow::bail!(
                "shun-delta {} version rollback rejected (got v{}, last applied v{prev_ver})",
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
    let expected_digest = compute_shun_delta_digest(&wire.tenant_id, wire.version, &wire.entries);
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
    let mut out = Vec::with_capacity(wire.entries.len());
    for e in wire.entries.into_iter().take(256) {
        let parsed = crate::xdp::parse_cidr(&e.cidr)?;
        let ttl = e.ttl_secs.clamp(60, 3600);
        out.push((parsed, ttl, e.reason));
    }
    Ok(VerifiedShunDelta {
        id: wire.id,
        tenant_id: wire.tenant_id,
        version: wire.version,
        entries: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_timestamps_accurately() {
        assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_unix("2026-12-04T12:30:45.123456Z"),
            Some(1796387445)
        );
        assert_eq!(
            parse_rfc3339_unix("2026-12-04T16:00:45+03:30"),
            Some(1796387445)
        );
        assert!(parse_rfc3339_unix("not-a-timestamp").is_none());
    }

    #[test]
    fn ed25519_verification_matches_rfc8032_test_vector() {
        // RFC 8032 §7.1 Test Vector 1
        let pub_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_ed25519_hex(pub_hex, b"", sig_hex));
        assert!(!verify_ed25519_hex(pub_hex, b"tampered", sig_hex));
    }

    #[test]
    fn extracts_raw_exceptions_json_and_verifies_bundle_digest() {
        let raw_json = r#"{"id":"b1","tenant_id":"t1","version":2,"scope_type":"tenant","scope_id":"","rules_toml":"[[rules]]\nid=\"R1\"","ioc_csv":"ip,198.51.100.9,apt,T1071","exceptions_json":[{"id":"EX1"}],"sha256_hex":"x","signature_ed25519":"y","public_key_ed25519":"z","active":true}"#;
        let exc = extract_raw_json_field(raw_json, "exceptions_json").expect("extract");
        assert_eq!(exc, r#"[{"id":"EX1"}]"#);
        let d1 = compute_bundle_digest(
            "t1",
            2,
            "tenant",
            "",
            "[[rules]]\nid=\"R1\"",
            "ip,198.51.100.9,apt,T1071",
            &exc,
        );
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn chunked_http_response_decodes_cleanly() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (code, body) = parse_http_response(resp).expect("parse chunked");
        assert_eq!(code, 200);
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn tls_identity_suppresses_sni_for_ip_literals() {
        assert_eq!(
            tls_identity_for_origin("10.0.0.5", Some("ctrl.example.com")),
            "10.0.0.5"
        );
        assert_eq!(
            tls_identity_for_origin("fe80::1%eth0", Some("ctrl.example.com")),
            "fe80::1%eth0"
        );
        assert_eq!(
            tls_identity_for_origin("cloud.example.com", Some("override.example.com")),
            "override.example.com"
        );
    }

    #[test]
    fn shun_delta_digest_is_deterministic_and_rejects_tamper() {
        let entries = vec![WireShunEntry {
            cidr: "203.0.113.10".into(),
            ttl_secs: 300,
            reason: "swarm_correlator_nodes=2".into(),
        }];
        let d1 = compute_shun_delta_digest("t1", 1, &entries);
        assert_eq!(d1.len(), 64);

        let body = serde_json::json!({
            "id": "shun-1",
            "tenant_id": "t1",
            "version": 1,
            "entries": [{"cidr": "203.0.113.10", "ttl_secs": 300, "reason": "swarm_correlator_nodes=2"}],
            "sha256_hex": "0000000000000000000000000000000000000000000000000000000000000000",
            "signature_ed25519": "00",
            "public_key_ed25519": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        })
        .to_string();
        assert!(verify_and_parse_shun_delta(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            body.as_bytes()
        )
        .is_err());
    }

    #[test]
    fn replay_ledger_persists_and_reloads_atomically() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("warden-replay-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict test dir");
        let path = dir.join("replay.log");
        let mut q = VecDeque::new();
        q.push_back(("cmd-1".to_string(), 1_700_000_000));
        q.push_back(("cmd-2".to_string(), 1_700_000_001));
        persist_replay_ledger(Some(&path), &q);
        let (loaded_q, loaded_set) = load_replay_ledger(Some(&path), 16);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded_q.len(), 2);
        assert!(loaded_set.contains("cmd-1"));
        assert!(loaded_set.contains("cmd-2"));
    }

    #[test]
    fn verify_and_parse_commands_fails_closed_without_node_id() {
        let err = verify_and_parse_commands("00".repeat(32).as_str(), None, 1_700_000_000, b"{}")
            .unwrap_err();
        assert!(err.to_string().contains("node_id"), "{err}");
        let err2 =
            verify_and_parse_commands("00".repeat(32).as_str(), Some("  "), 1_700_000_000, b"{}")
                .unwrap_err();
        assert!(err2.to_string().contains("node_id"), "{err2}");
    }

    #[test]
    fn anti_rollback_and_replay_ledger_persist_and_refuse_symlink() {
        let dir = std::env::temp_dir().join(format!("warden_wz06_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // WZ-06: Anti-rollback persistence
        let ar_path = dir.join("cloud_anti_rollback.json");
        let st = AntiRollbackState {
            last_bundle_version: Some(42),
            last_shun_version: Some(99),
        };
        persist_anti_rollback_state(Some(&ar_path), &st);
        let loaded = load_anti_rollback_state(Some(&ar_path));
        assert_eq!(loaded, st);

        // WZ-08: symlinked anti-rollback state refused
        let sym_ar = dir.join("sym_ar.json");
        std::os::unix::fs::symlink(&ar_path, &sym_ar).unwrap();
        assert_eq!(
            load_anti_rollback_state(Some(&sym_ar)),
            AntiRollbackState::default()
        );

        // WZ-05 + WZ-08: timestamped replay ledger round-trip & symlink refusal
        let rl_path = dir.join("replay.txt");
        let mut q = VecDeque::new();
        q.push_back(("cmd-alpha".to_string(), 1_700_000_001));
        q.push_back(("cmd-beta".to_string(), 1_700_000_002));
        persist_replay_ledger(Some(&rl_path), &q);
        let (lq, lset) = load_replay_ledger(Some(&rl_path), 100);
        assert_eq!(lq.len(), 2);
        assert!(lset.contains("cmd-alpha"));
        assert!(lset.contains("cmd-beta"));
        assert_eq!(lq[0], ("cmd-alpha".to_string(), 1_700_000_001));

        let sym_rl = dir.join("sym_replay.txt");
        std::os::unix::fs::symlink(&rl_path, &sym_rl).unwrap();
        let (sq, sset) = load_replay_ledger(Some(&sym_rl), 100);
        assert!(sq.is_empty() && sset.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_1_2_bundle_and_shun_advance_only_after_successful_apply_receipt() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("warden_p0_12_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let ar_path = dir.join("cloud_anti_rollback.json");
        let pa_path = dir.join("cloud_pending_apply.json");
        let mut last_etag = None;
        let mut last_bver = None;
        let mut last_setag = None;
        let mut last_sver = None;
        let mut ar = AntiRollbackState::default();
        let mut pa = PendingApplyState::default();

        // 1. Failed bundle apply must NOT advance version or ETag
        apply_receipt(
            ApplyReceipt::Bundle {
                bundle_id: "b1".into(),
                version: 10,
                etag: "\"hash10\"".into(),
                succeeded: false,
                error: Some("invalid toml".into()),
            },
            &mut last_etag,
            &mut last_bver,
            &mut last_setag,
            &mut last_sver,
            &mut ar,
            &ar_path,
            &mut pa,
            &pa_path,
        );
        assert_eq!(last_bver, None);
        assert_eq!(last_etag, None);
        assert_eq!(ar.last_bundle_version, None);

        // 2. Successful bundle apply commits version, ETag, and disk anti-rollback
        apply_receipt(
            ApplyReceipt::Bundle {
                bundle_id: "b1".into(),
                version: 10,
                etag: "\"hash10\"".into(),
                succeeded: true,
                error: None,
            },
            &mut last_etag,
            &mut last_bver,
            &mut last_setag,
            &mut last_sver,
            &mut ar,
            &ar_path,
            &mut pa,
            &pa_path,
        );
        assert_eq!(last_bver, Some(10));
        assert_eq!(last_etag.as_deref(), Some("\"hash10\""));
        assert_eq!(
            load_anti_rollback_state_strict(&ar_path)
                .unwrap()
                .last_bundle_version,
            Some(10)
        );

        // 3. Deferred & PartialFailed ShunDelta must NOT advance version or ETag
        for st in [ShunApplyStatus::Deferred, ShunApplyStatus::PartialFailed] {
            apply_receipt(
                ApplyReceipt::ShunDelta {
                    delta_id: "s1".into(),
                    version: 7,
                    etag: "\"shun-v7\"".into(),
                    status: st,
                    applied_entries: 1,
                    total_entries: 2,
                },
                &mut last_etag,
                &mut last_bver,
                &mut last_setag,
                &mut last_sver,
                &mut ar,
                &ar_path,
                &mut pa,
                &pa_path,
            );
            assert_eq!(last_sver, None);
            assert_eq!(last_setag, None);
        }

        // 4. Applied ShunDelta commits version & ETag durably
        apply_receipt(
            ApplyReceipt::ShunDelta {
                delta_id: "s1".into(),
                version: 7,
                etag: "\"shun-v7\"".into(),
                status: ShunApplyStatus::Applied,
                applied_entries: 2,
                total_entries: 2,
            },
            &mut last_etag,
            &mut last_bver,
            &mut last_setag,
            &mut last_sver,
            &mut ar,
            &ar_path,
            &mut pa,
            &pa_path,
        );
        assert_eq!(last_sver, Some(7));
        assert_eq!(last_setag.as_deref(), Some("\"shun-v7\""));
        assert_eq!(
            load_anti_rollback_state_strict(&ar_path)
                .unwrap()
                .last_shun_version,
            Some(7)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_5_6_7_8_corrupted_state_ttl_pruning_and_transactional_ack_journal() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("warden_p0_5678_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // P0 #5: Zero-byte & broken JSON anti-rollback must fail closed (not empty first-run)
        let zero_ar = dir.join("zero_ar.json");
        std::fs::write(&zero_ar, b"").unwrap();
        assert!(matches!(
            load_anti_rollback_state_strict(&zero_ar),
            Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
        ));
        let bad_ar = dir.join("bad_ar.json");
        std::fs::write(&bad_ar, b"{broken").unwrap();
        assert!(matches!(
            load_anti_rollback_state_strict(&bad_ar),
            Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
        ));

        // P0 #7: Replay pruning NEVER evicts unexpired entries
        let mut q = VecDeque::new();
        let mut set = HashSet::new();
        q.push_back(("expired-cmd".to_string(), 1000));
        set.insert("expired-cmd".to_string());
        q.push_back(("active-cmd".to_string(), 5000));
        set.insert("active-cmd".to_string());
        prune_expired_replay_entries(&mut q, &mut set, 2000);
        assert!(!set.contains("expired-cmd"));
        assert!(set.contains("active-cmd"));
        assert_eq!(q.len(), 1);

        // P0 #8: Single-file transactional AckJournal Outbox <-> Dead-Letter with bounded replay
        let j_path = dir.join("cloud_ack_journal.json");
        let mut j = AckJournal::open_strict(j_path.clone(), 4, 16).unwrap();
        j.enqueue(CommandAck {
            command_id: "cmd-1".into(),
            succeeded: true,
            summary: "ok".into(),
        })
        .unwrap();
        j.move_front_to_deadletter().unwrap();
        assert_eq!(j.active_len(), 0);
        assert_eq!(j.dead_letter_len(), 1);

        // Reload from disk -> dead-letter preserved atomically
        let mut j2 = AckJournal::open_strict(j_path.clone(), 4, 16).unwrap();
        assert_eq!(j2.active_len(), 0);
        assert_eq!(j2.dead_letter_len(), 1);

        // Promote dead-letter with max_replay_cycles = 2 -> stops after 2 cycles (no infinite loop)
        for _ in 0..2 {
            assert_eq!(j2.promote_deadletter_bounded(4, 2).unwrap(), 1);
            assert_eq!(j2.active_len(), 1);
            j2.move_front_to_deadletter().unwrap();
        }
        assert_eq!(j2.promote_deadletter_bounded(4, 2).unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_9_poison_400_classified_permanent_and_backoff_scales_with_jitter() {
        assert!(is_permanent_http_error(400));
        assert!(is_permanent_http_error(422));
        assert!(!is_permanent_http_error(429));
        assert!(!is_permanent_http_error(500));
        assert!(!is_permanent_http_error(503));

        let b1 = compute_backoff_ticks(1, 0);
        let b2 = compute_backoff_ticks(2, 1);
        let b4 = compute_backoff_ticks(4, 2);
        assert!(b1 >= 1 && b2 > b1 && b4 <= 16);
    }

    #[test]
    fn finding_1_digest_stays_in_primary_queue_when_deadletter_persist_fails() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("warden_f1_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let primary_dir = dir.join("primary");
        let ro_dl_dir = dir.join("readonly_dl");
        std::fs::create_dir_all(&primary_dir).unwrap();
        std::fs::create_dir_all(&ro_dl_dir).unwrap();
        std::fs::set_permissions(&primary_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut primary = crate::blind_spots::DurableSpool::<
            crate::net_sketch::NetworkTelemetryDigest,
        >::open_strict(primary_dir.join("digests.jsonl"), 16)
        .unwrap();
        let mut deadletter = crate::blind_spots::DurableSpool::<
            crate::net_sketch::NetworkTelemetryDigest,
        >::open_strict(ro_dl_dir.join("deadletter.jsonl"), 16)
        .unwrap();

        let digest = crate::net_sketch::NetworkTelemetryDigest {
            node_id: "node-1".into(),
            hostname: "host-1".into(),
            collected_at_unix: 1_700_000_000,
            interval_secs: 60,
            xdp: crate::net_sketch::XdpDigestStats::default(),
            top_talkers: Vec::new(),
            flow_edges: Vec::new(),
            flood_suspect_ips: Vec::new(),
        };
        primary.try_push_back(digest.clone()).unwrap();
        assert_eq!(primary.len(), 1);

        // Lock dead-letter directory read-only to simulate disk/permission failure.
        std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let res = archive_poison_digest(&mut primary, &mut deadletter, digest.clone());
        assert!(
            res.is_err(),
            "dead-letter write into read-only dir must fail"
        );
        assert_eq!(
            primary.len(),
            1,
            "digest MUST remain in primary queue when dead-letter persistence fails"
        );
        assert_eq!(deadletter.len(), 0);

        // Restore write permission -> archive succeeds and removes from primary queue.
        std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        archive_poison_digest(&mut primary, &mut deadletter, digest).unwrap();
        assert_eq!(primary.len(), 0);
        assert_eq!(deadletter.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn d1_revoked_identity_stops_fleet_security_polling() {
        use crate::stage3_hardening::FleetIdentityState;

        let mut fi = FleetIdentityState {
            active_key_id: "key-1".to_string(),
            active_pub_hex: "a".repeat(64),
            previous_key_id: Some("initial".to_string()),
            previous_pub_hex: Some("b".repeat(64)),
            grace_until_unix: 10_000,
            ..Default::default()
        };
        let pinned = Some("c".repeat(64));

        // A healthy identity with a pinned key keeps polling for rotation.
        assert!(should_poll_fleet_security(
            &Some(fi.clone()),
            &pinned,
            1_000
        ));

        // Once revoked the identity trusts no key; polling must stop even though
        // the loop may have re-pinned a server key in the same tick. Before the
        // fix this tick logged `no_trusted_verification_key_available` every
        // interval, forever.
        fi.node_revoked = true;
        assert!(fi.trusted_public_keys(1_000).is_empty());
        assert!(!should_poll_fleet_security(&Some(fi), &pinned, 1_000));

        // First run (no identity yet) with a pinned key still polls; with
        // neither, there is nothing to poll for.
        assert!(should_poll_fleet_security(&None, &pinned, 1_000));
        assert!(!should_poll_fleet_security(&None, &None, 1_000));
    }

    #[test]
    fn finding_3_fleet_identity_fail_closed_and_live_signed_rotation_revocation() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!("warden_f3_fleet_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Part A: Corrupted FleetIdentityState MUST fail-closed (never silently None).
        let corrupt_path = dir.join("corrupt_fleet.json");
        std::fs::write(&corrupt_path, b"{not-valid-json").unwrap();
        assert!(matches!(
            crate::stage3_hardening::FleetIdentityState::load_strict(&corrupt_path),
            Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
        ));

        // Part B: Generate a real Ed25519 keypair via openssl and test live signed rotation + revocation.
        let key1_pem = dir.join("k1.pem");
        let key2_pem = dir.join("k2.pem");
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key1_pem)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key2_pem)
            .status()
            .unwrap()
            .success());

        let extract_pub_hex = |pem: &std::path::Path| -> String {
            let out = Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(pem)
                .args(["-pubout", "-outform", "DER"])
                .output()
                .unwrap();
            assert!(out.status.success());
            // SubjectPublicKeyInfo DER for Ed25519 is 44 bytes; last 32 bytes are raw public key.
            let raw = &out.stdout[out.stdout.len() - 32..];
            hex(raw)
        };
        let sign_msg_hex = |pem: &std::path::Path, msg: &str| -> String {
            let msg_path = dir.join("msg.bin");
            let sig_path = dir.join("sig.bin");
            std::fs::write(&msg_path, msg.as_bytes()).unwrap();
            assert!(Command::new("openssl")
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(pem)
                .args(["-rawin", "-in"])
                .arg(&msg_path)
                .arg("-out")
                .arg(&sig_path)
                .status()
                .unwrap()
                .success());
            let sig_bytes = std::fs::read(&sig_path).unwrap();
            hex(&sig_bytes)
        };

        let pub1 = extract_pub_hex(&key1_pem);
        let pub2 = extract_pub_hex(&key2_pem);
        let fleet_path = dir.join("cloud_fleet_identity.json");
        let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-alpha".into(),
            tenant_id: "tenant-1".into(),
            scope_id: Some("prod".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "key-1".into(),
            active_pub_hex: pub1.clone(),
            ..Default::default()
        });
        let mut trusted_pub = Some(pub1.clone());

        // Unsigned/forged rotation MUST be rejected without mutating state.
        let forged_rot = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "key-1".into(),
            new_key_id: "key-2".into(),
            new_pub_hex: pub2.clone(),
            grace_secs: 3600,
            issued_at_unix: 1_700_000_100,
            signature_hex: "00".repeat(64),
        };
        assert!(apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-alpha"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_100,
            &FleetSecurityUpdate {
                rotation: Some(forged_rot),
                revocation: None,
                ..Default::default()
            },
        )
        .is_err());
        assert_eq!(trusted_pub.as_deref(), Some(pub1.as_str()));

        // Validly signed rotation succeeds and persists to disk.
        let mut valid_rot = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "key-1".into(),
            new_key_id: "key-2".into(),
            new_pub_hex: pub2.clone(),
            grace_secs: 3600,
            issued_at_unix: 1_700_000_100,
            signature_hex: String::new(),
        };
        valid_rot.signature_hex = sign_msg_hex(&key1_pem, &valid_rot.canonical_sign_payload());
        assert!(apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-alpha"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_100,
            &FleetSecurityUpdate {
                rotation: Some(valid_rot.clone()),
                revocation: None,
                ..Default::default()
            },
        )
        .unwrap());
        assert_eq!(trusted_pub.as_deref(), Some(pub2.as_str()));
        let reloaded =
            crate::stage3_hardening::FleetIdentityState::load_strict(&fleet_path).unwrap();
        assert_eq!(reloaded.active_key_id, "key-2");
        assert_eq!(reloaded.active_pub_hex, pub2);

        // D2: the server re-serves the same rotation on every poll. Once the
        // agent is already on key-2 (and key-1 is still inside its grace
        // window so the signature verifies), the repeat is a benign no-op —
        // not an error, not a state change.
        assert!(!apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-alpha"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_101,
            &FleetSecurityUpdate {
                rotation: Some(crate::stage3_hardening::KeyRotationEnvelope {
                    old_key_id: "key-1".into(),
                    new_key_id: "key-2".into(),
                    new_pub_hex: pub2.clone(),
                    grace_secs: 3600,
                    issued_at_unix: 1_700_000_100,
                    signature_hex: sign_msg_hex(&key1_pem, &valid_rot.canonical_sign_payload()),
                }),
                revocation: None,
                ..Default::default()
            },
        )
        .expect("a repeat of an already-applied rotation is benign"));
        assert_eq!(fleet_id.as_ref().unwrap().active_key_id, "key-2");

        // D1: a verified revocation must survive a rotation that is rejected in
        // the same response. Before the fix the rotation error returned first
        // and the revocation was never persisted.
        let d1_path = dir.join("cloud_fleet_identity_d1.json");
        let mut d1_id = Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-beta".into(),
            tenant_id: "tenant-1".into(),
            scope_id: Some("prod".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "key-1".into(),
            active_pub_hex: pub1.clone(),
            ..Default::default()
        });
        let mut d1_trusted = Some(pub1.clone());
        let mut revoke_key = crate::stage3_hardening::RevocationEnvelope {
            revoke_key_id: Some("key-1".into()),
            revoke_node_id: None,
            reason: "key_compromise".into(),
            issued_at_unix: 1_700_000_300,
            signature_hex: String::new(),
        };
        revoke_key.signature_hex = sign_msg_hex(&key1_pem, &revoke_key.canonical_sign_payload());
        let mut bogus_rot = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "not-the-active-key".into(),
            new_key_id: "key-9".into(),
            new_pub_hex: pub2.clone(),
            grace_secs: 60,
            issued_at_unix: 1_700_000_300,
            signature_hex: String::new(),
        };
        bogus_rot.signature_hex = sign_msg_hex(&key1_pem, &bogus_rot.canonical_sign_payload());
        let d1_res = apply_signed_fleet_security_update(
            &mut d1_id,
            &d1_path,
            &mut d1_trusted,
            Some("node-beta"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_300,
            &FleetSecurityUpdate {
                rotation: Some(bogus_rot),
                revocation: Some(revoke_key),
                ..Default::default()
            },
        );
        assert!(d1_res.is_err(), "the rejected rotation is still an error");
        let d1_reloaded = crate::stage3_hardening::FleetIdentityState::load_strict(&d1_path)
            .expect("the verified revocation was persisted before the rotation failed");
        assert!(d1_reloaded.revoked_key_ids.contains("key-1"));
        assert!(d1_trusted.is_none(), "a revoked active key yields no trust");

        // Validly signed node revocation (signed by rotated key-2) persists node_revoked=true & clears trusted_pub.
        let mut valid_rev = crate::stage3_hardening::RevocationEnvelope {
            revoke_key_id: None,
            revoke_node_id: Some("node-alpha".into()),
            reason: "compromised_host".into(),
            issued_at_unix: 1_700_000_200,
            signature_hex: String::new(),
        };
        valid_rev.signature_hex = sign_msg_hex(&key2_pem, &valid_rev.canonical_sign_payload());
        assert!(apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-alpha"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_200,
            &FleetSecurityUpdate {
                rotation: None,
                revocation: Some(valid_rev),
                ..Default::default()
            },
        )
        .unwrap());
        assert!(fleet_id.as_ref().unwrap().node_revoked);
        assert!(trusted_pub.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finding_4_durable_command_inbox_crash_recovery_lifecycle() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("warden_f4_inbox_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let inbox_path = dir.join("cloud_command_inbox.json");
        let cmd1 = VerifiedCommand {
            id: "cmd-crash-1".into(),
            node_id: "node-1".into(),
            expires_at_unix: 2_000_000_000,
            action: RemoteAction::QuarantineIp {
                ip: "203.0.113.42".into(),
                ttl_secs: 600,
            },
        };
        let cmd_expired = VerifiedCommand {
            id: "cmd-expired-2".into(),
            node_id: "node-1".into(),
            expires_at_unix: 1_500_000_000,
            action: RemoteAction::ReloadPolicy,
        };

        // 1. Record commands as RECEIVED before crash (simulating crash right after replay ledger commit).
        {
            let mut inbox = DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
            assert!(inbox.record_received(cmd1.clone(), 1_400_000_000).unwrap());
            assert!(!inbox.record_received(cmd1.clone(), 1_400_000_001).unwrap()); // idempotent
            assert!(inbox
                .record_received(cmd_expired.clone(), 1_400_000_000)
                .unwrap());
            assert_eq!(
                inbox.status_of("cmd-crash-1"),
                Some(CommandInboxStatus::Received)
            );
        }

        // 2. Restart after crash at t=1_600_000_000: cmd_expired emits failure ACK, cmd1 is recovered.
        let mut inbox_restarted = DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
        let stale_acks = inbox_restarted.expire_stale_pending(1_600_000_000).unwrap();
        assert_eq!(stale_acks.len(), 1);
        assert_eq!(stale_acks[0].command_id, "cmd-expired-2");
        assert!(!stale_acks[0].succeeded);
        assert_eq!(
            inbox_restarted.status_of("cmd-expired-2"),
            Some(CommandInboxStatus::Failed)
        );

        let recovered = inbox_restarted.recoverable_commands(1_600_000_000);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0], cmd1);

        // 3. Mark EXECUTING -> simulate second crash -> still recoverable until ACK completes.
        assert!(inbox_restarted
            .mark_executing("cmd-crash-1", 1_600_000_005)
            .unwrap());
        let mut inbox_restarted_2 =
            DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
        assert_eq!(
            inbox_restarted_2.status_of("cmd-crash-1"),
            Some(CommandInboxStatus::Executing)
        );
        assert_eq!(
            inbox_restarted_2.recoverable_commands(1_600_000_010).len(),
            1
        );

        // 4. Mark SUCCEEDED on ACK -> no longer re-dispatched.
        assert!(inbox_restarted_2
            .mark_completed(
                &CommandAck {
                    command_id: "cmd-crash-1".into(),
                    succeeded: true,
                    summary: "quarantined".into(),
                },
                1_600_000_020,
            )
            .unwrap());
        assert_eq!(
            inbox_restarted_2.status_of("cmd-crash-1"),
            Some(CommandInboxStatus::Succeeded)
        );
        assert!(inbox_restarted_2
            .recoverable_commands(1_600_000_025)
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_hop_rotation_chain_and_grace_key_verification_work() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!("warden_multirot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key1_pem = dir.join("k1.pem");
        let key2_pem = dir.join("k2.pem");
        let key3_pem = dir.join("k3.pem");
        for kp in [&key1_pem, &key2_pem, &key3_pem] {
            assert!(Command::new("openssl")
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(kp)
                .status()
                .unwrap()
                .success());
        }
        let extract_pub_hex = |pem: &std::path::Path| -> String {
            let out = Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(pem)
                .args(["-pubout", "-outform", "DER"])
                .output()
                .unwrap();
            assert!(out.status.success());
            hex(&out.stdout[out.stdout.len() - 32..])
        };
        let sign_msg_hex = |pem: &std::path::Path, msg: &[u8]| -> String {
            let msg_path = dir.join("msg.bin");
            let sig_path = dir.join("sig.bin");
            std::fs::write(&msg_path, msg).unwrap();
            assert!(Command::new("openssl")
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(pem)
                .args(["-rawin", "-in"])
                .arg(&msg_path)
                .arg("-out")
                .arg(&sig_path)
                .status()
                .unwrap()
                .success());
            hex(&std::fs::read(&sig_path).unwrap())
        };

        let pub1 = extract_pub_hex(&key1_pem);
        let pub2 = extract_pub_hex(&key2_pem);
        let pub3 = extract_pub_hex(&key3_pem);
        let fleet_path = dir.join("cloud_fleet_identity.json");
        let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-offline".into(),
            tenant_id: "tenant-1".into(),
            scope_id: Some("prod".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "key-1".into(),
            active_pub_hex: pub1.clone(),
            ..Default::default()
        });
        let mut trusted_pub = Some(pub1.clone());

        let mut rot12 = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "key-1".into(),
            new_key_id: "key-2".into(),
            new_pub_hex: pub2.clone(),
            grace_secs: 3600,
            issued_at_unix: 1_700_000_100,
            signature_hex: String::new(),
        };
        rot12.signature_hex = sign_msg_hex(&key1_pem, rot12.canonical_sign_payload().as_bytes());
        let mut rot23 = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "key-2".into(),
            new_key_id: "key-3".into(),
            new_pub_hex: pub3.clone(),
            grace_secs: 3600,
            issued_at_unix: 1_700_000_200,
            signature_hex: String::new(),
        };
        rot23.signature_hex = sign_msg_hex(&key2_pem, rot23.canonical_sign_payload().as_bytes());

        // Offline node caught up across key-1 -> key-2 -> key-3 in a single poll.
        assert!(apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-offline"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_300,
            &FleetSecurityUpdate {
                rotation: Some(rot23.clone()),
                rotations: vec![rot12.clone(), rot23.clone()],
                revocation: None,
            },
        )
        .unwrap());
        assert_eq!(fleet_id.as_ref().unwrap().active_key_id, "key-3");
        assert_eq!(trusted_pub.as_deref(), Some(pub3.as_str()));

        // Trusted keys now contain both key-3 (active) AND key-2 (in-grace), so
        // a bundle signed by key-2 verifies cleanly via _with_keys.
        let verify_keys = trusted_verification_keys(&fleet_id, &trusted_pub, 1_700_000_350);
        assert!(verify_keys.contains(&pub3) && verify_keys.contains(&pub2));

        let digest = compute_bundle_digest("tenant-1", 5, "tenant", "", "", "", "[]");
        let sig_by_k2 = sign_msg_hex(&key2_pem, digest.as_bytes());
        let bundle_json = serde_json::json!({
            "id": "b-grace-1",
            "tenant_id": "tenant-1",
            "version": 5,
            "scope_type": "tenant",
            "scope_id": "",
            "rules_toml": "",
            "ioc_csv": "",
            "exceptions_json": [],
            "sha256_hex": digest,
            "signature_ed25519": sig_by_k2,
            "public_key_ed25519": pub2,
            "active": true
        })
        .to_string();
        let parsed = verify_and_parse_bundle_scoped_with_keys(
            &verify_keys,
            Some("tenant-1"),
            Some("prod"),
            Some(4),
            bundle_json.as_bytes(),
        )
        .expect("bundle signed by in-grace key-2 must verify");
        assert_eq!(parsed.version, 5);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

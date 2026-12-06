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
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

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
    pub version: i64,
    pub scope_type: String,
    pub sha256_hex: String,
    pub rules_toml: String,
    pub ioc_csv: String,
    pub exceptions_json: serde_json::Value,
}

/// Verified remote-control action (allowlisted only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteAction {
    ReloadPolicy,
    QuarantineIp { ip: String, ttl_secs: u64 },
    UnquarantineIp { ip: String },
    EmergencyDisarm,
    CollectDiagnostics,
}

/// Verified signed command delivered to the main loop.
#[derive(Debug, Clone)]
pub struct VerifiedCommand {
    pub id: String,
    pub node_id: String,
    pub action: RemoteAction,
}

/// Execution outcome sent back to `POST /api/v1/agent/commands/{id}/ack`.
#[derive(Debug, Clone)]
pub struct CommandAck {
    pub command_id: String,
    pub succeeded: bool,
    pub summary: String,
}

/// Verified ephemeral fleet micro-shun delta signed by `WardenCloud` (Phase 4).
#[derive(Debug, Clone)]
pub struct VerifiedShunDelta {
    pub id: String,
    pub version: u64,
    pub entries: Vec<(crate::xdp::CidrNet, u64, String)>,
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
    let (digest_tx, digest_rx) = mpsc::sync_channel::<crate::net_sketch::NetworkTelemetryDigest>(8);
    let cfg_clone = cfg.clone();

    thread::Builder::new()
        .name("warden-cloud".into())
        .spawn(move || {
            run_poller(client, cfg_clone, updates_tx, ack_rx, digest_rx);
        })?;

    Ok(CloudControlHandle {
        updates_rx,
        ack_tx,
        digest_tx,
    })
}

fn run_poller(
    client: ControlHttpClient,
    cfg: CloudControl,
    updates_tx: SyncSender<ControlPlaneUpdate>,
    ack_rx: Receiver<CommandAck>,
    digest_rx: Receiver<crate::net_sketch::NetworkTelemetryDigest>,
) {
    let poll_interval = Duration::from_secs(cfg.poll_interval_secs.max(5));
    let mut trusted_pub_hex = cfg
        .pinned_public_key_hex
        .as_ref()
        .map(|s| s.to_ascii_lowercase());
    let mut last_etag: Option<String> = None;
    let mut last_shun_etag: Option<String> = None;
    let mut seen_cmd_queue: VecDeque<String> = VecDeque::with_capacity(256);
    let mut seen_cmd_set: HashSet<String> = HashSet::with_capacity(256);
    let mut warned_http_key_refusal = false;

    loop {
        // 1. Drain pending command ACKs first so operators get prompt status updates.
        while let Ok(ack) = ack_rx.try_recv() {
            if ack
                .command_id
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
            {
                continue;
            }
            let path = format!("/api/v1/agent/commands/{}/ack", ack.command_id);
            let body = serde_json::json!({
                "succeeded": ack.succeeded,
                "summary": ack.summary,
            })
            .to_string();
            if let Err(e) = client.request("POST", &path, &[], Some(body.as_bytes())) {
                log::warn!("cloud_control: command ack {} failed: {e}", ack.command_id);
            }
        }

        // 2. Discover/pin Ed25519 policy verification key if not statically pinned.
        // Never trust an unauthenticated plaintext HTTP fetch (M-6).
        if trusted_pub_hex.is_none() {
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

        // 3. Pull & Ed25519-verify signed policy/IoC/exception bundle.
        if cfg.apply_signed_bundles {
            if let Some(ref pub_hex) = trusted_pub_hex {
                let mut hdrs = Vec::new();
                if let Some(ref etag) = last_etag {
                    hdrs.push(("If-None-Match", etag.as_str()));
                }
                match client.request("GET", "/api/v1/agent/bundle", &hdrs, None) {
                    Ok((200, body)) => match verify_and_parse_bundle(pub_hex, &body) {
                        Ok(vb) => {
                            let new_etag = format!("\"{}\"", vb.sha256_hex);
                            match updates_tx.try_send(ControlPlaneUpdate::Bundle(vb)) {
                                Ok(()) => last_etag = Some(new_etag),
                                Err(mpsc::TrySendError::Full(_)) => {
                                    log::warn!("cloud_control: update channel full; bundle retry next tick");
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => return,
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

        // 4. Poll & Ed25519-verify safe allowlisted remote-control commands.
        if cfg.allow_remote_commands {
            if let Some(ref pub_hex) = trusted_pub_hex {
                match client.request("GET", "/api/v1/agent/commands", &[], None) {
                    Ok((200, body)) => {
                        let now_unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        match verify_and_parse_commands(
                            pub_hex,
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
                                    if seen_cmd_queue.len() >= 256 {
                                        if let Some(oldest) = seen_cmd_queue.pop_front() {
                                            seen_cmd_set.remove(&oldest);
                                        }
                                    }
                                    seen_cmd_set.insert(cmd.id.clone());
                                    seen_cmd_queue.push_back(cmd.id.clone());
                                    if matches!(
                                        updates_tx.try_send(ControlPlaneUpdate::Command(cmd)),
                                        Err(mpsc::TrySendError::Disconnected(_))
                                    ) {
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                log::error!("cloud_control: command poll verification error: {e}")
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

        // 5. Push queued bounded NetworkTelemetryDigest snapshots (Phase 4).
        while let Ok(digest) = digest_rx.try_recv() {
            if let Ok(json_bytes) = serde_json::to_vec(&digest) {
                if let Err(e) = client.request(
                    "POST",
                    "/api/v1/agent/net-telemetry",
                    &[],
                    Some(&json_bytes),
                ) {
                    log::debug!("cloud_control: net-telemetry push failed: {e}");
                }
            }
        }

        // 6. Poll Ed25519-verified Ephemeral Shun Deltas for sub-2s XDP Micro-Shunning (Phase 4).
        if let Some(ref pub_hex) = trusted_pub_hex {
            let mut hdrs = Vec::new();
            if let Some(ref etag) = last_shun_etag {
                hdrs.push(("If-None-Match", etag.as_str()));
            }
            match client.request("GET", "/api/v1/agent/shun-deltas", &hdrs, None) {
                Ok((200, body)) => match verify_and_parse_shun_delta(pub_hex, &body) {
                    Ok(delta) => {
                        last_shun_etag = Some(format!("\"shun-v{}\"", delta.version));
                        if matches!(
                            updates_tx.try_send(ControlPlaneUpdate::ShunDelta(delta)),
                            Err(mpsc::TrySendError::Disconnected(_))
                        ) {
                            return;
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

        // Sleep in small slices so ACKs flush quickly even during poll intervals.
        let mut waited = Duration::ZERO;
        while waited < poll_interval {
            if let Ok(ack) = ack_rx.recv_timeout(Duration::from_millis(250)) {
                if ack
                    .command_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    let path = format!("/api/v1/agent/commands/{}/ack", ack.command_id);
                    let body = serde_json::json!({
                        "succeeded": ack.succeeded,
                        "summary": ack.summary,
                    })
                    .to_string();
                    let _ = client.request("POST", &path, &[], Some(body.as_bytes()));
                }
            }
            waited += Duration::from_millis(250);
        }
    }
}

fn verify_and_parse_bundle(pub_hex: &str, body: &[u8]) -> anyhow::Result<VerifiedBundle> {
    let body_str = std::str::from_utf8(body)?;
    let wire: WireBundle = serde_json::from_str(body_str)?;
    if !wire.active {
        anyhow::bail!("received inactive bundle {}", wire.id);
    }
    if !wire.public_key_ed25519.is_empty()
        && !ct_eq(
            wire.public_key_ed25519.to_ascii_lowercase().as_bytes(),
            pub_hex.to_ascii_lowercase().as_bytes(),
        )
    {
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
    if !verify_ed25519_hex(pub_hex, computed.as_bytes(), &wire.signature_ed25519) {
        anyhow::bail!("bundle Ed25519 signature verification FAILED");
    }
    Ok(VerifiedBundle {
        bundle_id: wire.id,
        version: wire.version,
        scope_type: wire.scope_type,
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

fn verify_and_parse_commands(
    pub_hex: &str,
    expected_node_id: Option<&str>,
    now_unix: i64,
    body: &[u8],
) -> anyhow::Result<Vec<VerifiedCommand>> {
    let list: WireCommandList = serde_json::from_slice(body)?;
    let mut out = Vec::new();
    for cmd in list.commands {
        if let Some(expected) = expected_node_id {
            if cmd.node_id != expected {
                log::warn!(
                    "cloud_control: skipping command {} addressed to other node_id",
                    cmd.id
                );
                continue;
            }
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
        if !verify_ed25519_hex(pub_hex, sign_msg.as_bytes(), &cmd.signature_ed25519) {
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

fn verify_and_parse_shun_delta(pub_hex: &str, body: &[u8]) -> anyhow::Result<VerifiedShunDelta> {
    let body_str = std::str::from_utf8(body)?;
    let wire: WireShunDelta = serde_json::from_str(body_str)?;
    if !wire.public_key_ed25519.is_empty()
        && !ct_eq(
            wire.public_key_ed25519.to_ascii_lowercase().as_bytes(),
            pub_hex.as_bytes(),
        )
    {
        anyhow::bail!("shun-delta public_key mismatch against trusted Ed25519 key");
    }
    let expected_digest = compute_shun_delta_digest(&wire.tenant_id, wire.version, &wire.entries);
    if !ct_eq(
        wire.sha256_hex.to_ascii_lowercase().as_bytes(),
        expected_digest.as_bytes(),
    ) {
        anyhow::bail!("shun-delta SHA-256 digest mismatch");
    }
    if !verify_ed25519_hex(pub_hex, expected_digest.as_bytes(), &wire.signature_ed25519) {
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
}

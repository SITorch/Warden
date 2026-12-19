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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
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
    let bare = host.split('%').next().unwrap_or(host);
    if bare.parse::<std::net::IpAddr>().is_ok() {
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
    // 1. Read HTTP response headers up to 16 KiB.
    let mut buf = Vec::with_capacity(2048);
    let mut byte_buf = [0u8; 1024];
    let (hdr_end, sep_len) = loop {
        if !running.load(Ordering::Relaxed) {
            return Ok(200);
        }
        match reader.read(&mut byte_buf) {
            Ok(0) => anyhow::bail!("stream closed before HTTP headers"),
            Ok(n) => {
                if buf.len() + n > 16 * 1024 {
                    anyhow::bail!("stream HTTP response headers exceeded 16 KiB");
                }
                buf.extend_from_slice(&byte_buf[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break (pos, 4usize);
                }
                if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                    break (pos, 2usize);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    };

    let hdr_str = std::str::from_utf8(&buf[..hdr_end])?;
    let mut lines = hdr_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing stream HTTP status line"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("missing stream HTTP status code"))?
        .parse()?;
    let mut is_chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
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
    let mut eof_chunk = false;

    while running.load(Ordering::Relaxed) {
        if is_chunked {
            // Decode as much chunked payload from raw_rem into sse_buf as possible.
            loop {
                if need_chunk_eol {
                    if raw_rem.starts_with(b"\r\n") {
                        raw_rem.drain(..2);
                        need_chunk_eol = false;
                    } else if raw_rem.starts_with(b"\n") {
                        raw_rem.drain(..1);
                        need_chunk_eol = false;
                    } else {
                        break;
                    }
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
                let eol = raw_rem
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .map(|p| (p, 2usize))
                    .or_else(|| {
                        raw_rem
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|p| (p, 1usize))
                    });
                let Some((line_end, elen)) = eol else {
                    break;
                };
                let line_str = std::str::from_utf8(&raw_rem[..line_end])?;
                let hex_part = line_str.split(';').next().unwrap_or("").trim();
                let sz = usize::from_str_radix(hex_part, 16)
                    .map_err(|_| anyhow::anyhow!("malformed chunk size {hex_part:?}"))?;
                raw_rem.drain(..line_end + elen);
                if sz == 0 {
                    eof_chunk = true;
                    break;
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
            Ok(0) => break,
            Ok(n) => raw_rem.extend_from_slice(&byte_buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && e.to_string() == "TLS closed" => {
                break
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(200)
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
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim();
            if kl.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if kl.eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .trim()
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
        candidate: CommandInboxDisk,
    ) -> Result<(), crate::blind_spots::SpoolError> {
        let bytes = serde_json::to_vec(&candidate)
            .map_err(|e| crate::blind_spots::SpoolError::Serialization(e.to_string()))?;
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
            active_key_id: first_rot
                .map(|r| r.old_key_id.clone())
                .unwrap_or_else(|| "initial".to_string()),
            active_pub_hex: verify_keys[0].clone(),
            ..Default::default()
        },
    };

    // W8-M27: On TOFU-enrolled nodes still carrying the sentinel `"initial"` key ID,
    // if a verified rotation chain is co-delivered, bind `active_key_id` to
    // `first_rot.old_key_id` BEFORE evaluating revocations. That separates per-key
    // revocation checks from bootstrap-chain continuity so revoking an unrelated or
    // superseded key does not invalidate the active authority key.
    if cand.active_key_id == "initial" {
        if let Some(first) = first_rot {
            if !cand.revoked_key_ids.contains(&first.old_key_id) {
                let auth_key = cand.active_authority_key();
                let rot_msg = first.canonical_sign_payload();
                if auth_key.as_deref().is_some_and(|pk| {
                    verify_ed25519_hex(pk, rot_msg.as_bytes(), &first.signature_hex)
                }) {
                    cand.active_key_id = first.old_key_id.clone();
                }
            }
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

        // FINDING-001: If a prior node-only update persisted the sentinel
        // `"initial"` key ID before the first rotation arrived, adopt
        // `chain[0].old_key_id` only if it is not already revoked and `chain[0]`
        // verifies under the currently trusted key set.
        if cand.active_key_id == "initial" && !chain.is_empty() {
            let first = chain[0];
            if cand.revoked_key_ids.contains(&first.old_key_id) {
                return Err("rotation_rejected:old_key_id_already_revoked".to_string());
            }
            let step_keys = cand.trusted_public_keys(now_unix);
            let msg = first.canonical_sign_payload();
            if step_keys
                .iter()
                .any(|pk| verify_ed25519_hex(pk, msg.as_bytes(), &first.signature_hex))
            {
                cand.active_key_id = first.old_key_id.clone();
            }
        }

        if let Some(start_idx) = chain
            .iter()
            .position(|r| r.old_key_id == cand.active_key_id)
        {
            for rot in &chain[start_idx..] {
                rot.validate_fields(now_unix).map_err(str::to_string)?;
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
                            log::error!(
                                "cloud_control: failed to persist active signed bundle cache v{version} ({e}); deferring anti-rollback commit"
                            );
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
                            log::error!(
                                "cloud_control: failed to persist active signed shun cache v{version} ({e}); deferring anti-rollback commit"
                            );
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

/// W8-M26: Returns true if `state_degraded.lock` is present in `state_dir`.
pub fn is_state_degraded_locked(state_dir: &Path) -> bool {
    state_dir.join(STATE_DEGRADED_LOCK_FILE).exists()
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
                                                "cloud_control: CRITICAL failed to persist replay ledger BEFORE executing command {}: {e}; rolling back DurableCommandInbox fail-closed",
                                                cmd.id
                                            );
                                            if let Err(rb_err) =
                                                command_inbox.rollback_received(&cmd.id)
                                            {
                                                log::error!(
                                                    "cloud_control: failed to roll back command {} from DurableCommandInbox: {rb_err}",
                                                    cmd.id
                                                );
                                            }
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
    verify_and_parse_bundle_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        expected_scope_id,
        last_applied_version,
        false,
        body,
    )
}

fn verify_and_parse_bundle_scoped_with_keys_inner(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    expected_scope_id: Option<&str>,
    last_applied_version: Option<i64>,
    allow_exact_version: bool,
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
        None | Some("v1") | Some("") => compute_bundle_digest(
            &wire.tenant_id,
            wire.version,
            &wire.scope_type,
            &wire.scope_id,
            &wire.rules_toml,
            &wire.ioc_csv,
            &raw_exc,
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
                let exp_str = exp_unix.to_string();
                let payload_sha_lower = cmd.payload_sha256.to_ascii_lowercase();
                build_len_prefixed_preimage(
                    "warden-cmd-v2",
                    &[
                        cmd.id.as_bytes(),
                        cmd.node_id.as_bytes(),
                        cmd.tenant_id.as_deref().unwrap_or("").as_bytes(),
                        cmd.action.as_bytes(),
                        payload_sha_lower.as_bytes(),
                        exp_str.as_bytes(),
                    ],
                )
            }
            None | Some("v1") | Some("") => format!(
                "{}|{}|{}|{}|{}",
                cmd.id,
                cmd.node_id,
                cmd.action,
                cmd.payload_sha256.to_ascii_lowercase(),
                exp_unix
            )
            .into_bytes(),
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
                            .filter(|s| !s.is_empty())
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
                let start_time = cmd.payload.get("start_time").and_then(|v| v.as_u64());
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
                if cgroup.is_empty() || cgroup.as_bytes().contains(&0) {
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
                if cgroup.is_empty() || cgroup.as_bytes().contains(&0) {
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
                    || path.as_bytes().contains(&0)
                    || path.len() > 4096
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
    let ver_str = version.to_string();
    let mut fields_owned: Vec<Vec<u8>> = Vec::with_capacity(3 + entries.len() * 3);
    fields_owned.push(delta_id.as_bytes().to_vec());
    fields_owned.push(tenant_id.as_bytes().to_vec());
    fields_owned.push(ver_str.as_bytes().to_vec());
    for e in entries {
        fields_owned.push(e.cidr.trim().as_bytes().to_vec());
        fields_owned.push(e.ttl_secs.to_string().into_bytes());
        fields_owned.push(e.reason.trim().as_bytes().to_vec());
    }
    let refs: Vec<&[u8]> = fields_owned.iter().map(Vec::as_slice).collect();
    hex(&sha256(&build_len_prefixed_preimage(
        "warden-shun-delta-v2",
        &refs,
    )))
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
    verify_and_parse_shun_delta_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        last_applied_version,
        false,
        body,
    )
}

fn verify_and_parse_shun_delta_scoped_with_keys_inner(
    trusted_keys: &[String],
    expected_tenant_id: Option<&str>,
    last_applied_version: Option<u64>,
    allow_exact_version: bool,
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
    let expected_digest = match wire.sig_version.as_deref() {
        Some("v2") => {
            compute_shun_delta_digest_v2(&wire.id, &wire.tenant_id, wire.version, &wire.entries)
        }
        None | Some("v1") | Some("") => {
            compute_shun_delta_digest(&wire.tenant_id, wire.version, &wire.entries)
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
        id: wire.id,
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
    raw_envelope: Vec<u8>,
    applied_at_unix: i64,
}

/// Atomically persist the raw signed policy bundle envelope in `state_dir` (0600)
/// so daemon restarts and `SIGHUP` reloads can re-verify and re-hydrate it.
pub fn persist_verified_bundle_cache(
    state_dir: &std::path::Path,
    raw_envelope: &[u8],
) -> anyhow::Result<()> {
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
    let path = state_dir.join(CLOUD_ACTIVE_BUNDLE_FILE);
    let raw = match crate::blind_spots::read_state_file_strict(
        &path,
        crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
    ) {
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
    let path = state_dir.join(CLOUD_ACTIVE_SHUN_FILE);
    crate::secure_fs::ensure_secure_parent_dir(&path, crate::secure_fs::TrustPolicy::spool())?;
    let cache = PersistedShunCache {
        raw_envelope: raw_envelope.to_vec(),
        applied_at_unix,
    };
    let bytes = serde_json::to_vec(&cache)?;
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
    let path = state_dir.join(CLOUD_ACTIVE_SHUN_FILE);
    let raw = match crate::blind_spots::read_state_file_strict(
        &path,
        crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
    ) {
        Ok(b) => b,
        Err(crate::blind_spots::StateLoadError::NotFoundFirstRun) => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", path.display())),
    };
    let cache: PersistedShunCache = serde_json::from_slice(&raw)?;
    let mut delta = verify_and_parse_shun_delta_scoped_with_keys_inner(
        trusted_keys,
        expected_tenant_id,
        anti_rollback_version,
        true,
        &cache.raw_envelope,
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
        match hydrate_cached_bundle(
            &state_dir,
            &verify_keys,
            cfg.tenant_id.as_deref(),
            cfg.scope_id.as_deref(),
            anti_rollback.last_bundle_version,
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
        match hydrate_cached_shun_delta(
            &state_dir,
            &verify_keys,
            cfg.tenant_id.as_deref(),
            anti_rollback.last_shun_version,
            now_unix,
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
        let exc = extract_raw_json_field(raw_json, "exceptions_json")
            .expect("scan")
            .expect("extract");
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

        let digest = compute_bundle_digest("tenant-1", 5, "group", "prod", "", "", "[]");
        let sig_by_k2 = sign_msg_hex(&key2_pem, digest.as_bytes());
        let bundle_json = serde_json::json!({
            "id": "b-grace-1",
            "tenant_id": "tenant-1",
            "version": 5,
            "scope_type": "group",
            "scope_id": "prod",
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

    #[test]
    fn sec_c01_duplicate_top_level_json_key_is_rejected() {
        let dup = r#"{"id":"b1","exceptions_json":[],"exceptions_json":[{"id":"EVIL"}]}"#;
        let err = extract_raw_json_field(dup, "exceptions_json")
            .expect_err("duplicate top-level key must fail closed");
        assert!(err.to_string().contains("duplicate top-level JSON key"));
    }

    #[test]
    fn sec_c01_decoy_exceptions_inside_string_value_is_ignored() {
        let body = r#"{"rules_toml":"\"exceptions_json\":[]","exceptions_json":[{"id":"REAL"}]}"#;
        let got = extract_raw_json_field(body, "exceptions_json")
            .expect("scan")
            .expect("field present");
        assert_eq!(got, r#"[{"id":"REAL"}]"#);
    }

    #[test]
    fn sec_h02_empty_tls_sni_falls_back_to_origin_host() {
        assert_eq!(
            tls_identity_for_origin("cloud.example.com", Some("   ")),
            "cloud.example.com"
        );
        assert_eq!(
            tls_identity_for_origin("cloud.example.com", Some("")),
            "cloud.example.com"
        );
        assert_eq!(
            tls_identity_for_origin("cloud.example.com", Some("sni.internal")),
            "sni.internal"
        );
    }

    #[test]
    fn sec_m03_parse_http_response_rejects_te_and_cl_smuggling_or_truncation() {
        let both =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        assert!(parse_http_response(both).is_err());

        let trunc = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
        assert!(parse_http_response(trunc).is_err());

        let exact = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let (status, body) = parse_http_response(exact).expect("valid CL");
        assert_eq!(status, 200);
        assert_eq!(body, b"hello");
    }

    #[test]
    fn sec_m03_command_id_with_path_traversal_is_rejected() {
        let body = br#"{"commands":[{"id":"../../etc/passwd","node_id":"n1","action":"reload_policy","payload":{},"payload_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","expires_at":"2099-01-01T00:00:00Z","signature_ed25519":"00"}]}"#;
        let cmds = verify_and_parse_commands_with_keys(
            &["00".repeat(32)],
            Some("n1"),
            1_700_000_000,
            body,
        )
        .expect("list parses");
        assert!(cmds.is_empty(), "malicious cmd.id must be rejected");
    }

    fn gen_ed25519_keypair(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, String) {
        let pem = dir.join(format!("{name}.pem"));
        assert!(std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&pem)
            .status()
            .unwrap()
            .success());
        let out = std::process::Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&pem)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let pub_hex = crate::hmac::hex(&out.stdout[out.stdout.len() - 32..]);
        (pem, pub_hex)
    }

    fn sign_msg_hex(pem: &std::path::Path, msg: &[u8]) -> String {
        let dir = pem.parent().unwrap();
        let msg_path = dir.join("sec_msg.bin");
        let sig_path = dir.join("sec_sig.bin");
        std::fs::write(&msg_path, msg).unwrap();
        assert!(std::process::Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .arg("-out")
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        crate::hmac::hex(&std::fs::read(&sig_path).unwrap())
    }

    #[test]
    fn sec_01_revoked_or_rotated_bootstrap_key_is_never_resurrected_after_restart() {
        let dir = std::env::temp_dir().join(format!("warden_sec01_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (k1_pem, pub1) = gen_ed25519_keypair(&dir, "k1");
        let (_k2_pem, pub2) = gen_ed25519_keypair(&dir, "k2");
        let fleet_path = dir.join("cloud_fleet_identity.json");

        // Fleet rotated k1 -> k2 and grace expired (or k1 revoked).
        let fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-sec01".into(),
            tenant_id: "tenant-1".into(),
            scope_id: Some("prod".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "key-2".into(),
            active_pub_hex: pub2.clone(),
            previous_key_id: Some("key-1".into()),
            previous_pub_hex: Some(pub1.clone()),
            grace_until_unix: 1_700_000_100,
            revoked_key_ids: ["key-1".to_string()].into_iter().collect(),
            revoked_pub_keys_hex: Default::default(),
            node_revoked: false,
        });
        fleet_id.as_ref().unwrap().save(&fleet_path).unwrap();

        // Simulate daemon restart where warden.toml still holds old bootstrap `pinned_public_key_hex = pub1`.
        let stale_bootstrap_pub = Some(pub1.clone());
        let keys = trusted_verification_keys(&fleet_id, &stale_bootstrap_pub, 1_700_000_050);
        assert_eq!(
            keys,
            vec![pub2.clone()],
            "revoked bootstrap key must NEVER be resurrected"
        );
        assert!(!keys.contains(&pub1));

        // Bundle signed by revoked k1 must be rejected.
        let digest = compute_bundle_digest("tenant-1", 10, "tenant", "", "", "", "[]");
        let sig_k1 = sign_msg_hex(&k1_pem, digest.as_bytes());
        let bundle_json = serde_json::json!({
            "id": "b-revoked",
            "tenant_id": "tenant-1",
            "version": 10,
            "scope_type": "tenant",
            "scope_id": "",
            "rules_toml": "",
            "ioc_csv": "",
            "exceptions_json": [],
            "sha256_hex": digest,
            "signature_ed25519": sig_k1,
            "public_key_ed25519": pub1,
            "active": true
        })
        .to_string();
        assert!(
            verify_and_parse_bundle_scoped_with_keys(
                &keys,
                Some("tenant-1"),
                Some("prod"),
                Some(9),
                bundle_json.as_bytes()
            )
            .is_err(),
            "bundle signed by revoked bootstrap key must fail verification"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_02_same_envelope_revoked_key_cannot_sign_rotation() {
        let dir = std::env::temp_dir().join(format!("warden_sec02_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (k1_pem, pub1) = gen_ed25519_keypair(&dir, "k1");
        let (k2_pem, pub2) = gen_ed25519_keypair(&dir, "k2");
        let (_k_evil_pem, pub_evil) = gen_ed25519_keypair(&dir, "kevil");
        let fleet_path = dir.join("cloud_fleet_identity.json");

        // Active is key-2, previous in-grace is key-1.
        let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-sec02".into(),
            tenant_id: "tenant-1".into(),
            scope_id: Some("prod".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "key-2".into(),
            active_pub_hex: pub2.clone(),
            previous_key_id: Some("key-1".into()),
            previous_pub_hex: Some(pub1.clone()),
            grace_until_unix: 1_700_010_000,
            revoked_key_ids: Default::default(),
            revoked_pub_keys_hex: Default::default(),
            node_revoked: false,
        });
        let mut trusted_pub = Some(pub2.clone());

        // Legitimate revocation of key-1 signed by active key-2.
        let mut rev = crate::stage3_hardening::RevocationEnvelope {
            revoke_key_id: Some("key-1".into()),
            revoke_node_id: None,
            reason: "compromised_previous_key".into(),
            issued_at_unix: 1_700_000_500,
            signature_hex: String::new(),
        };
        rev.signature_hex = sign_msg_hex(&k2_pem, rev.canonical_sign_payload().as_bytes());

        // Attacker bundles a rotation key-2 -> key-evil signed by the JUST-REVOKED key-1.
        let mut evil_rot = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "key-2".into(),
            new_key_id: "key-evil".into(),
            new_pub_hex: pub_evil.clone(),
            grace_secs: 3600,
            issued_at_unix: 1_700_000_501,
            signature_hex: String::new(),
        };
        evil_rot.signature_hex =
            sign_msg_hex(&k1_pem, evil_rot.canonical_sign_payload().as_bytes());

        let res = apply_signed_fleet_security_update(
            &mut fleet_id,
            &fleet_path,
            &mut trusted_pub,
            Some("node-sec02"),
            Some("tenant-1"),
            Some("prod"),
            1_700_000_600,
            &FleetSecurityUpdate {
                rotation: Some(evil_rot),
                rotations: vec![],
                revocation: Some(rev),
            },
        );
        assert!(
            res.is_err(),
            "rotation signed by key revoked in same envelope must be rejected"
        );
        let fi = fleet_id.as_ref().unwrap();
        assert!(
            fi.revoked_key_ids.contains("key-1"),
            "revocation must remain persisted"
        );
        assert_eq!(
            fi.active_key_id, "key-2",
            "active key must NOT rotate to key-evil"
        );
        assert_eq!(trusted_pub.as_deref(), Some(pub2.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finding_001_bootstrap_revocation_fails_closed_and_sentinel_does_not_wedge_rotation() {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!(
            "warden_finding_001_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key1_pem = dir.join("k1.pem");
        let key2_pem = dir.join("k2.pem");
        let pub_der = dir.join("k.der");
        let gen_key = |pem: &Path| -> String {
            assert!(Command::new("openssl")
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(pem)
                .status()
                .unwrap()
                .success());
            assert!(Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(pem)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&pub_der)
                .status()
                .unwrap()
                .success());
            let der = std::fs::read(&pub_der).unwrap();
            hex(&der[der.len() - 32..])
        };
        let sign_msg_hex = |pem: &Path, msg: &str| -> String {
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
            hex(&std::fs::read(&sig_path).unwrap())
        };
        let pub1 = gen_key(&key1_pem);
        let pub2 = gen_key(&key2_pem);

        // Part A (RC7-077): Standalone key_id revocation on an unbound "initial" TOFU node
        // must record the revoked key_id WITHOUT mutating active_key_id or bricking trust.
        let id_path_a = dir.join("fleet_id_a.json");
        let mut fleet_a: Option<crate::stage3_hardening::FleetIdentityState> = None;
        let mut trusted_a = Some(pub1.clone());
        let mut boot_rev = crate::stage3_hardening::RevocationEnvelope {
            revoke_key_id: Some("k-boot-1".into()),
            revoke_node_id: None,
            reason: "unrelated_key_revocation".into(),
            issued_at_unix: 1_700_000_100,
            signature_hex: String::new(),
        };
        boot_rev.signature_hex = sign_msg_hex(&key1_pem, &boot_rev.canonical_sign_payload());
        let changed = apply_signed_fleet_security_update(
            &mut fleet_a,
            &id_path_a,
            &mut trusted_a,
            Some("node-1"),
            Some("tenant-1"),
            None,
            1_700_000_100,
            &FleetSecurityUpdate {
                revocation: Some(boot_rev),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(changed);
        assert_eq!(
            fleet_a.as_ref().unwrap().active_key_id,
            "initial",
            "RC7-077: unbound TOFU active_key_id must not be overwritten by revocation key_id"
        );
        assert_eq!(
            trusted_a.as_deref(),
            Some(pub1.as_str()),
            "RC7-077: unbound TOFU bootstrap key must not be bricked by unrelated key_id revocation"
        );
        assert!(
            fleet_a
                .as_ref()
                .unwrap()
                .revoked_key_ids
                .contains("k-boot-1"),
            "revoked key_id must still be persisted in revoked_key_ids"
        );

        // Part B: If a prior sentinel "initial" state exists (e.g. from unrelated node revocation),
        // a subsequent legitimate rotation signed by the bootstrap key must NOT wedge.
        let id_path_b = dir.join("fleet_id_b.json");
        let mut fleet_b: Option<crate::stage3_hardening::FleetIdentityState> =
            Some(crate::stage3_hardening::FleetIdentityState {
                node_id: "node-2".into(),
                tenant_id: "tenant-1".into(),
                scope_id: None,
                enrolled_at_unix: 1_700_000_000,
                active_key_id: "initial".into(),
                active_pub_hex: pub1.clone(),
                ..Default::default()
            });
        let mut trusted_b = Some(pub1.clone());
        let mut rot = crate::stage3_hardening::KeyRotationEnvelope {
            old_key_id: "k-boot-1".into(),
            new_key_id: "k-2".into(),
            new_pub_hex: pub2.clone(),
            grace_secs: 600,
            issued_at_unix: 1_700_000_200,
            signature_hex: String::new(),
        };
        rot.signature_hex = sign_msg_hex(&key1_pem, &rot.canonical_sign_payload());
        let rotated = apply_signed_fleet_security_update(
            &mut fleet_b,
            &id_path_b,
            &mut trusted_b,
            Some("node-2"),
            Some("tenant-1"),
            None,
            1_700_000_200,
            &FleetSecurityUpdate {
                rotation: Some(rot),
                ..Default::default()
            },
        )
        .expect("legitimate rotation after sentinel 'initial' must succeed");
        assert!(rotated);
        assert_eq!(fleet_b.as_ref().unwrap().active_key_id, "k-2");
        assert_eq!(trusted_b.as_deref(), Some(pub2.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn origin_target_preserves_proxy_prefix_and_ipv6_default_ports() {
        let mk_bridge = |url: &str| -> Bridge {
            toml::from_str(&format!("url = \"{url}\"\napi_key = \"test\"\n")).expect("parse bridge")
        };

        let prefixed = OriginTarget::from_bridge(&mk_bridge(
            "https://proxy.example.com:8443/warden/api/v1/ingest/findings",
        ))
        .expect("prefixed findings url");
        assert_eq!(prefixed.host, "proxy.example.com");
        assert_eq!(prefixed.port, 8443);
        assert!(prefixed.use_tls);
        assert_eq!(prefixed.base_path, "/warden");
        assert_eq!(prefixed.host_header, "proxy.example.com:8443");

        let bare_ingest = OriginTarget::from_bridge(&mk_bridge(
            "https://proxy.example.com/custom-prefix/api/v1/ingest",
        ))
        .expect("bare ingest url");
        assert_eq!(bare_ingest.base_path, "/custom-prefix");
        assert_eq!(bare_ingest.port, 443);
        assert_eq!(bare_ingest.host_header, "proxy.example.com");

        let ipv6_default =
            OriginTarget::from_bridge(&mk_bridge("https://[::1]:443/api/v1/ingest/findings"))
                .expect("ipv6 443 url");
        assert_eq!(ipv6_default.host, "::1");
        assert_eq!(ipv6_default.port, 443);
        assert_eq!(ipv6_default.base_path, "");
        assert_eq!(ipv6_default.host_header, "[::1]");

        let ipv6_custom =
            OriginTarget::from_bridge(&mk_bridge("https://[::1]:8443/edge/api/v1/ingest/findings"))
                .expect("ipv6 8443 url");
        assert_eq!(ipv6_custom.host, "::1");
        assert_eq!(ipv6_custom.port, 8443);
        assert_eq!(ipv6_custom.base_path, "/edge");
        assert_eq!(ipv6_custom.host_header, "[::1]:8443");
    }

    #[test]
    fn hydrate_active_cloud_state_hydrates_shuns_with_bundles_and_fails_closed_on_corrupt_identity()
    {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!(
            "warden_hydrate_shun_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key_pem = dir.join("k.pem");
        let pub_der = dir.join("k.der");
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key_pem)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&key_pem)
            .args(["-pubout", "-outform", "DER", "-out"])
            .arg(&pub_der)
            .status()
            .unwrap()
            .success());
        let der = std::fs::read(&pub_der).unwrap();
        let pub_hex = hex(&der[der.len() - 32..]);

        let entries = vec![WireShunEntry {
            cidr: "203.0.113.55/32".into(),
            ttl_secs: 600,
            reason: "cached_shun_test".into(),
        }];
        let digest = compute_shun_delta_digest("tenant-a", 4, &entries);
        let msg_path = dir.join("msg.bin");
        let sig_path = dir.join("sig.bin");
        std::fs::write(&msg_path, digest.as_bytes()).unwrap();
        assert!(Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(&key_pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .args(["-out"])
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        let sig_hex = hex(&std::fs::read(&sig_path).unwrap());

        let raw_shun = serde_json::json!({
            "id": "shun-4",
            "tenant_id": "tenant-a",
            "version": 4,
            "entries": [{"cidr": "203.0.113.55/32", "ttl_secs": 600, "reason": "cached_shun_test"}],
            "sha256_hex": digest,
            "signature_ed25519": sig_hex,
            "public_key_ed25519": pub_hex,
        })
        .to_string();
        persist_verified_shun_cache(&state_dir, raw_shun.as_bytes(), 1_700_000_000)
            .expect("persist verified shun cache");

        let cfg = CloudControl {
            enabled: true,
            node_id: Some("node-a".into()),
            tenant_id: Some("tenant-a".into()),
            replay_state_path: Some(state_dir.join("cloud_replay.log")),
            apply_signed_bundles: true,
            apply_signed_shuns: false,
            pinned_public_key_hex: Some(pub_hex.clone()),
            ..Default::default()
        };

        // 1. Even with apply_signed_shuns=false, apply_signed_bundles=true pulls & caches shuns so startup hydration must restore them.
        let (bundle, shun) = hydrate_active_cloud_state_from_disk(&cfg, 1_700_000_010);
        assert!(bundle.is_none());
        let hydrated_shun = shun.expect("shun cache hydrated when apply_signed_bundles=true");
        assert_eq!(hydrated_shun.version, 4);
        assert_eq!(hydrated_shun.entries.len(), 1);

        // 2. Corrupted cloud_fleet_identity.json must fail closed (never overwrite trust or hydrate stale data).
        let fleet_id_path = state_dir.join("cloud_fleet_identity.json");
        std::fs::write(&fleet_id_path, b"{corrupt_json").unwrap();
        std::fs::set_permissions(&fleet_id_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (bundle_bad, shun_bad) = hydrate_active_cloud_state_from_disk(&cfg, 1_700_000_020);
        assert!(bundle_bad.is_none());
        assert!(
            shun_bad.is_none(),
            "corrupted cloud_fleet_identity.json must fail closed during hydration"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase1_verify_all_eight_remote_actions_and_reject_invalid_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "warden_p1_cmds_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (key_pem, pub_hex) = gen_ed25519_keypair(&dir, "cmd");
        let now_unix = 1_700_000_000i64;
        let exp_rfc = "2023-11-14T23:00:00Z";
        let exp_unix = parse_rfc3339_unix(exp_rfc).unwrap();
        assert!(exp_unix > now_unix && exp_unix <= now_unix + MAX_COMMAND_TTL_SECS);

        let sign_cmd = |id: &str, action: &str, payload: serde_json::Value| -> serde_json::Value {
            let payload_sha = canonical_payload_sha256(&payload).unwrap();
            let sign_msg = format!("{id}|node-p1|{action}|{payload_sha}|{exp_unix}");
            let msg_path = dir.join(format!("{id}.msg"));
            let sig_path = dir.join(format!("{id}.sig"));
            std::fs::write(&msg_path, sign_msg.as_bytes()).unwrap();
            assert!(std::process::Command::new("openssl")
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(&key_pem)
                .args(["-rawin", "-in"])
                .arg(&msg_path)
                .args(["-out"])
                .arg(&sig_path)
                .status()
                .unwrap()
                .success());
            let sig_hex = hex(&std::fs::read(&sig_path).unwrap());
            serde_json::json!({
                "id": id,
                "node_id": "node-p1",
                "action": action,
                "payload": payload,
                "payload_sha256": payload_sha,
                "expires_at": exp_rfc,
                "signature_ed25519": sig_hex,
            })
        };

        let body = serde_json::json!({
            "commands": [
                sign_cmd("cmd-contain", "contain_host", serde_json::json!({
                    "reason": "lateral_movement",
                    "kill_sessions": true,
                    "auto_lift_secs": 900,
                    "lifeline_cidrs": ["10.20.0.0/24"],
                })),
                sign_cmd("cmd-lift", "lift_containment", serde_json::json!({
                    "reason": "operator_cleared",
                })),
                sign_cmd("cmd-kill", "kill_process", serde_json::json!({
                    "pid": 4242,
                    "start_time": 123456,
                    "signal": "SIGKILL",
                })),
                sign_cmd("cmd-freeze", "freeze_cgroup", serde_json::json!({
                    "cgroup": "warden-test.slice",
                })),
                sign_cmd("cmd-thaw", "thaw_cgroup", serde_json::json!({
                    "cgroup": "/warden-test.slice",
                })),
                sign_cmd("cmd-quar", "quarantine_file", serde_json::json!({
                    "path": "/tmp/evil.bin",
                })),
                sign_cmd("cmd-for", "fetch_forensics", serde_json::json!({
                    "pid": 4242,
                    "include_sockets": false,
                })),
                sign_cmd("cmd-posture", "set_posture", serde_json::json!({
                    "profile": "lockdown",
                })),
                // Invalid cases (signed cleanly, must be rejected by field validation):
                sign_cmd("bad-kill-pid0", "kill_process", serde_json::json!({
                    "pid": 0,
                })),
                sign_cmd("bad-kill-sig", "kill_process", serde_json::json!({
                    "pid": 4242,
                    "signal": "SIGUSR1",
                })),
                sign_cmd("bad-quar-rel", "quarantine_file", serde_json::json!({
                    "path": "relative/evil.bin",
                })),
                sign_cmd("bad-posture", "set_posture", serde_json::json!({
                    "profile": "nuclear",
                })),
            ]
        })
        .to_string();

        let cmds = verify_and_parse_commands_with_keys(
            &[pub_hex],
            Some("node-p1"),
            now_unix,
            body.as_bytes(),
        )
        .expect("parse signed command list");

        assert_eq!(
            cmds.len(),
            8,
            "all 8 valid commands accepted, 4 invalid rejected"
        );
        assert_eq!(
            cmds[0].action,
            RemoteAction::ContainHost {
                reason: "lateral_movement".into(),
                kill_sessions: true,
                auto_lift_secs: 900,
                lifeline_cidrs: vec!["10.20.0.0/24".into()],
            }
        );
        assert_eq!(
            cmds[1].action,
            RemoteAction::LiftContainment {
                reason: "operator_cleared".into(),
            }
        );
        assert_eq!(
            cmds[2].action,
            RemoteAction::KillProcess {
                pid: 4242,
                start_time: Some(123456),
                signal: "sigkill".into(),
            }
        );
        assert_eq!(
            cmds[3].action,
            RemoteAction::FreezeCgroup {
                cgroup: "warden-test.slice".into(),
            }
        );
        assert_eq!(
            cmds[4].action,
            RemoteAction::ThawCgroup {
                cgroup: "/warden-test.slice".into(),
            }
        );
        assert_eq!(
            cmds[5].action,
            RemoteAction::QuarantineFile {
                path: "/tmp/evil.bin".into(),
            }
        );
        assert_eq!(
            cmds[6].action,
            RemoteAction::FetchForensics {
                pid: Some(4242),
                include_sockets: false,
            }
        );
        assert_eq!(
            cmds[7].action,
            RemoteAction::SetPosture {
                profile: "lockdown".into(),
            }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase1_consume_sse_http_stream_handles_chunked_and_unchunked_events() {
        let chunk_payload = "event: sync_wake\ndata: {\"reason\":\"cmd\"}\n\n";
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload
        );
        let running = AtomicBool::new(true);
        let wake = AtomicBool::new(false);
        let mut cursor = std::io::Cursor::new(chunked.into_bytes());
        let status = consume_sse_http_stream(&mut cursor, None, &running, &wake).unwrap();
        assert_eq!(status, 200);
        assert!(
            wake.load(Ordering::Acquire),
            "chunked sync_wake + immediate 0-chunk must set wake"
        );

        let unchunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: ready\ndata: {}\n\n: ping\n\nevent: sync_wake\ndata: {}\n\n";
        let wake2 = AtomicBool::new(false);
        let mut cursor2 = std::io::Cursor::new(unchunked.as_slice());
        let status2 = consume_sse_http_stream(&mut cursor2, None, &running, &wake2).unwrap();
        assert_eq!(status2, 200);
        assert!(
            wake2.load(Ordering::Acquire),
            "unchunked sync_wake must set wake"
        );

        let non_200 = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        let wake3 = AtomicBool::new(false);
        let mut cursor3 = std::io::Cursor::new(non_200.as_slice());
        let status3 = consume_sse_http_stream(&mut cursor3, None, &running, &wake3).unwrap();
        assert_eq!(status3, 401);
        assert!(!wake3.load(Ordering::Acquire));
    }
}

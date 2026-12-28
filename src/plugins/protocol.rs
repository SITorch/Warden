//! Wire protocol and bounded framing for `warden.plugin.v1`.
//!
//! Frame format on the `AF_UNIX` stream socket:
//!
//! ```text
//! +------------------------+-------------------------------------+
//! | length: u32 big-endian | payload: UTF-8 JSON (length bytes)  |
//! +------------------------+-------------------------------------+
//! ```
//!
//! Frames with `length == 0` or `length > MAX_FRAME_BYTES` are rejected
//! immediately before allocation.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// Canonical wire protocol identifier negotiated during `Hello` / `HelloAck`.
pub const PLUGIN_PROTOCOL_VERSION: &str = "warden.plugin.v1";

/// Hard upper bound on a single JSON frame payload (256 KiB).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Maximum number of proposals a plugin may return for a single event.
pub const MAX_PROPOSALS_PER_RESPONSE: usize = 16;

/// Maximum length of a plugin-proposed finding summary.
pub const MAX_SUMMARY_LEN: usize = 512;

/// Maximum number of key/value pairs in an `EnrichMetadata` proposal.
pub const MAX_METADATA_ENTRIES: usize = 16;

/// Maximum length of a metadata key.
pub const MAX_METADATA_KEY_LEN: usize = 64;

/// Maximum length of a metadata value.
pub const MAX_METADATA_VALUE_LEN: usize = 256;

/// Maximum length of a plugin identifier.
pub const MAX_PLUGIN_ID_LEN: usize = 64;

/// Maximum length of a quarantine reason string.
pub const MAX_REASON_LEN: usize = 256;

/// Default TTL bounds (seconds) for a `propose_quarantine_ip` proposal.
pub const MIN_QUARANTINE_TTL_SECS: u64 = 60;
pub const MAX_QUARANTINE_TTL_SECS: u64 = 86_400;

/// Event streams a plugin may subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginEventKind {
    OnFinding,
    OnInventory,
    OnHealth,
}

/// Strictly bounded capabilities a plugin may be granted in its manifest.
///
/// Privileged OS actions (`exec`, `kill`, `bpf`, `raw_fs`) are intentionally
/// absent from this enum and rejected at manifest parse time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    /// May propose a new low-trust informational/advisory finding for core triage.
    EmitFinding,
    /// May propose temporarily quarantining an IP address (core decides & executes).
    ProposeQuarantineIp,
    /// May attach bounded metadata annotations to the triggering event.
    EnrichMetadata,
}

/// Allowed severity labels for plugin-emitted finding proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSeverity {
    Info,
    Low,
    Medium,
    High,
}

/// Top-level message envelope sent over the Unix Domain Socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PluginMessage {
    /// Host -> Plugin handshake initiating the session.
    Hello(HelloPayload),
    /// Plugin -> Host handshake acknowledgment declaring its identity and needs.
    HelloAck(HelloAckPayload),
    /// Host -> Plugin read-only event delivery.
    Event(EventEnvelope),
    /// Plugin -> Host response carrying zero or more validated proposals.
    Response(ResponsePayload),
    /// Host -> Plugin liveness probe.
    Ping { seq: u64 },
    /// Plugin -> Host liveness reply.
    Pong { seq: u64 },
    /// Either side reports a protocol-level error.
    Error { code: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloPayload {
    pub protocol_version: String,
    pub host_version: String,
    pub plugin_id: String,
    pub subscribed_events: Vec<PluginEventKind>,
    pub granted_capabilities: Vec<PluginCapability>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAckPayload {
    pub protocol_version: String,
    pub plugin_id: String,
    pub plugin_version: String,
    #[serde(default)]
    pub requested_events: Vec<PluginEventKind>,
    #[serde(default)]
    pub requested_capabilities: Vec<PluginCapability>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    pub event_id: u64,
    pub kind: PluginEventKind,
    pub timestamp_unix_ms: u64,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsePayload {
    pub event_id: u64,
    pub ok: bool,
    #[serde(default)]
    pub proposals: Vec<PluginProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Structured, side-effect-free proposal returned by a plugin.
///
/// The plugin never executes actions itself; `warden` core validates,
/// rate-limits, and decides whether to act on any proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PluginProposal {
    EmitFinding {
        rule_id: String,
        severity: ProposalSeverity,
        summary: String,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    ProposeQuarantineIp {
        ip: String,
        ttl_secs: u64,
        reason: String,
    },
    EnrichMetadata {
        event_id: u64,
        entries: BTreeMap<String, String>,
    },
}

impl PluginProposal {
    /// Capability required for this proposal variant.
    pub fn required_capability(&self) -> PluginCapability {
        match self {
            Self::EmitFinding { .. } => PluginCapability::EmitFinding,
            Self::ProposeQuarantineIp { .. } => PluginCapability::ProposeQuarantineIp,
            Self::EnrichMetadata { .. } => PluginCapability::EnrichMetadata,
        }
    }
}

/// Validate a plugin identifier or rule identifier (`[a-z0-9_-]{1,64}`).
pub fn is_valid_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PLUGIN_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Return true if `ip` must never be quarantined by an unprivileged plugin proposal
/// (loopback, unspecified, multicast, broadcast, link-local / cloud metadata,
/// RFC1918 private, or IPv6 unique-local).
pub fn is_disallowed_quarantine_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local() || v4.is_private(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // fe80::/10 link-local or fc00::/7 unique-local (ULA)
            (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

/// Return true if a string contains ASCII control characters (including CR/LF/NUL).
fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validate a bounded metadata map.
fn validate_metadata_map(map: &BTreeMap<String, String>) -> Result<()> {
    ensure!(
        map.len() <= MAX_METADATA_ENTRIES,
        "metadata map has {} entries (max {MAX_METADATA_ENTRIES})",
        map.len()
    );
    for (k, v) in map {
        ensure!(
            !k.is_empty() && k.len() <= MAX_METADATA_KEY_LEN && !has_control_chars(k),
            "invalid metadata key"
        );
        ensure!(
            v.len() <= MAX_METADATA_VALUE_LEN && !has_control_chars(v),
            "invalid metadata value for key '{k}'"
        );
    }
    Ok(())
}

/// Strictly validate a single proposal's shape, bounds, and semantic fields.
pub fn validate_proposal(proposal: &PluginProposal, expected_event_id: u64) -> Result<()> {
    match proposal {
        PluginProposal::EmitFinding {
            rule_id,
            summary,
            labels,
            ..
        } => {
            ensure!(
                is_valid_plugin_id(rule_id),
                "invalid rule_id '{rule_id}' (expected [a-z0-9_-]{{1,{MAX_PLUGIN_ID_LEN}}})"
            );
            ensure!(
                !summary.is_empty()
                    && summary.len() <= MAX_SUMMARY_LEN
                    && !has_control_chars(summary),
                "invalid finding summary (empty, >{MAX_SUMMARY_LEN} bytes, or contains control chars)"
            );
            validate_metadata_map(labels)?;
        }
        PluginProposal::ProposeQuarantineIp {
            ip,
            ttl_secs,
            reason,
        } => {
            let parsed: IpAddr = ip
                .parse()
                .with_context(|| format!("invalid quarantine IP '{ip}'"))?;
            if is_disallowed_quarantine_ip(parsed) {
                bail!(
                    "refusing quarantine proposal for reserved/non-public IP '{ip}'"
                );
            }
            ensure!(
                (*ttl_secs >= MIN_QUARANTINE_TTL_SECS) && (*ttl_secs <= MAX_QUARANTINE_TTL_SECS),
                "quarantine ttl_secs {ttl_secs} outside [{MIN_QUARANTINE_TTL_SECS}, {MAX_QUARANTINE_TTL_SECS}]"
            );
            ensure!(
                !reason.is_empty()
                    && reason.len() <= MAX_REASON_LEN
                    && !has_control_chars(reason),
                "invalid quarantine reason"
            );
        }
        PluginProposal::EnrichMetadata { event_id, entries } => {
            ensure!(
                *event_id == expected_event_id,
                "enrich_metadata event_id {event_id} does not match delivered event_id {expected_event_id}"
            );
            ensure!(!entries.is_empty(), "enrich_metadata entries cannot be empty");
            validate_metadata_map(entries)?;
        }
    }
    Ok(())
}

/// Write a single length-prefixed JSON frame to `writer`.
pub fn write_frame<W: Write>(writer: &mut W, msg: &PluginMessage) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("failed to serialize plugin message")?;
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_FRAME_BYTES,
        "plugin frame length {} out of bounds (max {MAX_FRAME_BYTES})",
        payload.len()
    );
    let len_be = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .context("failed to write plugin frame header")?;
    writer
        .write_all(&payload)
        .context("failed to write plugin frame body")?;
    writer.flush().context("failed to flush plugin frame")?;
    Ok(())
}

/// Read and decode a single bounded length-prefixed JSON frame from `reader`.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<PluginMessage> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            anyhow::anyhow!("plugin connection closed before frame header")
        } else {
            anyhow::Error::new(err).context("failed to read plugin frame header")
        }
    })?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        frame_len > 0 && frame_len <= MAX_FRAME_BYTES,
        "plugin frame length {frame_len} rejected (allowed 1..={MAX_FRAME_BYTES})"
    );
    let mut body = vec![0u8; frame_len];
    reader
        .read_exact(&mut body)
        .context("truncated plugin frame body")?;
    let msg: PluginMessage =
        serde_json::from_slice(&body).context("malformed plugin JSON frame")?;
    Ok(msg)
}

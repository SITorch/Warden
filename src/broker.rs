//! broker.rs — fixed-protocol boundary for the privileged `warden-bpf` broker.
//!
//! rc.8 runs the eBPF load and attach path in the same process as every parser
//! and protocol handler. Phase 1a drops the setup-only capabilities after
//! attach; Phase 1b moves load/attach authority into a separate broker process.
//! This module is the shared, auditable foundation for that boundary:
//!
//! * **Pinned object manifest.** The broker verifies the embedded `warden.bpf.o`
//!   against compile-time length, FNV-1a and SHA-256 constants before loading it.
//!   Nothing about the object is accepted from the core process.
//! * **Bounded attach request.** [`AttachSpec`] carries only the policy choices
//!   `Loaded::attach_v4` needs (ring size, validated cgroup directories, XDP
//!   interface names and flags). It is a fixed binary layout with strict counts,
//!   lengths, duplicate checks and `/sys/fs/cgroup/...` target validation; there
//!   is no arbitrary program name, object path, or attach opcode.
//! * **Authenticated local transport.** Framing is a fixed 24-byte big-endian
//!   header plus a bounded payload over `AF_UNIX`/`SOCK_SEQPACKET`. Peer identity
//!   is read from `SO_PEERCRED`; map/ring descriptors travel only as
//!   `SCM_RIGHTS` ancillary data with an explicit descriptor cap. Malformed,
//!   truncated, oversize, or wrong-version frames fail closed.
//!
//! `broker/session.rs` wires this foundation to `Loaded::attach_v4_with_map_fds`
//! in the broker process and to `Loaded::from_broker` in the unprivileged core;
//! `broker/metadata.rs` carries the bounded attach facts alongside the
//! descriptors. See
//! `docs/security/WARDEN_RC9_PRIVILEGE_AND_TRUST_BOUNDARY_ADR.md`.

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Component, Path};
use std::ptr;

use anyhow::{anyhow, bail, Context};

use crate::xdp::validate_iface_name;

/// Protocol magic: "WDNBRK" + binary protocol version 01.
pub const PROTOCOL_MAGIC: [u8; 8] = *b"WDNBRK01";
pub const PROTOCOL_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 24;
/// Upper bound for one message payload (headers excluded).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Upper bound for one framed message including its header.
pub const MAX_FRAME_BYTES: usize = HEADER_LEN + MAX_PAYLOAD_BYTES;
/// Maximum file descriptors carried in one `SCM_RIGHTS` message.
pub const MAX_FDS_PER_MESSAGE: usize = 32;
const MAX_FIELD_BYTES: usize = 512;
const MAX_CGROUP_TARGETS: usize = 64;
const MAX_XDP_INTERFACES: usize = 16;
const RING_BYTES_MIN: u32 = 4096;
const RING_BYTES_MAX: u32 = 1 << 30;
const PAGE_BYTES: u32 = 4096;

/// Pinned identity of the embedded object this build was qualified against.
/// A rebuild changes the object bytes and must update these constants; the
/// broker refuses to load a mismatch.
pub const PINNED_OBJECT_LEN: usize = 2190632;
pub const PINNED_OBJECT_FNV1A64: u64 = 0x7cc7028511f5bce3;
pub const PINNED_OBJECT_SHA256: [u8; 32] = [
    0x78, 0xe6, 0x4f, 0xe5, 0x79, 0x82, 0x8b, 0xec, 0x8d, 0x1f, 0x9c, 0xd5, 0xfb, 0xe2, 0x83, 0x07,
    0x3f, 0xd2, 0xb8, 0x67, 0x59, 0x1a, 0x63, 0x61, 0x24, 0x7d, 0xa8, 0x97, 0x5a, 0x8a, 0x4f, 0x90,
];

/// Identity of an eBPF object, computed locally. The broker never accepts this
/// from a peer; it uses it to compare the embedded bytes against the pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectManifest {
    pub len: usize,
    pub fnv1a64: u64,
    pub sha256: [u8; 32],
}

impl ObjectManifest {
    /// Compute the manifest for an object byte slice.
    pub fn of(bytes: &[u8]) -> Self {
        let mut fnv: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in bytes {
            fnv ^= u64::from(*byte);
            fnv = fnv.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Self {
            len: bytes.len(),
            fnv1a64: fnv,
            sha256: crate::hmac::sha256(bytes),
        }
    }

    /// The compile-time pinned manifest.
    pub fn pinned() -> Self {
        Self {
            len: PINNED_OBJECT_LEN,
            fnv1a64: PINNED_OBJECT_FNV1A64,
            sha256: PINNED_OBJECT_SHA256,
        }
    }

    /// Verify `bytes` exactly match this manifest, naming every differing
    /// dimension so an operator can diagnose an accidental rebuild.
    pub fn verify(&self, bytes: &[u8]) -> anyhow::Result<()> {
        if bytes.len() != self.len {
            bail!(
                "embedded object length {} does not match pinned length {}",
                bytes.len(),
                self.len
            );
        }
        let actual = Self::of(bytes);
        if actual.fnv1a64 != self.fnv1a64 {
            bail!(
                "embedded object fnv1a64 0x{:016x} does not match pinned 0x{:016x}",
                actual.fnv1a64,
                self.fnv1a64
            );
        }
        if actual.sha256 != self.sha256 {
            bail!(
                "embedded object sha256 {} does not match pinned {}",
                hex_lower(&actual.sha256),
                hex_lower(&self.sha256)
            );
        }
        Ok(())
    }
}

/// Verify the object embedded in this binary against the compile-time pin.
pub fn verify_embedded_object() -> anyhow::Result<ObjectManifest> {
    let manifest = ObjectManifest::pinned();
    manifest
        .verify(crate::loader::obj_bytes())
        .context("embedded eBPF object failed pinned manifest verification")?;
    Ok(manifest)
}

/// Lowercase hexadecimal representation of a 32-byte SHA-256 digest.
pub fn hex_lower(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Why a wire message was rejected. Errors never echo unbounded input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TooShort(usize),
    TooLarge(usize),
    BadMagic,
    UnsupportedVersion(u16),
    UnknownKind(u16),
    ReservedFlags(u32),
    LengthMismatch { declared: usize, actual: usize },
    InvalidPayload(&'static str),
    InvalidResponseCode(u16),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "frame of {n} bytes is shorter than the 24-byte header"),
            Self::TooLarge(n) => write!(
                f,
                "frame of {n} bytes exceeds the {MAX_FRAME_BYTES}-byte limit"
            ),
            Self::BadMagic => write!(f, "frame magic does not match the broker protocol"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported broker protocol version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown broker message kind {k}"),
            Self::ReservedFlags(flags) => {
                write!(f, "reserved header flags must be zero, got 0x{flags:08x}")
            }
            Self::LengthMismatch { declared, actual } => {
                write!(
                    f,
                    "header declares {declared} payload bytes, frame carries {actual}"
                )
            }
            Self::InvalidPayload(reason) => write!(f, "invalid broker payload: {reason}"),
            Self::InvalidResponseCode(code) => write!(f, "unknown broker response code {code}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    Hello = 1,
    Attach = 2,
    Status = 3,
    Shutdown = 4,
    Response = 5,
}

impl MessageKind {
    fn from_u16(value: u16) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Attach),
            3 => Ok(Self::Status),
            4 => Ok(Self::Shutdown),
            5 => Ok(Self::Response),
            other => Err(ProtocolError::UnknownKind(other)),
        }
    }
}

/// Fixed response codes. Any non-`Ok` code is a refusal; the core must treat
/// the broker call as failed and never infer success from a connection.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    Ok = 0,
    Rejected = 1,
    UnsupportedVersion = 2,
    UnauthorizedPeer = 3,
    InvalidRequest = 4,
    InternalError = 5,
}

impl ResponseCode {
    fn from_u16(value: u16) -> Result<Self, ProtocolError> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::UnsupportedVersion),
            3 => Ok(Self::UnauthorizedPeer),
            4 => Ok(Self::InvalidRequest),
            5 => Ok(Self::InternalError),
            other => Err(ProtocolError::InvalidResponseCode(other)),
        }
    }
}

/// Bounded startup attach request. The broker validates every target itself;
/// these strings are *requests*, not trusted paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachSpec {
    pub ring_bytes: u32,
    pub egress_cgroup: Option<String>,
    pub extra_egress_cgroups: Vec<String>,
    pub egress_arm: bool,
    pub wire_tap_cgroups: Vec<String>,
    pub xdp_interfaces: Vec<String>,
    pub xdp_offload: bool,
    pub xdp_allow_generic_fallback: bool,
}

impl Default for AttachSpec {
    fn default() -> Self {
        Self {
            ring_bytes: 4 * 1024 * 1024,
            egress_cgroup: None,
            extra_egress_cgroups: Vec::new(),
            egress_arm: false,
            wire_tap_cgroups: Vec::new(),
            xdp_interfaces: Vec::new(),
            xdp_offload: false,
            xdp_allow_generic_fallback: false,
        }
    }
}

fn cgroup_target_reason(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("empty cgroup target");
    }
    if path.len() > MAX_FIELD_BYTES {
        return Err("cgroup target exceeds field limit");
    }
    if !path.starts_with("/sys/fs/cgroup/") {
        return Err("cgroup target must be under /sys/fs/cgroup/");
    }
    if path.contains("//") || path.ends_with('/') {
        return Err("cgroup target contains an empty component");
    }
    if path
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err("cgroup target contains a traversal or dot component");
    }
    if path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err("cgroup target contains control bytes");
    }
    let parsed = Path::new(path);
    if parsed
        .components()
        .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err("cgroup target contains a traversal or alias component");
    }
    Ok(())
}

fn validate_string_list(
    list: &[String],
    max_count: usize,
    kind: &'static str,
    check: fn(&str) -> Result<(), &'static str>,
) -> Result<(), ProtocolError> {
    if list.len() > max_count {
        return Err(ProtocolError::InvalidPayload(kind));
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in list {
        check(item).map_err(|_| ProtocolError::InvalidPayload(kind))?;
        if !seen.insert(item.as_str()) {
            return Err(ProtocolError::InvalidPayload(kind));
        }
    }
    Ok(())
}

fn iface_reason(name: &str) -> Result<(), &'static str> {
    validate_iface_name(name).map_err(|_| "invalid XDP interface name")
}

impl AttachSpec {
    /// Validate every field under the broker's fixed limits.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.ring_bytes < RING_BYTES_MIN
            || self.ring_bytes > RING_BYTES_MAX
            || !self.ring_bytes.is_multiple_of(PAGE_BYTES)
        {
            return Err(ProtocolError::InvalidPayload(
                "ring_bytes must be a page-aligned value in [4 KiB, 1 GiB]",
            ));
        }
        if self.egress_arm && self.egress_cgroup.is_none() {
            return Err(ProtocolError::InvalidPayload(
                "egress_arm requires an egress cgroup target",
            ));
        }
        if !self.extra_egress_cgroups.is_empty() && self.egress_cgroup.is_none() {
            return Err(ProtocolError::InvalidPayload(
                "extra egress cgroups require a primary egress cgroup",
            ));
        }
        if let Some(ref primary) = self.egress_cgroup {
            cgroup_target_reason(primary)
                .map_err(|_| ProtocolError::InvalidPayload("invalid primary egress cgroup"))?;
        }
        validate_string_list(
            &self.extra_egress_cgroups,
            MAX_CGROUP_TARGETS,
            "invalid extra egress cgroup list",
            cgroup_target_reason,
        )?;
        if let Some(ref primary) = self.egress_cgroup {
            if self.extra_egress_cgroups.iter().any(|p| p == primary) {
                return Err(ProtocolError::InvalidPayload(
                    "primary egress cgroup repeated in extra list",
                ));
            }
        }
        validate_string_list(
            &self.wire_tap_cgroups,
            MAX_CGROUP_TARGETS,
            "invalid wire-tap cgroup list",
            cgroup_target_reason,
        )?;
        validate_string_list(
            &self.xdp_interfaces,
            MAX_XDP_INTERFACES,
            "invalid XDP interface list",
            iface_reason,
        )?;
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        if self.wire_tap_cgroups.len() > MAX_CGROUP_TARGETS
            || self.extra_egress_cgroups.len() > MAX_CGROUP_TARGETS
            || self.xdp_interfaces.len() > MAX_XDP_INTERFACES
        {
            return Err(ProtocolError::InvalidPayload("attach list exceeds limit"));
        }
        let mut w = Writer::default();
        w.u32(self.ring_bytes);
        let mut flags = 0u8;
        if self.egress_arm {
            flags |= 1;
        }
        if self.xdp_offload {
            flags |= 2;
        }
        if self.xdp_allow_generic_fallback {
            flags |= 4;
        }
        w.u8(flags);
        match &self.egress_cgroup {
            Some(path) => w.string(path)?,
            None => w.u16(0),
        }
        w.u16(
            u16::try_from(self.extra_egress_cgroups.len())
                .map_err(|_| ProtocolError::InvalidPayload("too many extra egress cgroups"))?,
        );
        for path in &self.extra_egress_cgroups {
            w.string(path)?;
        }
        w.u16(
            u16::try_from(self.wire_tap_cgroups.len())
                .map_err(|_| ProtocolError::InvalidPayload("too many wire-tap cgroups"))?,
        );
        for path in &self.wire_tap_cgroups {
            w.string(path)?;
        }
        w.u16(
            u16::try_from(self.xdp_interfaces.len())
                .map_err(|_| ProtocolError::InvalidPayload("too many XDP interfaces"))?,
        );
        for iface in &self.xdp_interfaces {
            w.string(iface)?;
        }
        if w.buf.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::InvalidPayload(
                "attach payload exceeds limit",
            ));
        }
        Ok(w.buf)
    }

    fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(payload);
        let ring_bytes = r.u32()?;
        let flags = r.u8()?;
        if flags & !0x07 != 0 {
            return Err(ProtocolError::InvalidPayload(
                "attach flags contain unknown bits",
            ));
        }
        let primary = r.optional_string()?;
        let extra_count = r.u16()? as usize;
        if extra_count > MAX_CGROUP_TARGETS {
            return Err(ProtocolError::InvalidPayload(
                "too many extra egress cgroups",
            ));
        }
        let mut extra_egress_cgroups = Vec::with_capacity(extra_count);
        for _ in 0..extra_count {
            extra_egress_cgroups.push(r.required_string()?);
        }
        let wire_count = r.u16()? as usize;
        if wire_count > MAX_CGROUP_TARGETS {
            return Err(ProtocolError::InvalidPayload("too many wire-tap cgroups"));
        }
        let mut wire_tap_cgroups = Vec::with_capacity(wire_count);
        for _ in 0..wire_count {
            wire_tap_cgroups.push(r.required_string()?);
        }
        let xdp_count = r.u16()? as usize;
        if xdp_count > MAX_XDP_INTERFACES {
            return Err(ProtocolError::InvalidPayload("too many XDP interfaces"));
        }
        let mut xdp_interfaces = Vec::with_capacity(xdp_count);
        for _ in 0..xdp_count {
            xdp_interfaces.push(r.required_string()?);
        }
        if !r.is_empty() {
            return Err(ProtocolError::InvalidPayload(
                "trailing bytes in attach payload",
            ));
        }
        let spec = Self {
            ring_bytes,
            egress_cgroup: primary,
            extra_egress_cgroups,
            egress_arm: flags & 1 != 0,
            wire_tap_cgroups,
            xdp_interfaces,
            xdp_offload: flags & 2 != 0,
            xdp_allow_generic_fallback: flags & 4 != 0,
        };
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    fn string(&mut self, value: &str) -> Result<(), ProtocolError> {
        if value.len() > MAX_FIELD_BYTES {
            return Err(ProtocolError::InvalidPayload("string field exceeds limit"));
        }
        let len = u16::try_from(value.len())
            .map_err(|_| ProtocolError::InvalidPayload("string field too long"))?;
        self.u16(len);
        self.bytes(value.as_bytes());
        Ok(())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ProtocolError::InvalidPayload("payload length overflow"))?;
        if end > self.buf.len() {
            return Err(ProtocolError::InvalidPayload("truncated payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn required_string(&mut self) -> Result<String, ProtocolError> {
        let len = self.u16()? as usize;
        if len == 0 || len > MAX_FIELD_BYTES {
            return Err(ProtocolError::InvalidPayload("invalid string field length"));
        }
        let bytes = self.take(len)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ProtocolError::InvalidPayload("string field is not UTF-8"))?;
        Ok(text.to_owned())
    }

    fn optional_string(&mut self) -> Result<Option<String>, ProtocolError> {
        let len = self.u16()? as usize;
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_FIELD_BYTES {
            return Err(ProtocolError::InvalidPayload("invalid string field length"));
        }
        let bytes = self.take(len)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ProtocolError::InvalidPayload("string field is not UTF-8"))?;
        Ok(Some(text.to_owned()))
    }
}

/// One protocol message. Request IDs correlate responses; they are chosen by
/// the core and echoed verbatim by the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello {
        request_id: u32,
    },
    Attach {
        request_id: u32,
        spec: AttachSpec,
    },
    Status {
        request_id: u32,
    },
    Shutdown {
        request_id: u32,
    },
    Response {
        request_id: u32,
        code: ResponseCode,
        data: Vec<u8>,
    },
}

impl Message {
    pub fn request_id(&self) -> u32 {
        match self {
            Self::Hello { request_id }
            | Self::Attach { request_id, .. }
            | Self::Status { request_id }
            | Self::Shutdown { request_id }
            | Self::Response { request_id, .. } => *request_id,
        }
    }

    fn kind(&self) -> MessageKind {
        match self {
            Self::Hello { .. } => MessageKind::Hello,
            Self::Attach { .. } => MessageKind::Attach,
            Self::Status { .. } => MessageKind::Status,
            Self::Shutdown { .. } => MessageKind::Shutdown,
            Self::Response { .. } => MessageKind::Response,
        }
    }

    /// Encode to the fixed big-endian wire format.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let payload = match self {
            Self::Hello { .. } | Self::Status { .. } | Self::Shutdown { .. } => Vec::new(),
            Self::Attach { spec, .. } => spec.encode()?,
            Self::Response { code, data, .. } => {
                if data.len() > MAX_PAYLOAD_BYTES - 2 {
                    return Err(ProtocolError::InvalidPayload(
                        "response data exceeds payload limit",
                    ));
                }
                let mut w = Writer::default();
                w.u16(*code as u16);
                w.bytes(data);
                w.buf
            }
        };
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::InvalidPayload("payload exceeds limit"));
        }
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&PROTOCOL_MAGIC);
        frame.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(&(self.kind() as u16).to_be_bytes());
        frame.extend_from_slice(&self.request_id().to_be_bytes());
        frame.extend_from_slice(
            &u32::try_from(payload.len())
                .map_err(|_| ProtocolError::InvalidPayload("payload length overflow"))?
                .to_be_bytes(),
        );
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decode one complete frame with strict exact-length validation.
    pub fn decode(frame: &[u8]) -> Result<Self, ProtocolError> {
        if frame.len() < HEADER_LEN {
            return Err(ProtocolError::TooShort(frame.len()));
        }
        if frame.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::TooLarge(frame.len()));
        }
        if frame[..8] != PROTOCOL_MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = u16::from_be_bytes([frame[8], frame[9]]);
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let kind = MessageKind::from_u16(u16::from_be_bytes([frame[10], frame[11]]))?;
        let request_id = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);
        let declared = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]) as usize;
        if declared > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::TooLarge(HEADER_LEN + declared));
        }
        let flags = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);
        if flags != 0 {
            return Err(ProtocolError::ReservedFlags(flags));
        }
        let actual = frame.len() - HEADER_LEN;
        if declared != actual {
            return Err(ProtocolError::LengthMismatch { declared, actual });
        }
        let payload = &frame[HEADER_LEN..];
        match kind {
            MessageKind::Hello => {
                if !payload.is_empty() {
                    return Err(ProtocolError::InvalidPayload("hello payload must be empty"));
                }
                Ok(Self::Hello { request_id })
            }
            MessageKind::Attach => Ok(Self::Attach {
                request_id,
                spec: AttachSpec::decode(payload)?,
            }),
            MessageKind::Status => {
                if !payload.is_empty() {
                    return Err(ProtocolError::InvalidPayload(
                        "status payload must be empty",
                    ));
                }
                Ok(Self::Status { request_id })
            }
            MessageKind::Shutdown => {
                if !payload.is_empty() {
                    return Err(ProtocolError::InvalidPayload(
                        "shutdown payload must be empty",
                    ));
                }
                Ok(Self::Shutdown { request_id })
            }
            MessageKind::Response => {
                if payload.len() < 2 {
                    return Err(ProtocolError::InvalidPayload("short response payload"));
                }
                let code = ResponseCode::from_u16(u16::from_be_bytes([payload[0], payload[1]]))?;
                Ok(Self::Response {
                    request_id,
                    code,
                    data: payload[2..].to_vec(),
                })
            }
        }
    }
}

/// Effective credentials of the process at the other end of an `AF_UNIX`
/// socket, read from the kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// Read `SO_PEERCRED` from a connected Unix socket.
pub fn peer_credentials(fd: BorrowedFd<'_>) -> anyhow::Result<PeerCredentials> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` points to writable storage for exactly `len` bytes; the
    // kernel writes a `ucred` structure and does not retain the pointer.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("getsockopt(SO_PEERCRED) failed");
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        bail!(
            "SO_PEERCRED returned {} bytes, expected {}",
            len,
            std::mem::size_of::<libc::ucred>()
        );
    }
    // SAFETY: `getsockopt` succeeded and reported the full `ucred` size, so the
    // structure is initialized.
    let cred = unsafe { cred.assume_init() };
    if cred.pid <= 0 {
        bail!("SO_PEERCRED returned non-positive peer pid {}", cred.pid);
    }
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Verify that the connected peer runs as the expected uid and gid. This is the
/// authentication step every broker accept must perform before reading a frame.
pub fn authorize_peer(
    fd: BorrowedFd<'_>,
    expected_uid: u32,
    expected_gid: u32,
) -> anyhow::Result<PeerCredentials> {
    let cred = peer_credentials(fd)?;
    if cred.uid != expected_uid || cred.gid != expected_gid {
        bail!(
            "peer credentials rejected: got uid={} gid={} pid={}, expected uid={expected_uid} gid={expected_gid}",
            cred.uid,
            cred.gid,
            cred.pid
        );
    }
    Ok(cred)
}

/// Send one message, optionally with file descriptors attached as
/// `SCM_RIGHTS`. The sender retains ownership of the descriptors.
pub fn send_message(fd: BorrowedFd<'_>, message: &Message, fds: &[RawFd]) -> anyhow::Result<()> {
    if fds.len() > MAX_FDS_PER_MESSAGE {
        bail!(
            "refusing to send {} file descriptors (limit {MAX_FDS_PER_MESSAGE})",
            fds.len()
        );
    }
    let bytes = message
        .encode()
        .map_err(|e| anyhow!("encode broker message: {e}"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        bail!("encoded frame exceeds protocol maximum");
    }
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut c_void,
        iov_len: bytes.len(),
    };
    let mut control_storage: Vec<u64> = Vec::new();
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    if !fds.is_empty() {
        let fd_bytes = fds
            .len()
            .checked_mul(std::mem::size_of::<RawFd>())
            .ok_or_else(|| anyhow!("descriptor payload length overflow"))?;
        let fd_bytes_u32 =
            u32::try_from(fd_bytes).map_err(|_| anyhow!("descriptor payload too large"))?;
        // SAFETY: `CMSG_SPACE` is a pure const arithmetic function over its arg.
        let space = unsafe { libc::CMSG_SPACE(fd_bytes_u32) } as usize;
        let words = space.div_ceil(std::mem::size_of::<u64>());
        control_storage.resize(words, 0);
        let control_ptr = control_storage.as_mut_ptr().cast::<u8>();
        // SAFETY: the aligned storage is at least CMSG_SPACE(fd_bytes) bytes;
        // CMSG_FIRSTHDR/ CMSG_DATA derive offsets inside that space.
        unsafe {
            let cmsg = control_ptr.cast::<libc::cmsghdr>();
            ptr::write(
                cmsg,
                libc::cmsghdr {
                    cmsg_len: libc::CMSG_LEN(fd_bytes_u32) as usize,
                    cmsg_level: libc::SOL_SOCKET,
                    cmsg_type: libc::SCM_RIGHTS,
                },
            );
            let data = libc::CMSG_DATA(cmsg);
            ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), data, fd_bytes);
        }
        header.msg_control = control_ptr.cast::<c_void>();
        header.msg_controllen = space;
    }
    loop {
        // SAFETY: `header` references live `bytes`, `iov`, and `control_storage`
        // buffers for the duration of the call; `sendmsg` does not retain them.
        let rc = unsafe { libc::sendmsg(fd.as_raw_fd(), &header, libc::MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("sendmsg on broker socket failed");
        }
        if rc as usize != bytes.len() {
            bail!(
                "short seqpacket send: wrote {} of {} bytes",
                rc,
                bytes.len()
            );
        }
        return Ok(());
    }
}

/// Receive one message and any attached descriptors. Returns `Ok(None)` on a
/// clean peer EOF. Any protocol error drops (and therefore closes) every
/// descriptor received with the bad frame.
pub fn recv_message(fd: BorrowedFd<'_>) -> anyhow::Result<Option<(Message, Vec<OwnedFd>)>> {
    let mut buffer = vec![0u8; MAX_FRAME_BYTES + 1];
    // Enough aligned ancillary storage for the descriptor cap.
    let max_fd_bytes = MAX_FDS_PER_MESSAGE * std::mem::size_of::<RawFd>();
    let max_fd_bytes_u32 =
        u32::try_from(max_fd_bytes).map_err(|_| anyhow!("descriptor space size overflow"))?;
    // SAFETY: pure arithmetic function.
    let control_capacity = unsafe { libc::CMSG_SPACE(max_fd_bytes_u32) } as usize;
    let control_words = control_capacity.div_ceil(std::mem::size_of::<u64>());
    let mut control_storage = vec![0u64; control_words];

    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast::<c_void>(),
        iov_len: buffer.len(),
    };
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control_storage.as_mut_ptr().cast::<c_void>();
    header.msg_controllen = control_words * std::mem::size_of::<u64>();

    let n = loop {
        // SAFETY: every pointer in `header` references live writable storage
        // sized above for this call; `recvmsg` does not retain them.
        let rc = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("recvmsg on broker socket failed");
        }
        break rc as usize;
    };

    // Parse descriptors first so every descriptor installed in this process is
    // owned (and closed on every later error path).
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: `header` was filled by recvmsg; control buffer is aligned and has
    // `header.msg_controllen` valid bytes. We walk complete cmsghdrs only.
    unsafe {
        let controllen = header.msg_controllen;
        let base = header.msg_control.cast::<u8>();
        if controllen > control_words * std::mem::size_of::<u64>() {
            bail!("recvmsg reported control length beyond supplied buffer");
        }
        // R39-T1-02: Use libc::CMSG_LEN(0) matching kernel CMSG_DATA offset.
        // R39-T1-03: Always drain and wrap all kernel-installed SCM_RIGHTS FDs into
        // OwnedFd before returning any validation error so no descriptors can leak.
        let mut offset = 0usize;
        let min_cmsg = libc::CMSG_LEN(0) as usize;
        let mut cmsg_err: Option<anyhow::Error> = None;
        while offset + min_cmsg <= controllen {
            let cmsg = base.add(offset).cast::<libc::cmsghdr>();
            let cmsg_len = (*cmsg).cmsg_len;
            if cmsg_len < min_cmsg || offset.saturating_add(cmsg_len) > controllen {
                if cmsg_err.is_none() {
                    cmsg_err = Some(anyhow::anyhow!(
                        "malformed ancillary control message length {cmsg_len}"
                    ));
                }
                break;
            }
            let level = (*cmsg).cmsg_level;
            let kind = (*cmsg).cmsg_type;
            let data_len = cmsg_len - min_cmsg;
            if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
                if !data_len.is_multiple_of(std::mem::size_of::<RawFd>()) && cmsg_err.is_none() {
                    cmsg_err = Some(anyhow::anyhow!(
                        "SCM_RIGHTS payload length {data_len} is not descriptor-aligned"
                    ));
                }
                let count = data_len / std::mem::size_of::<RawFd>();
                if fds.len().saturating_add(count) > MAX_FDS_PER_MESSAGE && cmsg_err.is_none() {
                    cmsg_err = Some(anyhow::anyhow!(
                        "received more than {MAX_FDS_PER_MESSAGE} file descriptors"
                    ));
                }
                let data = libc::CMSG_DATA(cmsg);
                for index in 0..count {
                    let mut raw: RawFd = -1;
                    ptr::copy_nonoverlapping(
                        data.add(index * std::mem::size_of::<RawFd>()),
                        (&mut raw as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    if raw < 0 {
                        if cmsg_err.is_none() {
                            cmsg_err = Some(anyhow::anyhow!(
                                "SCM_RIGHTS carried an invalid descriptor {raw}"
                            ));
                        }
                    } else {
                        // SAFETY: `raw` was just installed into this process by the
                        // kernel as an SCM_RIGHTS descriptor; ownership transfers to
                        // `OwnedFd`, which closes it on every subsequent error path.
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
            } else if cmsg_err.is_none() {
                cmsg_err = Some(anyhow::anyhow!(
                    "unexpected ancillary data level={level} type={kind}"
                ));
            }
            let next = cmsg_align(cmsg_len);
            if next == 0 {
                if cmsg_err.is_none() {
                    cmsg_err = Some(anyhow::anyhow!("zero-length ancillary step"));
                }
                break;
            }
            offset = offset.saturating_add(next);
        }
        if let Some(err) = cmsg_err {
            return Err(err);
        }
        if offset != controllen && offset < controllen {
            // Trailing bytes that cannot hold a cmsghdr are malformed padding.
            bail!("trailing bytes in ancillary control buffer");
        }
    }

    if header.msg_flags & libc::MSG_CTRUNC != 0 {
        bail!("ancillary data was truncated by the kernel");
    }
    if header.msg_flags & libc::MSG_TRUNC != 0 || n > MAX_FRAME_BYTES {
        bail!("datagram exceeded the {MAX_FRAME_BYTES}-byte frame limit");
    }
    if n == 0 {
        // A clean EOF has no payload and no descriptors. A zero-length
        // seqpacket datagram with SCM_RIGHTS would otherwise slip past the
        // clean-EOF return and leak the installed descriptors; close them by
        // dropping `fds` and reject the frame.
        if fds.is_empty() {
            return Ok(None);
        }
        bail!("zero-length datagram carried file descriptors");
    }
    let message =
        Message::decode(&buffer[..n]).map_err(|e| anyhow!("decode broker message: {e}"))?;
    Ok(Some((message, fds)))
}

/// Ask the kernel whether a connected peer still has the socket open. The
/// broker protocol is request/response only, so any pending readable data is
/// treated the same as EOF: the session is no longer in a known-good state.
/// Returns `true` only when the peer is open and the receive queue is empty.
pub fn peer_connection_alive(fd: BorrowedFd<'_>) -> bool {
    let mut byte = 0u8;
    loop {
        // SAFETY: `byte` is a writable 1-byte buffer and `recv` with
        // MSG_PEEK|MSG_DONTWAIT does not retain the pointer or block.
        let rc = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                (&mut byte as *mut u8).cast::<c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if rc > 0 {
            return false;
        }
        if rc == 0 {
            return false;
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => return true,
            _ => return false,
        }
    }
}

/// M-04: set `SO_RCVTIMEO` on a connected broker/priv-broker session. A peer
/// that completes authentication and then stops sending can otherwise pin a
/// broker worker in `recvmsg` indefinitely (head-of-line denial of service).
pub fn set_receive_timeout(fd: BorrowedFd<'_>, timeout: std::time::Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `fd` is a live socket descriptor and `tv` is an initialized
    // `timeval`; `setsockopt` copies it and does not retain the pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast::<c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// R28-T2-01: set `SO_SNDTIMEO` on a connected broker/priv-broker socket so a
/// slow-draining peer cannot block `sendmsg` indefinitely.
pub fn set_send_timeout(fd: BorrowedFd<'_>, timeout: std::time::Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval).cast::<c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// M-04: return true only when `path` is a socket with no live listener. A
/// live listener answers `connect(2)` (or returns `EINPROGRESS`); a stale
/// socket file left by an unclean shutdown returns `ECONNREFUSED`. Anything
/// else is treated as not-stale so we never unlink a path we do not own.
fn stale_listener_at(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return false;
    }
    // SAFETY: zeroed sockaddr_un is valid before fields are set.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return false;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // SAFETY: bytes.len() < sun_path.len(); remaining bytes stay NUL.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    // SAFETY: plain socket(2) with scalar arguments.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return false;
    }
    // SAFETY: `raw` is a fresh descriptor owned by this function.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: valid descriptor and initialized sockaddr for this path.
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return false;
    }
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECONNREFUSED) | Some(libc::ENOENT)
    )
}

/// First descriptor passed by systemd socket activation (`SD_LISTEN_FDS_START`).
pub const SYSTEMD_LISTEN_FDS_START: RawFd = 3;

/// How a broker listener was obtained. Socket-activated listeners remain owned
/// by the socket unit and must not be unlinked when a broker session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerAcquisition {
    ManualBind,
    SystemdActivation,
}

fn parse_listen_env_u32(name: &str, raw: &std::ffi::OsStr) -> anyhow::Result<u32> {
    let text = raw
        .to_str()
        .ok_or_else(|| anyhow!("{name} is not valid UTF-8"))?;
    text.parse::<u32>()
        .with_context(|| format!("{name} must be an unsigned integer, got {text:?}"))
}

/// Open and validate the directory that will hold (or already holds) a broker
/// Unix socket. The returned descriptor is pinned with `O_NOFOLLOW` so callers
/// can use `fstatat`/`unlinkat`/`fchownat`/`fchmodat` without path races.
fn open_trusted_socket_parent(parent_path: &Path, allowed_gid: u32) -> anyhow::Result<OwnedFd> {
    let parent_c =
        std::ffi::CString::new(parent_path.as_os_str().as_bytes()).with_context(|| {
            format!(
                "broker socket parent path {} contains NUL",
                parent_path.display()
            )
        })?;
    let parent_fd_raw = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if parent_fd_raw < 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!("opening broker socket parent dir {}", parent_path.display())
        });
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(parent_fd_raw) };
    // R32-T1-05: Validate parent_fd ownership and permissions via fstat before
    // trusting any bind/unlink/fstatat/fchmodat operation inside the directory.
    let mut pst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(parent_fd.as_raw_fd(), &mut pst) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "fstat on broker socket parent dir {}",
                parent_path.display()
            )
        });
    }
    let euid = unsafe { libc::geteuid() };
    if pst.st_uid != 0 && pst.st_uid != euid {
        bail!(
            "refusing broker socket parent dir {} owned by untrusted uid {} (expected 0 or {})",
            parent_path.display(),
            pst.st_uid,
            euid
        );
    }
    if (pst.st_mode & 0o002) != 0 && (pst.st_mode & libc::S_ISVTX) == 0 {
        bail!(
            "refusing world-writable non-sticky broker socket parent dir {} (mode {:04o})",
            parent_path.display(),
            pst.st_mode & 0o7777
        );
    }
    // R35-T1-03: Reject group-writable non-sticky parent dirs unless st_gid matches
    // the configured socket_gid or effective gid (or root gid 0).
    let egid = unsafe { libc::getegid() };
    if (pst.st_mode & 0o020) != 0
        && (pst.st_mode & libc::S_ISVTX) == 0
        && pst.st_gid != 0
        && pst.st_gid != egid
        && pst.st_gid != allowed_gid
    {
        bail!(
            "refusing group-writable non-sticky broker socket parent dir {} owned by untrusted gid {} (mode {:04o})",
            parent_path.display(),
            pst.st_gid,
            pst.st_mode & 0o7777
        );
    }
    // R35-T1-03: Verify parent path still resolves to the exact validated (st_dev, st_ino).
    let parent_meta = std::fs::symlink_metadata(parent_path).with_context(|| {
        format!(
            "re-statting broker socket parent dir {}",
            parent_path.display()
        )
    })?;
    use std::os::unix::fs::MetadataExt as _;
    if parent_meta.dev() != pst.st_dev || parent_meta.ino() != pst.st_ino {
        bail!(
            "broker socket parent dir {} changed identity during validation",
            parent_path.display()
        );
    }
    Ok(parent_fd)
}

/// Validate the filesystem socket entry belonging to an activated listener:
/// pinned parent directory ownership, the socket entry S_IFSOCK, trusted
/// ownership and mode `0600`/`0660`.
///
/// Note: on Linux `fstat(2)` of an `AF_UNIX` socket descriptor reports the
/// sockfs `(st_dev, st_ino)` while `fstatat(2)` on the filesystem path reports
/// the dentry `(st_dev, st_ino)`; those two identifiers legitimately differ.
/// Path identity is instead pinned by `getsockname()` matching `expected_path`
/// in the caller, while this helper verifies the on-disk entry itself.
fn verify_bound_socket_entry(
    parent_fd: RawFd,
    name_c: &std::ffi::CStr,
    display_path: &Path,
) -> anyhow::Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            name_c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!("fstatat on broker socket {} failed", display_path.display())
        });
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        bail!(
            "broker socket entry {} is not a Unix socket",
            display_path.display()
        );
    }
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != 0 && st.st_uid != euid {
        bail!(
            "broker socket {} is owned by untrusted uid {} (expected 0 or {})",
            display_path.display(),
            st.st_uid,
            euid
        );
    }
    let mode = st.st_mode & 0o777;
    if mode != 0o600 && mode != 0o660 {
        bail!(
            "broker socket {} has unsupported mode {:04o}; expected 0600 or 0660",
            display_path.display(),
            mode
        );
    }
    Ok(())
}

/// H-01: Validate a listener descriptor received through systemd socket
/// activation before any peer can connect. This refuses a non-socket, wrong
/// socket type/domain/family, a socket that is not listening, a listener bound
/// to a different path than the configured broker path, and an on-disk socket
/// entry with untrusted ownership/mode or missing from the pinned parent dir.
fn validate_activated_seqpacket_listener(
    raw_fd: RawFd,
    expected_path: &Path,
) -> anyhow::Result<()> {
    // FD_CLOEXEC is set explicitly: systemd passes listening descriptors without
    // close-on-exec, and any exec'd helper must not inherit the broker listener.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error())
            .context("systemd listener descriptor is not open (fcntl F_GETFD)");
    }
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error())
            .context("setting FD_CLOEXEC on systemd listener descriptor failed");
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error())
            .context("fstat on systemd listener descriptor failed");
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        bail!("systemd listener descriptor is not a socket");
    }

    let mut sock_type: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<c_void>(),
            &mut opt_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error())
            .context("reading SO_TYPE from systemd listener descriptor failed");
    }
    if sock_type != libc::SOCK_SEQPACKET {
        bail!("systemd listener descriptor has socket type {sock_type}, expected SOCK_SEQPACKET");
    }

    let mut sock_domain: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut sock_domain as *mut libc::c_int).cast::<c_void>(),
            &mut opt_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error())
            .context("reading SO_DOMAIN from systemd listener descriptor failed");
    }
    if sock_domain != libc::AF_UNIX {
        bail!("systemd listener descriptor has socket domain {sock_domain}, expected AF_UNIX");
    }

    let mut accepting: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut accepting as *mut libc::c_int).cast::<c_void>(),
            &mut opt_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error())
            .context("reading SO_ACCEPTCONN from systemd listener descriptor failed");
    }
    if accepting != 1 {
        bail!("systemd listener descriptor is not in the listening state");
    }

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            raw_fd,
            (&mut addr as *mut libc::sockaddr_un).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error())
            .context("getsockname on systemd listener descriptor failed");
    }
    if addr.sun_family != libc::AF_UNIX as libc::sa_family_t {
        bail!(
            "systemd listener descriptor has address family {}, expected AF_UNIX",
            addr.sun_family
        );
    }
    // SAFETY: sockaddr_un.sun_path is a fixed-size byte array fully initialized
    // by zeroing above and getsockname(2) writes only within its bounds.
    let raw_path = unsafe {
        std::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), addr.sun_path.len())
    };
    let path_end = raw_path
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(raw_path.len());
    let actual_path = &raw_path[..path_end];
    if actual_path.is_empty() {
        bail!("systemd listener descriptor is not bound to a filesystem socket path");
    }
    let expected = expected_path.as_os_str().as_bytes();
    if actual_path != expected {
        bail!(
            "systemd listener is bound to {}, expected {}",
            String::from_utf8_lossy(actual_path),
            expected_path.display()
        );
    }
    let parent_path = expected_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = expected_path
        .file_name()
        .ok_or_else(|| anyhow!("broker socket path has no filename"))?;
    let name_c = std::ffi::CString::new(file_name.as_bytes())
        .context("broker socket filename contains NUL")?;
    let parent_fd = open_trusted_socket_parent(parent_path, st.st_gid)?;
    verify_bound_socket_entry(parent_fd.as_raw_fd(), &name_c, expected_path)?;
    Ok(())
}

/// H-01 / L2-01: Validate LISTEN_FDNAMES before systemd activation metadata is
/// scrubbed. The shipped socket units do not set an explicit
/// FileDescriptorName=, so systemd defaults the name to the socket unit name
/// (`<parent-dir>.socket`, e.g. warden-bpf.socket). An empty value is treated
/// as unset, matching sd_listen_fds_with_names(); any non-empty value must
/// describe exactly this single expected listener.
fn validate_listen_fdnames(
    socket_path: &Path,
    names_raw: Option<&std::ffi::OsStr>,
) -> anyhow::Result<()> {
    let Some(names_raw) = names_raw else {
        return Ok(());
    };
    if names_raw.is_empty() {
        return Ok(());
    }
    let names = names_raw
        .to_str()
        .ok_or_else(|| anyhow!("LISTEN_FDNAMES is not valid UTF-8"))?;
    let expected_parent = socket_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow!(
                "cannot derive expected systemd socket unit name for {}",
                socket_path.display()
            )
        })?;
    let expected_name = format!("{expected_parent}.socket");
    if names != expected_name {
        bail!(
            "systemd socket activation fd names {names:?} do not match expected socket unit {expected_name:?}"
        );
    }
    Ok(())
}

/// H-01: Adopt the listener passed by systemd socket activation (`LISTEN_PID`,
/// `LISTEN_FDS`, fd 3). Returns `None` when this process was not socket-activated
/// so direct/test invocation can still use the manual bind fallback.
pub fn take_systemd_listener(socket_path: &Path) -> anyhow::Result<Option<OwnedFd>> {
    let Some(pid_raw) = std::env::var_os("LISTEN_PID") else {
        return Ok(None);
    };
    let Some(pid_text) = pid_raw.to_str() else {
        return Ok(None);
    };
    let Ok(listen_pid) = pid_text.parse::<u32>() else {
        return Ok(None);
    };
    // Standard sd_listen_fds() semantics: an inherited LISTEN_PID from a parent
    // does not describe descriptors passed to this process.
    if listen_pid != std::process::id() {
        return Ok(None);
    }
    let fds_raw = std::env::var_os("LISTEN_FDS")
        .ok_or_else(|| anyhow!("LISTEN_PID matches this process but LISTEN_FDS is missing"))?;
    let listen_fds = parse_listen_env_u32("LISTEN_FDS", &fds_raw)?;
    if listen_fds == 0 {
        return Ok(None);
    }
    if listen_fds != 1 {
        bail!(
            "systemd socket activation passed {listen_fds} descriptors to the broker; expected exactly 1 listener"
        );
    }
    validate_listen_fdnames(socket_path, std::env::var_os("LISTEN_FDNAMES").as_deref())?;
    let raw_fd = SYSTEMD_LISTEN_FDS_START;
    validate_activated_seqpacket_listener(raw_fd, socket_path)?;
    // SAFETY: validation above confirmed `raw_fd` is an open listening socket
    // descriptor at the systemd-defined fd 3. Ownership transfers to the broker
    // process; the activated path is owned by the socket unit, never unlinked here.
    let listener = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    log::info!(
        "adopted systemd socket-activated broker listener for {}",
        socket_path.display()
    );
    Ok(Some(listener))
}

/// H-01: Prefer a systemd socket-activated listener when present; otherwise
/// bind manually with the requested permissions (used by direct/test runs).
pub fn acquire_seqpacket_listener_restricted(
    path: &Path,
    mode: u32,
    socket_gid: Option<u32>,
) -> anyhow::Result<(OwnedFd, ListenerAcquisition)> {
    if let Some(listener) = take_systemd_listener(path)? {
        return Ok((listener, ListenerAcquisition::SystemdActivation));
    }
    let listener = bind_seqpacket_listener_restricted(path, mode, socket_gid)?;
    Ok((listener, ListenerAcquisition::ManualBind))
}

/// Bind a listening `AF_UNIX`/`SOCK_SEQPACKET` socket at `path` with mode 0600
/// and backlog 16. The caller is responsible for the parent directory being
/// root/broker-owned and mode 0700 (or group-traversable only for the dedicated
/// broker group). M-04: an `EADDRINUSE` path is probed; a stale socket with no
/// live listener is unlinked and bind is retried once, while a live listener is
/// left untouched. The broker unit must set `UMask=0077` so the socket is never
/// group/world-accessible between `bind(2)` and the explicit `chmod`.
#[allow(dead_code)] // convenience wrapper used by tests; the CLI uses the restricted form
pub fn bind_seqpacket_listener(path: &Path) -> anyhow::Result<OwnedFd> {
    bind_seqpacket_listener_restricted(path, 0o600, None)
}

/// Bind the broker listener with an explicit permission mode and optional
/// socket group. Only `0600` (same-account core) and `0660` (dedicated shared
/// group, e.g. when the core runs as a separate unprivileged account) are
/// accepted; world-accessible modes are refused before bind.
pub fn bind_seqpacket_listener_restricted(
    path: &Path,
    mode: u32,
    socket_gid: Option<u32>,
) -> anyhow::Result<OwnedFd> {
    if mode != 0o600 && mode != 0o660 {
        bail!("broker socket mode must be 0600 or 0660 (no world access), got {mode:04o}");
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        bail!("broker socket path must not be empty");
    }
    if bytes.contains(&0) {
        bail!("broker socket path contains a NUL byte");
    }
    // SAFETY: zeroed sockaddr_un is a valid initial state before fields are set.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        bail!(
            "broker socket path is {} bytes; Unix socket limit is {}",
            bytes.len(),
            addr.sun_path.len() - 1
        );
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // SAFETY: bytes.len() < sun_path.len(); the remaining bytes stay NUL.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    // SAFETY: plain socket(2) call with scalar arguments.
    let raw_fd =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_UNIX, SOCK_SEQPACKET) failed");
    }
    // SAFETY: `raw_fd` is a fresh descriptor owned by this function.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // R19-T2-07: Pin the parent directory descriptor so stale-socket checks and
    // unlinkat(2) cannot be redirected via a path-component symlink race, and
    // hold a restrictive umask(0077) around bind(2) so the socket inode is never
    // momentarily group/world-accessible before chmod.
    static BIND_UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("broker socket path has no filename"))?;
    let name_c = std::ffi::CString::new(file_name.as_bytes())
        .context("broker socket filename contains NUL")?;
    let allowed_parent_gid = match socket_gid {
        Some(gid) => gid,
        None => unsafe { libc::getegid() },
    };
    let parent_fd = open_trusted_socket_parent(parent_path, allowed_parent_gid)?;

    let unlink_in_parent = || -> io::Result<()> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let st_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if st_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to unlink non-socket entry at broker socket path",
            ));
        }
        let urc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), name_c.as_ptr(), 0) };
        if urc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    let bind_with_umask = |fd: RawFd| -> i32 {
        let _guard = BIND_UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_umask = unsafe { libc::umask(0o077) };
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        unsafe { libc::umask(old_umask) };
        rc
    };

    let mut bind_rc = bind_with_umask(owned.as_raw_fd());
    if bind_rc != 0 {
        let first = io::Error::last_os_error();
        if first.raw_os_error() == Some(libc::EADDRINUSE) && stale_listener_at(path) {
            unlink_in_parent()
                .with_context(|| format!("removing stale broker socket {}", path.display()))?;
            bind_rc = bind_with_umask(owned.as_raw_fd());
            if bind_rc != 0 {
                return Err(io::Error::last_os_error()).context("bind on broker socket failed");
            }
        } else {
            return Err(first).context("bind on broker socket failed");
        }
    }
    let cleanup = || {
        let _ = unlink_in_parent();
    };
    // R22-T1-05: Verify the bound entry via pinned parent_fd (AT_SYMLINK_NOFOLLOW)
    // and apply ownership/mode via fchownat/fchmodat so symlink swaps cannot redirect them.
    let pinned_entry = {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let st_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if st_rc != 0 {
            let err = io::Error::last_os_error();
            cleanup();
            return Err(err).context("fstatat on newly bound broker socket failed");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            cleanup();
            bail!("newly bound broker socket entry is not a socket");
        }
        // L2-02: Pin the exact filesystem socket dentry with O_PATH|O_NOFOLLOW so
        // a privileged swap between bind(2) and chown/chmod is detected before
        // metadata operations. (AF_UNIX fstat(fd) reports sockfs dev/ino, not the
        // filesystem dentry dev/ino, so compare against a pinned O_PATH entry.)
        let entry_fd_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if entry_fd_raw < 0 {
            let err = io::Error::last_os_error();
            cleanup();
            return Err(err).context("pinning newly bound broker socket entry failed");
        }
        let entry_fd = unsafe { OwnedFd::from_raw_fd(entry_fd_raw) };
        let mut entry_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(entry_fd.as_raw_fd(), &mut entry_st) } != 0 {
            let err = io::Error::last_os_error();
            cleanup();
            return Err(err).context("fstat on pinned broker socket entry failed");
        }
        if (entry_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            || entry_st.st_dev != st.st_dev
            || entry_st.st_ino != st.st_ino
        {
            cleanup();
            bail!(
                "newly bound broker socket entry changed while pinning ({}, {}) vs ({}, {})",
                st.st_dev,
                st.st_ino,
                entry_st.st_dev,
                entry_st.st_ino
            );
        }
        (entry_fd, entry_st.st_dev, entry_st.st_ino)
    };
    let require_pinned_entry = |stage: &str| -> anyhow::Result<()> {
        let (_entry_fd, dev, ino) = &pinned_entry;
        let mut cur: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                &mut cur,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (cur.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            || cur.st_dev != *dev
            || cur.st_ino != *ino
        {
            bail!("broker socket entry changed {stage}");
        }
        Ok(())
    };
    if let Some(gid) = socket_gid {
        let rc = unsafe {
            libc::fchownat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                u32::MAX,
                gid,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            cleanup();
            return Err(err).with_context(|| format!("setting broker socket group {gid} failed"));
        }
    }
    if let Err(err) = require_pinned_entry("before setting socket mode") {
        cleanup();
        return Err(err);
    }
    // R32-T1-05: Prefer AT_SYMLINK_NOFOLLOW where supported; on Linux kernels that
    // return ENOTSUP for fchmodat(..., AT_SYMLINK_NOFOLLOW), re-verify S_IFSOCK via
    // parent_fd immediately prior to fchmodat(..., 0).
    let mut chmod_rc = unsafe {
        libc::fchmodat(
            parent_fd.as_raw_fd(),
            name_c.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if chmod_rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOTSUP) {
        if let Err(err) = require_pinned_entry("before fchmodat fallback") {
            cleanup();
            return Err(err);
        }
        chmod_rc = unsafe {
            libc::fchmodat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                mode as libc::mode_t,
                0,
            )
        };
    }
    if chmod_rc != 0 {
        let err = io::Error::last_os_error();
        cleanup();
        return Err(err).with_context(|| format!("setting broker socket mode {mode:04o} failed"));
    }
    if let Err(err) = require_pinned_entry("after setting socket mode") {
        cleanup();
        return Err(err);
    }
    let listen_rc = unsafe { libc::listen(owned.as_raw_fd(), 16) };
    if listen_rc != 0 {
        let err = io::Error::last_os_error();
        cleanup();
        return Err(err).context("listen on broker socket failed");
    }
    Ok(owned)
}

/// Accept one connection on the broker listener with `SOCK_CLOEXEC` set.
pub fn accept_peer(listener: BorrowedFd<'_>) -> anyhow::Result<OwnedFd> {
    loop {
        // SAFETY: accept4 with null address/length is valid; `SOCK_CLOEXEC`
        // prevents descriptor inheritance across exec.
        let rc = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("accept4 on broker listener failed");
        }
        // SAFETY: `rc` is a fresh descriptor owned by this function.
        return Ok(unsafe { OwnedFd::from_raw_fd(rc) });
    }
}

mod metadata;
pub use metadata::BrokerAttachMeta;

mod session;
#[allow(unused_imports)]
pub use session::{
    attach_via_broker, handle_broker_session, request_attach, run_broker, run_broker_with_options,
    serve_authenticated_session, BrokerAttachment, BrokerBackend, RealBrokerBackend,
};

#[cfg(test)]
mod tests;

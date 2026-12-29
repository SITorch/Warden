//! priv_broker.rs — fixed-protocol boundary for the optional `warden-priv`
//! responder broker (Phase 1c foundation).
//!
//! The rc.8 daemon retains `CAP_SYS_PTRACE` and `CAP_KILL` for its whole
//! lifetime. Phase 1c moves those two capabilities into a separate, tiny
//! process that only understands two fixed verbs:
//!
//! * **`SignalTarget`** — the core sends exactly one `pidfd` over
//!   `SCM_RIGHTS`, one of `{SIGKILL, SIGSTOP, SIGCONT}`, and a
//!   [`ProcessToken`] `(pid, starttime, boot_id)`. The broker verifies that the
//!   received descriptor is a pidfd for the token's pid, that the live process
//!   still has the token's start time and boot id, and only then calls
//!   `pidfd_send_signal`. There is no raw-PID signal verb and no arbitrary
//!   signal number on the wire.
//! * **`ReadProcIdentity`** — bounded metadata for enrichment: pid, uid,
//!   starttime, boot id, comm, exe, cgroup and a bounded cmdline. There is no
//!   verb for `/proc/<pid>/mem`, environ, fd tables, or arbitrary files.
//!
//! Transport is the same local `AF_UNIX`/`SOCK_SEQPACKET` + `SO_PEERCRED`
//! pattern as `src/broker.rs`, with its own protocol magic
//! (`WDNPRV01`) so a core cannot confuse an attach broker with the responder
//! broker. Frames are a fixed 24-byte big-endian header plus a bounded
//! payload; every decoder rejects wrong magic/version/kind, reserved flags,
//! length mismatches, trailing bytes and descriptor-count violations.
//!
//! This module is the testable protocol/backend foundation. Wiring the core
//! responder and remote-control paths to a `warden-priv` unit, and dropping
//! `CAP_SYS_PTRACE`/`CAP_KILL` from the core unit, remains Phase 1c work and
//! is tracked in `docs/security/WARDEN_RC9_PRIVILEGE_AND_TRUST_BOUNDARY_ADR.md`.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use anyhow::{anyhow, bail, Context};

/// Protocol magic: "WDNPRV" + binary protocol version 01.
pub const PRIV_PROTOCOL_MAGIC: [u8; 8] = *b"WDNPRV01";
pub const PRIV_PROTOCOL_VERSION: u16 = 1;
pub const PRIV_HEADER_LEN: usize = 24;
/// Upper bound for one message payload (headers excluded).
pub const PRIV_MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Upper bound for one framed message including its header.
pub const PRIV_MAX_FRAME_BYTES: usize = PRIV_HEADER_LEN + PRIV_MAX_PAYLOAD_BYTES;
/// The only request that carries a descriptor is `SignalTarget`, with one pidfd.
pub const PRIV_MAX_FDS_PER_MESSAGE: usize = 1;

/// Bounds for the `ReadProcIdentity` response fields.
pub const MAX_COMM_BYTES: usize = 256;
pub const MAX_EXE_BYTES: usize = 512;
pub const MAX_CGROUP_BYTES: usize = 512;
pub const MAX_CMDLINE_BYTES: usize = 4096;

const PRIV_RESPONSE_DATA_LIMIT: usize = PRIV_MAX_PAYLOAD_BYTES - 2;

/// Why a wire frame was rejected. Errors never echo unbounded input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivProtocolError {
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

impl std::fmt::Display for PrivProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort(n) => {
                write!(f, "frame of {n} bytes is shorter than the 24-byte header")
            }
            Self::TooLarge(n) => write!(
                f,
                "frame of {n} bytes exceeds the {PRIV_MAX_FRAME_BYTES}-byte limit"
            ),
            Self::BadMagic => write!(f, "frame magic does not match the priv broker protocol"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported priv broker protocol version {v}")
            }
            Self::UnknownKind(k) => write!(f, "unknown priv broker message kind {k}"),
            Self::ReservedFlags(flags) => {
                write!(f, "reserved header flags must be zero, got 0x{flags:08x}")
            }
            Self::LengthMismatch { declared, actual } => write!(
                f,
                "header declares {declared} payload bytes, frame carries {actual}"
            ),
            Self::InvalidPayload(reason) => write!(f, "invalid priv broker payload: {reason}"),
            Self::InvalidResponseCode(code) => write!(f, "unknown priv response code {code}"),
        }
    }
}

impl std::error::Error for PrivProtocolError {}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivMessageKind {
    SignalTarget = 1,
    ReadProcIdentity = 2,
    /// Test-fixture-only transport control. Production builds reject wire
    /// kind 3 as `UnknownKind` so a compromised core cannot stop the broker.
    #[cfg(test)]
    Shutdown = 3,
    Response = 4,
}

impl PrivMessageKind {
    fn from_u16(value: u16) -> Result<Self, PrivProtocolError> {
        match value {
            1 => Ok(Self::SignalTarget),
            2 => Ok(Self::ReadProcIdentity),
            #[cfg(test)]
            3 => Ok(Self::Shutdown),
            4 => Ok(Self::Response),
            other => Err(PrivProtocolError::UnknownKind(other)),
        }
    }
}

/// Fixed response codes. Any non-`Ok` code is a refusal; the core must treat
/// the privileged call as failed and never infer success from a connection.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivResponseCode {
    Ok = 0,
    Rejected = 1,
    UnsupportedVersion = 2,
    UnauthorizedPeer = 3,
    InvalidRequest = 4,
    InternalError = 5,
}

impl PrivResponseCode {
    fn from_u16(value: u16) -> Result<Self, PrivProtocolError> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::UnsupportedVersion),
            3 => Ok(Self::UnauthorizedPeer),
            4 => Ok(Self::InvalidRequest),
            5 => Ok(Self::InternalError),
            other => Err(PrivProtocolError::InvalidResponseCode(other)),
        }
    }
}

fn code_name(code: PrivResponseCode) -> &'static str {
    match code {
        PrivResponseCode::Ok => "OK",
        PrivResponseCode::Rejected => "REJECTED",
        PrivResponseCode::UnsupportedVersion => "UNSUPPORTED_VERSION",
        PrivResponseCode::UnauthorizedPeer => "UNAUTHORIZED_PEER",
        PrivResponseCode::InvalidRequest => "INVALID_REQUEST",
        PrivResponseCode::InternalError => "INTERNAL_ERROR",
    }
}

/// The only signals the responder broker will deliver. Wire values are this
/// enum's discriminants, not Linux signal numbers, so a raw `SIGTERM` (15) or
/// any other number is rejected by the decoder before reaching the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PrivSignal {
    Kill = 1,
    Stop = 2,
    Continue = 3,
    /// R28-T2-03: Graceful termination for remote KillProcess("term"/"sigterm").
    /// Uses wire discriminant 4 (never raw Linux signal 15).
    Term = 4,
}

impl PrivSignal {
    fn from_u8(value: u8) -> Result<Self, PrivProtocolError> {
        match value {
            1 => Ok(Self::Kill),
            2 => Ok(Self::Stop),
            3 => Ok(Self::Continue),
            4 => Ok(Self::Term),
            _ => Err(PrivProtocolError::InvalidPayload(
                "signal must be one of Kill, Stop, Continue, Term",
            )),
        }
    }

    pub fn as_signal(self) -> libc::c_int {
        match self {
            Self::Kill => libc::SIGKILL,
            Self::Stop => libc::SIGSTOP,
            Self::Continue => libc::SIGCONT,
            Self::Term => libc::SIGTERM,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kill => "SIGKILL",
            Self::Stop => "SIGSTOP",
            Self::Continue => "SIGCONT",
            Self::Term => "SIGTERM",
        }
    }
}

/// Kernel-derived process identity token: `(pid, starttime ticks, boot id)`.
/// The boot id makes a token from a previous boot unusable; the start time
/// makes a token for a recycled pid fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessToken {
    pub pid: u32,
    pub starttime: u64,
    pub boot_id: [u8; 16],
}

impl ProcessToken {
    /// Capture the current identity of `pid` from `/proc`.
    pub fn capture(pid: u32) -> anyhow::Result<Self> {
        if pid == 0 {
            bail!("cannot capture a process identity token for pid 0");
        }
        let stat = read_proc_stat(pid)?;
        let boot_id = current_boot_id()?;
        Ok(Self {
            pid,
            starttime: stat.starttime,
            boot_id,
        })
    }

    fn encode(&self, w: &mut Writer) {
        w.u32(self.pid);
        w.u64(self.starttime);
        w.bytes(&self.boot_id);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, PrivProtocolError> {
        let pid = r.u32()?;
        if pid == 0 {
            return Err(PrivProtocolError::InvalidPayload(
                "process token pid must be positive",
            ));
        }
        let starttime = r.u64()?;
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(r.take(16)?);
        Ok(Self {
            pid,
            starttime,
            boot_id,
        })
    }
}

/// Bounded `ReadProcIdentity` result. No memory, environment, descriptor
/// table or arbitrary file contents can be requested through this verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcIdentityRecord {
    pub pid: u32,
    pub uid: u32,
    pub starttime: u64,
    pub boot_id: [u8; 16],
    pub comm: String,
    pub exe: Option<String>,
    pub cgroup: Option<String>,
    pub cmdline: Option<String>,
}

impl ProcIdentityRecord {
    fn encode(&self) -> Result<Vec<u8>, PrivProtocolError> {
        if self.pid == 0 {
            return Err(PrivProtocolError::InvalidPayload(
                "identity record pid must be positive",
            ));
        }
        let mut w = Writer::default();
        w.u32(self.pid);
        w.u32(self.uid);
        w.u64(self.starttime);
        w.bytes(&self.boot_id);
        w.bounded_string(&self.comm, MAX_COMM_BYTES, "comm")?;
        w.optional_string(self.exe.as_deref(), MAX_EXE_BYTES, "exe")?;
        w.optional_string(self.cgroup.as_deref(), MAX_CGROUP_BYTES, "cgroup")?;
        w.optional_string(self.cmdline.as_deref(), MAX_CMDLINE_BYTES, "cmdline")?;
        if w.buf.len() > PRIV_RESPONSE_DATA_LIMIT {
            return Err(PrivProtocolError::InvalidPayload(
                "identity record exceeds response limit",
            ));
        }
        Ok(w.buf)
    }

    fn decode(payload: &[u8]) -> Result<Self, PrivProtocolError> {
        let mut r = Reader::new(payload);
        let pid = r.u32()?;
        if pid == 0 {
            return Err(PrivProtocolError::InvalidPayload(
                "identity record pid must be positive",
            ));
        }
        let uid = r.u32()?;
        let starttime = r.u64()?;
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(r.take(16)?);
        let comm = r.bounded_string(MAX_COMM_BYTES, "comm")?;
        let exe = r.optional_string(MAX_EXE_BYTES, "exe")?;
        let cgroup = r.optional_string(MAX_CGROUP_BYTES, "cgroup")?;
        let cmdline = r.optional_string(MAX_CMDLINE_BYTES, "cmdline")?;
        if !r.is_empty() {
            return Err(PrivProtocolError::InvalidPayload(
                "trailing bytes in identity record",
            ));
        }
        Ok(Self {
            pid,
            uid,
            starttime,
            boot_id,
            comm,
            exe,
            cgroup,
            cmdline,
        })
    }
}

/// One `SignalTarget` request after framing/descriptor validation: the pidfd
/// has already been received with `SCM_RIGHTS` and is owned by the broker.
#[derive(Debug)]
pub struct SignalTargetRequest {
    pub pidfd: OwnedFd,
    pub signal: PrivSignal,
    pub token: ProcessToken,
}

/// The privileged side of the two fixed verbs. Implementations must verify
/// the supplied identity token and must only signal through the supplied
/// pidfd; no raw PID or arbitrary signal number is passed to this trait.
pub trait PrivBackend {
    fn signal_target(&mut self, request: SignalTargetRequest) -> anyhow::Result<()>;
    fn read_proc_identity(&mut self, pid: u32) -> anyhow::Result<ProcIdentityRecord>;

    /// Set when a failure leaves the broker in a state that must not serve
    /// another request. The session loop closes the connection instead of
    /// continuing.
    fn fatal_error(&self) -> Option<&str> {
        None
    }
}

/// Production backend: verifies pidfd + token against `/proc` and signals
/// with `pidfd_send_signal`; reads only bounded identity fields.
///
/// H-01: signal delivery is additionally restricted to targets that are not
/// Warden's own service processes. The broker runs with `CAP_KILL`, so a
/// compromised core must not be able to use it to kill `warden-bpf`,
/// `warden-priv`, the core itself or an operator-named protected pid.
#[derive(Debug, Default)]
pub struct RealPrivBackend {
    protected_pids: BTreeSet<u32>,
}

impl RealPrivBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_protected_pids(pids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            protected_pids: pids.into_iter().collect(),
        }
    }

    pub fn protect_pid(&mut self, pid: u32) {
        self.protected_pids.insert(pid);
    }

    pub fn protected_pids(&self) -> &BTreeSet<u32> {
        &self.protected_pids
    }
}

/// Identity snapshot used by the H-01 protected-target decision. Kept
/// separate from `/proc` reads so the policy is unit-testable.
#[derive(Debug, Default)]
struct TargetIdentity<'a> {
    comm: &'a str,
    exe: Option<&'a Path>,
    cgroup: Option<&'a str>,
    /// `(dev, ino)` of the broker's own executable.
    broker_exe: Option<(u64, u64)>,
    /// `(dev, ino)` of the target's executable, when readable.
    target_exe: Option<(u64, u64)>,
}

/// Return a refusal reason when `pid` must never receive a broker signal.
fn protected_target_reason(
    pid: u32,
    identity: &TargetIdentity<'_>,
    protected_pids: &BTreeSet<u32>,
) -> Option<&'static str> {
    if pid <= 1 {
        return Some("init or invalid pid");
    }
    if pid == std::process::id() {
        return Some("broker's own pid");
    }
    if protected_pids.contains(&pid) {
        return Some("operator-protected pid");
    }
    // The same binary runs the core, the attach broker and this responder
    // broker, so an executable inode match covers all three even when systemd
    // has renamed the unit. The basename/comm checks cover a replaced binary
    // whose inode no longer matches but whose service name still does.
    if identity.target_exe.is_some()
        && identity.broker_exe.is_some()
        && identity.target_exe == identity.broker_exe
    {
        return Some("Warden service executable");
    }
    let exe_name = identity
        .exe
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if matches!(exe_name, "warden" | "warden-bpf" | "warden-priv") {
        return Some("Warden service executable");
    }
    if identity.comm == "warden" || identity.comm.starts_with("warden-") {
        return Some("Warden service process");
    }
    if let Some(cgroup) = identity.cgroup {
        for unit in [
            "warden.service",
            "warden-bpf.service",
            "warden-priv.service",
            "warden-deadman@",
            "warden-tracefs.service",
        ] {
            if cgroup.contains(unit) {
                return Some("Warden service cgroup");
            }
        }
    }
    None
}

fn exe_dev_ino(pid: u32) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    Some((meta.dev(), meta.ino()))
}

fn broker_exe_dev_ino() -> Option<(u64, u64)> {
    let meta = std::fs::metadata("/proc/self/exe").ok()?;
    Some((meta.dev(), meta.ino()))
}

fn read_proc_exe_path(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

impl PrivBackend for RealPrivBackend {
    fn signal_target(&mut self, request: SignalTargetRequest) -> anyhow::Result<()> {
        let SignalTargetRequest {
            pidfd,
            signal,
            token,
        } = request;
        let boot_id = current_boot_id()?;
        let fd_pid = pidfd_pid(pidfd.as_fd())?;
        let stat = read_proc_stat(token.pid)?;
        verify_target_identity(&token, fd_pid, stat.starttime, &boot_id)?;
        if token.pid == 2 || stat.ppid == 2 {
            bail!("refusing to signal kernel thread pid {}", token.pid);
        }
        // R45-T1-02: Fail closed when broker_exe, target_exe, or target cgroup
        // cannot be read (e.g. PR_SET_DUMPABLE(0) or hidepid=1/2 without ptrace),
        // rather than silently skipping Warden executable/cgroup self-protection.
        let broker_exe = broker_exe_dev_ino().ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to signal pid {}: broker /proc/self/exe unreadable (fail-closed)",
                token.pid
            )
        })?;
        let target_exe = exe_dev_ino(token.pid).ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to signal pid {}: target /proc/{}/exe unreadable (fail-closed)",
                token.pid,
                token.pid
            )
        })?;
        let cgroup = crate::events::cgroup_of(token.pid).ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to signal pid {}: target /proc/{}/cgroup unreadable (fail-closed)",
                token.pid,
                token.pid
            )
        })?;
        let exe = read_proc_exe_path(token.pid);
        let identity = TargetIdentity {
            comm: &stat.comm,
            exe: exe.as_deref(),
            cgroup: Some(cgroup.as_str()),
            broker_exe: Some(broker_exe),
            target_exe: Some(target_exe),
        };
        if let Some(reason) = protected_target_reason(token.pid, &identity, &self.protected_pids) {
            bail!("refusing to signal pid {}: {reason}", token.pid);
        }
        // Re-check after the /proc read: the pidfd must still name the same
        // process we just verified, otherwise fail closed without signalling.
        let fd_pid_after = pidfd_pid(pidfd.as_fd())?;
        if fd_pid_after != token.pid {
            bail!(
                "pidfd target changed during verification: {} -> {}",
                token.pid,
                fd_pid_after
            );
        }
        let sig = signal.as_signal();
        // SAFETY: `pidfd` is an open descriptor owned by this function; we
        // verified it is a pidfd for the token's pid, and a null siginfo is the
        // documented way to send a bare signal through pidfd_send_signal(2).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("pidfd_send_signal({}) failed", signal.as_str()));
        }
        Ok(())
    }

    fn read_proc_identity(&mut self, pid: u32) -> anyhow::Result<ProcIdentityRecord> {
        let pid_t =
            libc::pid_t::try_from(pid).map_err(|_| anyhow!("pid {pid} exceeds pid_t range"))?;
        if pid_t <= 0 {
            bail!("invalid pid {pid}");
        }
        let boot_id = current_boot_id()?;
        let before = read_proc_stat(pid)?;
        let uid = read_proc_uid(pid)?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|path| bound_string(&path.to_string_lossy(), MAX_EXE_BYTES))
            .filter(|s| !s.is_empty());
        let cgroup = crate::events::cgroup_of(pid)
            .map(|value| bound_string(&value, MAX_CGROUP_BYTES))
            .filter(|s| !s.is_empty());
        let cmdline = read_cmdline_bounded(pid, MAX_CMDLINE_BYTES);
        let after = read_proc_stat(pid)?;
        if after.pid != before.pid || after.starttime != before.starttime {
            bail!("process {pid} identity changed during /proc read");
        }
        Ok(ProcIdentityRecord {
            pid,
            uid,
            starttime: before.starttime,
            boot_id,
            comm: bound_string(&before.comm, MAX_COMM_BYTES),
            exe,
            cgroup,
            cmdline,
        })
    }
}

/// Pure identity-token check, split out so pid-reuse and boot-mismatch cases
/// are exhaustively testable without a live recycled pid.
fn verify_target_identity(
    token: &ProcessToken,
    fd_pid: u32,
    live_starttime: u64,
    boot_id: &[u8; 16],
) -> anyhow::Result<()> {
    if boot_id != &token.boot_id {
        bail!("process identity token boot_id mismatch");
    }
    if fd_pid != token.pid {
        bail!(
            "pidfd refers to pid {fd_pid}, token names pid {}",
            token.pid
        );
    }
    if live_starttime != token.starttime {
        bail!(
            "pid {} live starttime {live_starttime} does not match token {}",
            token.pid,
            token.starttime
        );
    }
    Ok(())
}

struct ProcStat {
    pid: u32,
    ppid: u32,
    comm: String,
    starttime: u64,
}

fn read_proc_stat(pid: u32) -> anyhow::Result<ProcStat> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("reading /proc/{pid}/stat"))?;
    parse_proc_stat(&raw).with_context(|| format!("parsing /proc/{pid}/stat"))
}

fn parse_proc_stat(raw: &str) -> anyhow::Result<ProcStat> {
    let lparen = raw
        .find('(')
        .ok_or_else(|| anyhow!("missing '(' in stat"))?;
    let rparen = raw
        .rfind(')')
        .ok_or_else(|| anyhow!("missing ')' in stat"))?;
    if rparen <= lparen {
        bail!("malformed comm in stat");
    }
    let pid = raw[..lparen]
        .trim()
        .parse::<u32>()
        .map_err(|_| anyhow!("invalid pid field in stat"))?;
    let comm = raw[lparen + 1..rparen].to_string();
    let rest = raw
        .get(rparen + 2..)
        .ok_or_else(|| anyhow!("truncated stat after comm"))?;
    let mut fields = rest.split_whitespace();
    let _state = fields
        .next()
        .ok_or_else(|| anyhow!("missing state field"))?;
    let ppid = fields
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| anyhow!("invalid ppid field"))?;
    // Field 22 overall is starttime: rest index 19 (state=0, ppid=1, ...).
    let starttime = fields
        .nth(17)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| anyhow!("invalid starttime field"))?;
    Ok(ProcStat {
        pid,
        ppid,
        comm,
        starttime,
    })
}

fn read_proc_uid(pid: u32) -> anyhow::Result<u32> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("reading /proc/{pid}/status"))?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or_else(|| anyhow!("invalid Uid field in /proc/{pid}/status"));
        }
    }
    bail!("Uid line missing from /proc/{pid}/status")
}

fn read_cmdline_bounded(pid: u32, max: usize) -> Option<String> {
    let file = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut raw = Vec::new();
    let mut limited = file.take(max as u64 + 1);
    if limited.read_to_end(&mut raw).is_err() || raw.is_empty() {
        return None;
    }
    if raw.len() > max {
        raw.truncate(max);
    }
    let text = String::from_utf8_lossy(&raw);
    let joined = text.replace('\0', " ");
    let trimmed = joined.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(bound_string(trimmed, max))
    }
}

fn bound_string(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// Read the kernel boot id from `/proc/sys/kernel/random/boot_id` as 16 bytes.
pub fn current_boot_id() -> anyhow::Result<[u8; 16]> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("reading /proc/sys/kernel/random/boot_id")?;
    parse_boot_id(&raw)
}

fn parse_boot_id(raw: &str) -> anyhow::Result<[u8; 16]> {
    let mut out = [0u8; 16];
    let mut index = 0usize;
    let mut high: Option<u8> = None;
    for ch in raw.trim().chars() {
        if ch == '-' {
            continue;
        }
        let nibble =
            ch.to_digit(16)
                .ok_or_else(|| anyhow!("boot_id contains a non-hex character"))? as u8;
        if let Some(h) = high.take() {
            if index >= out.len() {
                bail!("boot_id is longer than 16 bytes");
            }
            out[index] = (h << 4) | nibble;
            index += 1;
        } else {
            high = Some(nibble);
        }
    }
    if high.is_some() || index != out.len() {
        bail!("boot_id must encode exactly 16 bytes");
    }
    Ok(out)
}

/// Open a pidfd for `pid` as an owned descriptor. The descriptor pins one
/// process, not the pid number, and is what `SignalTarget` sends to the broker.
pub fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    let raw_pid = libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid exceeds pid_t range"))?;
    if raw_pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pid must be positive",
        ));
    }
    // SAFETY: pidfd_open(2) takes (pid, flags); 0 is the only valid flags value.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid as libc::c_long, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by this function.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Resolve which pid a pidfd refers to by checking its procfs link and
/// `fdinfo` `Pid:` field. Fails closed for any non-pidfd descriptor or a
/// kernel that does not expose the pidfd fdinfo field.
pub fn pidfd_pid(fd: BorrowedFd<'_>) -> anyhow::Result<u32> {
    let raw = fd.as_raw_fd();
    if raw < 0 {
        bail!("invalid descriptor {raw}");
    }
    let link = std::fs::read_link(format!("/proc/self/fd/{raw}"))
        .with_context(|| format!("reading /proc/self/fd/{raw}"))?;
    if link.as_os_str() != std::ffi::OsStr::new("anon_inode:[pidfd]") {
        bail!(
            "descriptor {raw} is not a pidfd (link target {})",
            link.to_string_lossy()
        );
    }
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{raw}"))
        .with_context(|| format!("reading /proc/self/fdinfo/{raw}"))?;
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            let pid = rest
                .trim()
                .parse::<u32>()
                .map_err(|_| anyhow!("invalid Pid field in pidfd fdinfo"))?;
            if pid == 0 {
                bail!("pidfd fdinfo reported pid 0");
            }
            return Ok(pid);
        }
    }
    bail!("pidfd fdinfo did not report a Pid field")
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

    fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    fn bounded_string(
        &mut self,
        value: &str,
        max: usize,
        field: &'static str,
    ) -> Result<(), PrivProtocolError> {
        if value.len() > max || value.len() > u16::MAX as usize {
            return Err(PrivProtocolError::InvalidPayload(field));
        }
        let len =
            u16::try_from(value.len()).map_err(|_| PrivProtocolError::InvalidPayload(field))?;
        self.u16(len);
        self.bytes(value.as_bytes());
        Ok(())
    }

    fn optional_string(
        &mut self,
        value: Option<&str>,
        max: usize,
        field: &'static str,
    ) -> Result<(), PrivProtocolError> {
        match value {
            Some(text) => self.bounded_string(text, max, field),
            None => {
                self.u16(0);
                Ok(())
            }
        }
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

    fn take(&mut self, n: usize) -> Result<&'a [u8], PrivProtocolError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(PrivProtocolError::InvalidPayload("payload length overflow"))?;
        if end > self.buf.len() {
            return Err(PrivProtocolError::InvalidPayload("truncated payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, PrivProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, PrivProtocolError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, PrivProtocolError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, PrivProtocolError> {
        let bytes = self.take(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(out))
    }

    fn bounded_string(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<String, PrivProtocolError> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(PrivProtocolError::InvalidPayload(field));
        }
        let bytes = self.take(len)?;
        let text =
            std::str::from_utf8(bytes).map_err(|_| PrivProtocolError::InvalidPayload(field))?;
        Ok(text.to_owned())
    }

    fn optional_string(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<Option<String>, PrivProtocolError> {
        let len = self.u16()? as usize;
        if len == 0 {
            return Ok(None);
        }
        if len > max {
            return Err(PrivProtocolError::InvalidPayload(field));
        }
        let bytes = self.take(len)?;
        let text =
            std::str::from_utf8(bytes).map_err(|_| PrivProtocolError::InvalidPayload(field))?;
        Ok(Some(text.to_owned()))
    }

    fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }
}

/// One protocol message. Request IDs correlate responses; they are chosen by
/// the core and echoed verbatim by the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivMessage {
    SignalTarget {
        request_id: u32,
        signal: PrivSignal,
        token: ProcessToken,
    },
    ReadProcIdentity {
        request_id: u32,
        pid: u32,
    },
    #[cfg(test)]
    Shutdown {
        request_id: u32,
    },
    Response {
        request_id: u32,
        code: PrivResponseCode,
        data: Vec<u8>,
    },
}

impl PrivMessage {
    pub fn request_id(&self) -> u32 {
        match self {
            Self::SignalTarget { request_id, .. }
            | Self::ReadProcIdentity { request_id, .. }
            | Self::Response { request_id, .. } => *request_id,
            #[cfg(test)]
            Self::Shutdown { request_id } => *request_id,
        }
    }

    fn kind(&self) -> PrivMessageKind {
        match self {
            Self::SignalTarget { .. } => PrivMessageKind::SignalTarget,
            Self::ReadProcIdentity { .. } => PrivMessageKind::ReadProcIdentity,
            #[cfg(test)]
            Self::Shutdown { .. } => PrivMessageKind::Shutdown,
            Self::Response { .. } => PrivMessageKind::Response,
        }
    }

    /// Encode to the fixed big-endian wire format.
    pub fn encode(&self) -> Result<Vec<u8>, PrivProtocolError> {
        let payload = match self {
            Self::SignalTarget { signal, token, .. } => {
                let mut w = Writer::default();
                w.u8(*signal as u8);
                token.encode(&mut w);
                w.buf
            }
            Self::ReadProcIdentity { pid, .. } => {
                if *pid == 0 {
                    return Err(PrivProtocolError::InvalidPayload(
                        "ReadProcIdentity pid must be positive",
                    ));
                }
                let mut w = Writer::default();
                w.u32(*pid);
                w.buf
            }
            #[cfg(test)]
            Self::Shutdown { .. } => Vec::new(),
            Self::Response { code, data, .. } => {
                if data.len() > PRIV_RESPONSE_DATA_LIMIT {
                    return Err(PrivProtocolError::InvalidPayload(
                        "response data exceeds payload limit",
                    ));
                }
                let mut w = Writer::default();
                w.u16(*code as u16);
                w.bytes(data);
                w.buf
            }
        };
        if payload.len() > PRIV_MAX_PAYLOAD_BYTES {
            return Err(PrivProtocolError::InvalidPayload("payload exceeds limit"));
        }
        let mut frame = Vec::with_capacity(PRIV_HEADER_LEN + payload.len());
        frame.extend_from_slice(&PRIV_PROTOCOL_MAGIC);
        frame.extend_from_slice(&PRIV_PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(&(self.kind() as u16).to_be_bytes());
        frame.extend_from_slice(&self.request_id().to_be_bytes());
        frame.extend_from_slice(
            &u32::try_from(payload.len())
                .map_err(|_| PrivProtocolError::InvalidPayload("payload length overflow"))?
                .to_be_bytes(),
        );
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decode one complete frame with strict exact-length validation.
    pub fn decode(frame: &[u8]) -> Result<Self, PrivProtocolError> {
        if frame.len() < PRIV_HEADER_LEN {
            return Err(PrivProtocolError::TooShort(frame.len()));
        }
        if frame.len() > PRIV_MAX_FRAME_BYTES {
            return Err(PrivProtocolError::TooLarge(frame.len()));
        }
        if frame[..8] != PRIV_PROTOCOL_MAGIC {
            return Err(PrivProtocolError::BadMagic);
        }
        let version = u16::from_be_bytes([frame[8], frame[9]]);
        if version != PRIV_PROTOCOL_VERSION {
            return Err(PrivProtocolError::UnsupportedVersion(version));
        }
        let kind = PrivMessageKind::from_u16(u16::from_be_bytes([frame[10], frame[11]]))?;
        let request_id = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);
        let declared = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]) as usize;
        if declared > PRIV_MAX_PAYLOAD_BYTES {
            return Err(PrivProtocolError::TooLarge(PRIV_HEADER_LEN + declared));
        }
        let flags = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);
        if flags != 0 {
            return Err(PrivProtocolError::ReservedFlags(flags));
        }
        let actual = frame.len() - PRIV_HEADER_LEN;
        if declared != actual {
            return Err(PrivProtocolError::LengthMismatch { declared, actual });
        }
        let payload = &frame[PRIV_HEADER_LEN..];
        match kind {
            PrivMessageKind::SignalTarget => {
                let mut r = Reader::new(payload);
                let signal = PrivSignal::from_u8(r.u8()?)?;
                let token = ProcessToken::decode(&mut r)?;
                if !r.is_empty() {
                    return Err(PrivProtocolError::InvalidPayload(
                        "trailing bytes in SignalTarget payload",
                    ));
                }
                Ok(Self::SignalTarget {
                    request_id,
                    signal,
                    token,
                })
            }
            PrivMessageKind::ReadProcIdentity => {
                let mut r = Reader::new(payload);
                let pid = r.u32()?;
                if pid == 0 {
                    return Err(PrivProtocolError::InvalidPayload(
                        "ReadProcIdentity pid must be positive",
                    ));
                }
                if !r.is_empty() {
                    return Err(PrivProtocolError::InvalidPayload(
                        "trailing bytes in ReadProcIdentity payload",
                    ));
                }
                Ok(Self::ReadProcIdentity { request_id, pid })
            }
            #[cfg(test)]
            PrivMessageKind::Shutdown => {
                if !payload.is_empty() {
                    return Err(PrivProtocolError::InvalidPayload(
                        "shutdown payload must be empty",
                    ));
                }
                Ok(Self::Shutdown { request_id })
            }
            PrivMessageKind::Response => {
                let mut r = Reader::new(payload);
                if payload.len() < 2 {
                    return Err(PrivProtocolError::InvalidPayload("short response payload"));
                }
                let code = PrivResponseCode::from_u16(r.u16()?)?;
                let data = r.rest().to_vec();
                Ok(Self::Response {
                    request_id,
                    code,
                    data,
                })
            }
        }
    }
}

fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// Send one priv protocol message, optionally with the single pidfd attached
/// as `SCM_RIGHTS`. The sender retains ownership of the descriptor.
pub fn send_priv_message(
    fd: BorrowedFd<'_>,
    message: &PrivMessage,
    fds: &[RawFd],
) -> anyhow::Result<()> {
    if fds.len() > PRIV_MAX_FDS_PER_MESSAGE {
        bail!(
            "refusing to send {} descriptors to priv broker (limit {PRIV_MAX_FDS_PER_MESSAGE})",
            fds.len()
        );
    }
    let bytes = message
        .encode()
        .map_err(|e| anyhow!("encode priv broker message: {e}"))?;
    if bytes.len() > PRIV_MAX_FRAME_BYTES {
        bail!("encoded priv frame exceeds protocol maximum");
    }
    send_priv_frame(fd, &bytes, fds)
}

fn send_priv_frame(fd: BorrowedFd<'_>, bytes: &[u8], fds: &[RawFd]) -> anyhow::Result<()> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut std::ffi::c_void,
        iov_len: bytes.len(),
    };
    let mut control_storage: Vec<u64> = Vec::new();
    // SAFETY: a zeroed msghdr is a valid starting state before fields are set.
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
        // CMSG_DATA derives an offset inside that space.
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
        header.msg_control = control_ptr.cast::<std::ffi::c_void>();
        header.msg_controllen = space;
    }
    loop {
        // SAFETY: `header` references live `bytes`, `iov`, and
        // `control_storage` buffers for the duration of the call; `sendmsg`
        // does not retain them.
        let rc = unsafe { libc::sendmsg(fd.as_raw_fd(), &header, libc::MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("sendmsg on priv broker socket failed");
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

/// Receive one priv protocol message and any attached descriptors. Returns
/// `Ok(None)` on a clean peer EOF. Any protocol error drops (and therefore
/// closes) every descriptor received with the bad frame.
pub fn recv_priv_message(
    fd: BorrowedFd<'_>,
) -> anyhow::Result<Option<(PrivMessage, Vec<OwnedFd>)>> {
    let mut buffer = vec![0u8; PRIV_MAX_FRAME_BYTES + 1];
    let max_fd_bytes = PRIV_MAX_FDS_PER_MESSAGE * std::mem::size_of::<RawFd>();
    let max_fd_bytes_u32 =
        u32::try_from(max_fd_bytes).map_err(|_| anyhow!("descriptor space size overflow"))?;
    // SAFETY: pure arithmetic function.
    let control_capacity = unsafe { libc::CMSG_SPACE(max_fd_bytes_u32) } as usize;
    let control_words = control_capacity.div_ceil(std::mem::size_of::<u64>());
    let mut control_storage = vec![0u64; control_words];

    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
        iov_len: buffer.len(),
    };
    // SAFETY: a zeroed msghdr is a valid starting state before fields are set.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control_storage.as_mut_ptr().cast::<std::ffi::c_void>();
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
            return Err(err).context("recvmsg on priv broker socket failed");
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
                if fds.len().saturating_add(count) > PRIV_MAX_FDS_PER_MESSAGE && cmsg_err.is_none()
                {
                    cmsg_err = Some(anyhow::anyhow!(
                        "received more than {PRIV_MAX_FDS_PER_MESSAGE} file descriptors"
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
            bail!("trailing bytes in ancillary control buffer");
        }
    }

    if header.msg_flags & libc::MSG_CTRUNC != 0 {
        bail!("ancillary data was truncated by the kernel");
    }
    if header.msg_flags & libc::MSG_TRUNC != 0 || n > PRIV_MAX_FRAME_BYTES {
        bail!("datagram exceeded the {PRIV_MAX_FRAME_BYTES}-byte frame limit");
    }
    if n == 0 {
        if fds.is_empty() {
            return Ok(None);
        }
        bail!("zero-length datagram carried file descriptors");
    }
    let message = PrivMessage::decode(&buffer[..n])
        .map_err(|e| anyhow!("decode priv broker message: {e}"))?;
    Ok(Some((message, fds)))
}

fn send_priv_response(
    peer: BorrowedFd<'_>,
    request_id: u32,
    code: PrivResponseCode,
    data: &[u8],
    fds: &[RawFd],
) -> anyhow::Result<()> {
    if data.len() > PRIV_RESPONSE_DATA_LIMIT {
        bail!("priv response data {} exceeds payload limit", data.len());
    }
    send_priv_message(
        peer,
        &PrivMessage::Response {
            request_id,
            code,
            data: data.to_vec(),
        },
        fds,
    )
}

fn send_best_effort_error(peer: BorrowedFd<'_>, request_id: u32, code: PrivResponseCode) {
    let _ = send_priv_response(peer, request_id, code, &[], &[]);
}

/// How a single authenticated session ended. The listener keeps serving after
/// `PeerClosed` or a protocol error; only an explicit `Shutdown` stops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivSessionEnd {
    PeerClosed,
    Shutdown,
}

/// Serve one already-authenticated core session. Returns when the peer sends
/// `Shutdown`, disconnects cleanly, or violates framing/descriptor rules.
pub fn handle_priv_session<B: PrivBackend>(
    peer: OwnedFd,
    backend: &mut B,
) -> anyhow::Result<PrivSessionEnd> {
    // M-04: an authenticated peer that stops sending must not pin this worker
    // in recvmsg forever. The timeout closes only this session; the listener
    // continues serving new authenticated cores.
    crate::broker::set_receive_timeout(peer.as_fd(), std::time::Duration::from_secs(5))
        .context("setting priv broker session receive timeout")?;
    // R28-T2-01: Bound send wait and total session duration/request count so a
    // slow-draining or chatty peer cannot starve other callers in the accept loop.
    crate::broker::set_send_timeout(peer.as_fd(), std::time::Duration::from_secs(5))
        .context("setting priv broker session send timeout")?;
    const MAX_SESSION_REQUESTS: u32 = 256;
    let session_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut handled_requests: u32 = 0;
    loop {
        if handled_requests >= MAX_SESSION_REQUESTS || std::time::Instant::now() >= session_deadline
        {
            return Ok(PrivSessionEnd::PeerClosed);
        }
        handled_requests += 1;
        let Some((message, fds)) = recv_priv_message(peer.as_fd())? else {
            return Ok(PrivSessionEnd::PeerClosed);
        };
        match message {
            PrivMessage::SignalTarget {
                request_id,
                signal,
                token,
            } => {
                if fds.len() != 1 {
                    let count = fds.len();
                    drop(fds);
                    send_best_effort_error(
                        peer.as_fd(),
                        request_id,
                        PrivResponseCode::InvalidRequest,
                    );
                    bail!(
                        "priv broker SignalTarget request carried {count} descriptors, expected exactly 1"
                    );
                }
                let Some(pidfd) = fds.into_iter().next() else {
                    send_best_effort_error(
                        peer.as_fd(),
                        request_id,
                        PrivResponseCode::InvalidRequest,
                    );
                    bail!("priv broker SignalTarget request lost its pidfd");
                };
                let request = SignalTargetRequest {
                    pidfd,
                    signal,
                    token,
                };
                match backend.signal_target(request) {
                    Ok(()) => {
                        send_priv_response(
                            peer.as_fd(),
                            request_id,
                            PrivResponseCode::Ok,
                            &[],
                            &[],
                        )?;
                    }
                    Err(e) => {
                        log::warn!("priv broker refused SignalTarget: {e:#}");
                        send_priv_response(
                            peer.as_fd(),
                            request_id,
                            PrivResponseCode::Rejected,
                            &[],
                            &[],
                        )?;
                        if let Some(fatal) = backend.fatal_error() {
                            bail!("priv broker entered a fatal state: {fatal}");
                        }
                    }
                }
            }
            PrivMessage::ReadProcIdentity { request_id, pid } => {
                if !fds.is_empty() {
                    drop(fds);
                    send_best_effort_error(
                        peer.as_fd(),
                        request_id,
                        PrivResponseCode::InvalidRequest,
                    );
                    bail!("priv broker client sent unexpected descriptors on ReadProcIdentity");
                }
                match backend.read_proc_identity(pid) {
                    Ok(record) => match record.encode() {
                        Ok(data) if data.len() <= PRIV_RESPONSE_DATA_LIMIT => {
                            send_priv_response(
                                peer.as_fd(),
                                request_id,
                                PrivResponseCode::Ok,
                                &data,
                                &[],
                            )?;
                        }
                        Ok(data) => {
                            log::warn!(
                                "priv broker identity record is {} bytes, over the {PRIV_RESPONSE_DATA_LIMIT}-byte response limit",
                                data.len()
                            );
                            send_best_effort_error(
                                peer.as_fd(),
                                request_id,
                                PrivResponseCode::InternalError,
                            );
                        }
                        Err(e) => {
                            log::warn!("priv broker identity encoding failed: {e}");
                            send_best_effort_error(
                                peer.as_fd(),
                                request_id,
                                PrivResponseCode::InternalError,
                            );
                        }
                    },
                    Err(e) => {
                        log::warn!("priv broker ReadProcIdentity failed: {e:#}");
                        send_priv_response(
                            peer.as_fd(),
                            request_id,
                            PrivResponseCode::Rejected,
                            &[],
                            &[],
                        )?;
                        if let Some(fatal) = backend.fatal_error() {
                            bail!("priv broker entered a fatal state: {fatal}");
                        }
                    }
                }
            }
            #[cfg(test)]
            PrivMessage::Shutdown { request_id } => {
                if !fds.is_empty() {
                    drop(fds);
                    send_best_effort_error(
                        peer.as_fd(),
                        request_id,
                        PrivResponseCode::InvalidRequest,
                    );
                    bail!("priv broker client sent unexpected descriptors on Shutdown");
                }
                send_priv_response(peer.as_fd(), request_id, PrivResponseCode::Ok, &[], &[])?;
                return Ok(PrivSessionEnd::Shutdown);
            }
            PrivMessage::Response { request_id, .. } => {
                drop(fds);
                send_best_effort_error(peer.as_fd(), request_id, PrivResponseCode::InvalidRequest);
                bail!("priv broker client sent a response message on the request channel");
            }
        }
    }
}

/// Authenticate the peer with `SO_PEERCRED` before handing it to the session
/// loop.
pub fn serve_authenticated_priv_session<B: PrivBackend>(
    peer: OwnedFd,
    expected_uid: u32,
    expected_gid: u32,
    backend: &mut B,
) -> anyhow::Result<PrivSessionEnd> {
    crate::broker::authorize_peer(peer.as_fd(), expected_uid, expected_gid)?;
    handle_priv_session(peer, backend)
}

/// Bind the priv broker socket and serve authenticated core sessions until an
/// explicit `Shutdown` frame arrives or the listener fails. Each request from
/// the core uses its own short-lived connection (the client is stateless), so
/// the broker stays alive across requests and across a core restart.
/// Unauthorized peers are rejected while the listener keeps waiting.
pub fn run_priv_broker_with_options(
    socket_path: &Path,
    expected_uid: u32,
    expected_gid: u32,
    socket_mode: u32,
    socket_gid: Option<u32>,
) -> anyhow::Result<()> {
    run_priv_broker_with_options_and_protected(
        socket_path,
        expected_uid,
        expected_gid,
        socket_mode,
        socket_gid,
        &[],
    )
}

/// Listener variant that also seeds the H-01 operator-protected pid set.
pub fn run_priv_broker_with_options_and_protected(
    socket_path: &Path,
    expected_uid: u32,
    expected_gid: u32,
    socket_mode: u32,
    socket_gid: Option<u32>,
    protected_pids: &[u32],
) -> anyhow::Result<()> {
    let (listener, acquisition) =
        crate::broker::acquire_seqpacket_listener_restricted(socket_path, socket_mode, socket_gid)?;
    log::info!(
        "warden priv broker listener ready: socket={} source={:?}",
        socket_path.display(),
        acquisition
    );
    let result = (|| -> anyhow::Result<()> {
        loop {
            let (peer, peer_pid) = loop {
                let candidate = crate::broker::accept_peer(listener.as_fd())?;
                match crate::broker::authorize_peer(candidate.as_fd(), expected_uid, expected_gid) {
                    Ok(cred) => break (candidate, cred.pid),
                    Err(e) => {
                        log::warn!("priv broker rejected peer before any request: {e}");
                        drop(candidate);
                    }
                }
            };
            // R45-T1-02: Retain the authenticated peer's PID and protect it for
            // the session so a peer cannot signal itself or the calling Warden core.
            let mut session_protected: Vec<u32> = protected_pids.to_vec();
            if let Ok(pid_u32) = u32::try_from(peer_pid) {
                if pid_u32 > 0 && !session_protected.contains(&pid_u32) {
                    session_protected.push(pid_u32);
                }
            }
            let mut backend = RealPrivBackend::with_protected_pids(session_protected);
            match handle_priv_session(peer, &mut backend) {
                Ok(PrivSessionEnd::Shutdown) => return Ok(()),
                Ok(PrivSessionEnd::PeerClosed) => {}
                Err(e) => {
                    log::warn!("priv broker closed a malformed session: {e:#}");
                }
            }
        }
    })();
    if acquisition == crate::broker::ListenerAcquisition::ManualBind {
        let _ = std::fs::remove_file(socket_path);
    }
    result
}

/// Convenience entry point with the default 0600 same-account socket.
#[allow(dead_code)]
pub fn run_priv_broker(
    socket_path: &Path,
    expected_uid: u32,
    expected_gid: u32,
) -> anyhow::Result<()> {
    run_priv_broker_with_options(socket_path, expected_uid, expected_gid, 0o600, None)
}

fn connect_priv_seqpacket(socket_path: &Path) -> anyhow::Result<OwnedFd> {
    let bytes = socket_path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        bail!("priv broker socket path is empty or contains a NUL byte");
    }
    // SAFETY: zeroed sockaddr_un is valid before fields are set.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        bail!(
            "priv broker socket path is {} bytes; Unix socket limit is {}",
            bytes.len(),
            addr.sun_path.len() - 1
        );
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // SAFETY: bytes.len() < sun_path.len(); remaining bytes are already NUL.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    // SAFETY: plain socket(2) with scalar arguments.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error())
            .context("socket(AF_UNIX, SOCK_SEQPACKET) failed for priv broker");
    }
    // SAFETY: raw is a fresh descriptor owned by this function.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("connect to priv broker socket failed");
    }
    // M-04: a wedged broker must not block the core indefinitely.
    crate::broker::set_receive_timeout(owned.as_fd(), std::time::Duration::from_secs(10))
        .context("setting priv broker client receive timeout")?;
    crate::broker::set_send_timeout(owned.as_fd(), std::time::Duration::from_secs(5))
        .context("setting priv broker client send timeout")?;
    Ok(owned)
}

fn await_priv_response(
    conn: BorrowedFd<'_>,
    request_id: u32,
) -> anyhow::Result<(PrivResponseCode, Vec<u8>, Vec<OwnedFd>)> {
    let Some((message, fds)) = recv_priv_message(conn)? else {
        bail!("priv broker closed the connection before answering request {request_id}");
    };
    match message {
        PrivMessage::Response {
            request_id: got,
            code,
            data,
        } if got == request_id => Ok((code, data, fds)),
        other => bail!(
            "priv broker answered request {request_id} with unexpected message kind/id {}",
            other.request_id()
        ),
    }
}

/// Ask the priv broker to signal one anchored target. The pidfd is passed with
/// `SCM_RIGHTS`; the broker verifies the token and never accepts a raw PID.
pub fn request_signal_target(
    socket_path: &Path,
    expected_broker_uid: u32,
    expected_broker_gid: u32,
    pidfd: BorrowedFd<'_>,
    signal: PrivSignal,
    token: ProcessToken,
) -> anyhow::Result<()> {
    let conn = connect_priv_seqpacket(socket_path)?;
    crate::broker::authorize_peer(conn.as_fd(), expected_broker_uid, expected_broker_gid)
        .context("authenticating priv broker peer credentials")?;
    let raw = [pidfd.as_raw_fd()];
    send_priv_message(
        conn.as_fd(),
        &PrivMessage::SignalTarget {
            request_id: 1,
            signal,
            token,
        },
        &raw,
    )?;
    let (code, data, fds) = await_priv_response(conn.as_fd(), 1)?;
    if !fds.is_empty() {
        bail!("priv broker SignalTarget response unexpectedly carried descriptors");
    }
    if !data.is_empty() {
        bail!("priv broker SignalTarget response unexpectedly carried data");
    }
    if code != PrivResponseCode::Ok {
        bail!("priv broker refused SignalTarget: {}", code_name(code));
    }
    Ok(())
}

/// Ask the priv broker for bounded `/proc/<pid>` identity fields.
pub fn request_proc_identity(
    socket_path: &Path,
    expected_broker_uid: u32,
    expected_broker_gid: u32,
    pid: u32,
) -> anyhow::Result<ProcIdentityRecord> {
    let conn = connect_priv_seqpacket(socket_path)?;
    crate::broker::authorize_peer(conn.as_fd(), expected_broker_uid, expected_broker_gid)
        .context("authenticating priv broker peer credentials")?;
    send_priv_message(
        conn.as_fd(),
        &PrivMessage::ReadProcIdentity { request_id: 1, pid },
        &[],
    )?;
    let (code, data, fds) = await_priv_response(conn.as_fd(), 1)?;
    if !fds.is_empty() {
        bail!("priv broker ReadProcIdentity response unexpectedly carried descriptors");
    }
    if code != PrivResponseCode::Ok {
        bail!("priv broker refused ReadProcIdentity: {}", code_name(code));
    }
    ProcIdentityRecord::decode(&data)
        .map_err(|e| anyhow!("decoding priv broker identity record: {e}"))
}

/// Test-only graceful stop for the broker loop. Not exposed in production
/// builds: the core stops the broker through systemd/SIGTERM, never through
/// the request channel.
#[cfg(test)]
pub(crate) fn request_shutdown_for_test(
    socket_path: &Path,
    expected_broker_uid: u32,
    expected_broker_gid: u32,
) -> anyhow::Result<()> {
    let conn = connect_priv_seqpacket(socket_path)?;
    crate::broker::authorize_peer(conn.as_fd(), expected_broker_uid, expected_broker_gid)
        .context("authenticating priv broker peer credentials")?;
    send_priv_message(conn.as_fd(), &PrivMessage::Shutdown { request_id: 0 }, &[])?;
    let (code, data, fds) = await_priv_response(conn.as_fd(), 0)?;
    if !fds.is_empty() || !data.is_empty() {
        bail!("priv broker Shutdown response unexpectedly carried descriptors or data");
    }
    if code != PrivResponseCode::Ok {
        bail!("priv broker refused Shutdown: {}", code_name(code));
    }
    Ok(())
}

/// Test-only broker fixture: binds a unique socket in a private temp dir as the
/// current uid/gid and stops cleanly on [`stop`](Self::stop) or `Drop`.
#[cfg(test)]
pub(crate) struct TestPrivBroker {
    dir: PathBuf,
    path: PathBuf,
    uid: u32,
    gid: u32,
    handle: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
}

#[cfg(test)]
impl TestPrivBroker {
    pub(crate) fn start(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "warden_priv_fixture_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("create priv broker fixture dir");
        let path = dir.join("priv.sock");
        let meta = std::fs::metadata("/proc/self").expect("stat /proc/self");
        use std::os::unix::fs::MetadataExt;
        let uid = meta.uid();
        let gid = meta.gid();
        let server_path = path.clone();
        let handle = std::thread::spawn(move || {
            run_priv_broker_with_options(&server_path, uid, gid, 0o600, None)
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "priv broker fixture socket never appeared"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Self {
            dir,
            path,
            uid,
            gid,
            handle: Some(handle),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    pub(crate) fn gid(&self) -> u32 {
        self.gid
    }

    pub(crate) fn client(&self) -> PrivBrokerClient {
        PrivBrokerClient::new(self.path.clone(), self.uid, self.gid)
    }

    pub(crate) fn stop(mut self) -> anyhow::Result<()> {
        let result = self.stop_inner();
        let _ = std::fs::remove_dir_all(&self.dir);
        result
    }

    fn stop_inner(&mut self) -> anyhow::Result<()> {
        if let Some(handle) = self.handle.take() {
            let shutdown = request_shutdown_for_test(&self.path, self.uid, self.gid);
            let joined = handle
                .join()
                .map_err(|_| anyhow!("priv broker fixture thread panicked"))?;
            shutdown?;
            joined?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl Drop for TestPrivBroker {
    fn drop(&mut self) {
        let _ = self.stop_inner();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Core-side handle for an opt-in `warden-priv` endpoint. Holding one does not
/// change behaviour until it is attached to a [`crate::respond::Responder`] or
/// passed to a remote-control executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivBrokerClient {
    socket_path: PathBuf,
    expected_uid: u32,
    expected_gid: u32,
}

impl PrivBrokerClient {
    pub fn new(socket_path: impl Into<PathBuf>, expected_uid: u32, expected_gid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_uid,
            expected_gid,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    pub fn expected_gid(&self) -> u32 {
        self.expected_gid
    }

    /// Route one anchored signal through the priv broker. No local fallback is
    /// attempted: an unreachable or refusing broker is an enforcement failure.
    pub fn signal_target(
        &self,
        pidfd: BorrowedFd<'_>,
        signal: PrivSignal,
        token: ProcessToken,
    ) -> anyhow::Result<()> {
        request_signal_target(
            &self.socket_path,
            self.expected_uid,
            self.expected_gid,
            pidfd,
            signal,
            token,
        )
    }

    /// Fetch bounded identity fields from the priv broker.
    pub fn read_proc_identity(&self, pid: u32) -> anyhow::Result<ProcIdentityRecord> {
        request_proc_identity(&self.socket_path, self.expected_uid, self.expected_gid, pid)
    }
}

#[cfg(test)]
mod tests;

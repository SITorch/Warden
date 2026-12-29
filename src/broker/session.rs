//! session.rs - broker request loop and core-side client handshake.
//!
//! The server accepts one authenticated core on a `SOCK_SEQPACKET` socket,
//! answers `Hello` with its pinned object manifest, serves exactly one `Attach`
//! (passing map descriptors with `SCM_RIGHTS`), and keeps the loaded object
//! alive until the core disconnects or sends `Shutdown`. Any protocol error
//! closes the connection without executing a privileged action.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use anyhow::{anyhow, bail, Context};

use super::{
    accept_peer, authorize_peer, recv_message, send_message, AttachSpec, BrokerAttachMeta, Message,
    ObjectManifest, ProtocolError, ResponseCode, MAX_FDS_PER_MESSAGE, MAX_PAYLOAD_BYTES,
};
use crate::loader::{Loaded, MapFdBundle};
use crate::xdp::XdpAttachModePref;

const RESPONSE_DATA_LIMIT: usize = MAX_PAYLOAD_BYTES - 2;

fn manifest_bytes(manifest: &ObjectManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&(manifest.len as u64).to_be_bytes());
    out.extend_from_slice(&manifest.fnv1a64.to_be_bytes());
    out.extend_from_slice(&manifest.sha256);
    out
}

fn manifest_from_bytes(bytes: &[u8]) -> anyhow::Result<ObjectManifest> {
    if bytes.len() != 48 {
        bail!(
            "broker Hello manifest has {} bytes, expected 48",
            bytes.len()
        );
    }
    let mut len = [0u8; 8];
    len.copy_from_slice(&bytes[..8]);
    let mut fnv = [0u8; 8];
    fnv.copy_from_slice(&bytes[8..16]);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&bytes[16..48]);
    Ok(ObjectManifest {
        len: usize::try_from(u64::from_be_bytes(len))
            .map_err(|_| anyhow!("broker Hello manifest length does not fit usize"))?,
        fnv1a64: u64::from_be_bytes(fnv),
        sha256: sha,
    })
}

fn code_name(code: ResponseCode) -> &'static str {
    match code {
        ResponseCode::Ok => "OK",
        ResponseCode::Rejected => "REJECTED",
        ResponseCode::UnsupportedVersion => "UNSUPPORTED_VERSION",
        ResponseCode::UnauthorizedPeer => "UNAUTHORIZED_PEER",
        ResponseCode::InvalidRequest => "INVALID_REQUEST",
        ResponseCode::InternalError => "INTERNAL_ERROR",
    }
}

/// Result of one successful broker attach: metadata plus duplicated map
/// descriptors in [`crate::loader::BROKER_MAP_SLOTS`] order.
pub struct BrokerAttachment {
    pub metadata: BrokerAttachMeta,
    pub map_fds: MapFdBundle,
}

/// The privileged side of the attach verb. Implementations must only perform
/// fixed-manifest attachment; the request has already been syntax-checked.
pub trait BrokerBackend {
    fn attach(&mut self, spec: &AttachSpec) -> anyhow::Result<BrokerAttachment>;

    /// Set when a failure leaves the privileged process in a state that must
    /// not serve another request (for example, an unverifiable capability
    /// drop). The session loop closes the connection instead of continuing.
    fn fatal_error(&self) -> Option<&str> {
        None
    }
}

/// Production backend: runs the same `Loaded::attach_v4_with_map_fds` loader in
/// the broker process and keeps the loaded object alive for the session.
#[derive(Default)]
pub struct RealBrokerBackend {
    attached: Option<Loaded>,
    fatal: Option<String>,
}

impl RealBrokerBackend {
    pub fn new() -> Self {
        Self {
            attached: None,
            fatal: None,
        }
    }

    #[allow(dead_code)]
    pub fn is_attached(&self) -> bool {
        self.attached.is_some()
    }
}

impl BrokerBackend for RealBrokerBackend {
    fn attach(&mut self, spec: &AttachSpec) -> anyhow::Result<BrokerAttachment> {
        if self.attached.is_some() {
            bail!("broker already has an attached object");
        }
        spec.validate()
            .map_err(|e| anyhow!("attach request rejected: {e}"))?;
        super::verify_embedded_object()?;

        let primary = spec.egress_cgroup.as_ref().map(PathBuf::from);
        let extra: Vec<PathBuf> = spec
            .extra_egress_cgroups
            .iter()
            .map(PathBuf::from)
            .collect();
        let egress = primary
            .as_deref()
            .map(|p| (p, extra.as_slice(), spec.egress_arm));
        let wire_paths: Vec<PathBuf> = spec.wire_tap_cgroups.iter().map(PathBuf::from).collect();
        let wire_tap = if wire_paths.is_empty() {
            None
        } else {
            Some(wire_paths.as_slice())
        };
        let pref = if spec.xdp_offload {
            XdpAttachModePref::Offload
        } else {
            XdpAttachModePref::Native
        };
        let xdp = if spec.xdp_interfaces.is_empty() {
            None
        } else {
            Some((
                spec.xdp_interfaces.as_slice(),
                pref,
                spec.xdp_allow_generic_fallback,
            ))
        };

        let (loaded, map_fds) =
            Loaded::attach_v4_with_map_fds(spec.ring_bytes, egress, wire_tap, xdp)
                .context("broker attaching eBPF sensors")?;
        // Setup-only capabilities end with attach. The broker keeps the loaded
        // object and map descriptors alive but does not retain CAP_SYS_ADMIN,
        // CAP_PERFMON or CAP_NET_ADMIN for the lifetime of the session. Fail
        // closed: on verification failure `loaded` drops, the links detach, and
        // the broker records a fatal error so it cannot serve another request.
        if let Err(e) = crate::privilege::drop_setup_capabilities() {
            let message = format!("dropping setup-only capabilities in broker after attach: {e:#}");
            self.fatal = Some(message.clone());
            bail!(message);
        }
        let metadata = loaded.broker_metadata(map_fds.present_mask);
        self.attached = Some(loaded);
        Ok(BrokerAttachment { metadata, map_fds })
    }

    fn fatal_error(&self) -> Option<&str> {
        self.fatal.as_deref()
    }
}

fn send_response(
    peer: BorrowedFd<'_>,
    request_id: u32,
    code: ResponseCode,
    data: &[u8],
    fds: &[RawFd],
) -> anyhow::Result<()> {
    if data.len() > RESPONSE_DATA_LIMIT {
        bail!("response data {} exceeds payload limit", data.len());
    }
    send_message(
        peer,
        &Message::Response {
            request_id,
            code,
            data: data.to_vec(),
        },
        fds,
    )
}

fn send_best_effort_error(peer: BorrowedFd<'_>, request_id: u32, code: ResponseCode) {
    let _ = send_response(peer, request_id, code, &[], &[]);
}

/// Serve one already-authenticated peer session. Returns when the peer sends
/// `Shutdown`, disconnects cleanly, or violates framing. `backend` owns any
/// loaded object and therefore controls detachment when the session ends.
pub fn handle_broker_session<B: BrokerBackend>(
    peer: OwnedFd,
    backend: &mut B,
) -> anyhow::Result<()> {
    // R27-T1-01: Bound pre-attach handshake receive/send waits so a stalled peer
    // cannot hang the single-session broker indefinitely.
    // R32-T1-07: Propagate socket timeout errors rather than silently ignoring them.
    super::set_receive_timeout(peer.as_fd(), std::time::Duration::from_secs(10))
        .context("setting broker session receive timeout")?;
    super::set_send_timeout(peer.as_fd(), std::time::Duration::from_secs(10))
        .context("setting broker session send timeout")?;
    let mut attached = false;
    loop {
        let Some((message, fds)) = recv_message(peer.as_fd())? else {
            return Ok(());
        };
        let request_id = message.request_id();
        if !fds.is_empty() {
            // Nothing in the request direction carries descriptors.
            drop(fds);
            send_best_effort_error(peer.as_fd(), request_id, ResponseCode::InvalidRequest);
            bail!("broker client sent unexpected file descriptors on request {request_id}");
        }
        match message {
            Message::Hello { request_id } => {
                let manifest = ObjectManifest::pinned();
                send_response(
                    peer.as_fd(),
                    request_id,
                    ResponseCode::Ok,
                    &manifest_bytes(&manifest),
                    &[],
                )?;
            }
            Message::Attach { request_id, spec } => {
                if attached {
                    send_response(peer.as_fd(), request_id, ResponseCode::Rejected, &[], &[])?;
                    continue;
                }
                if let Err(e) = spec.validate() {
                    log::warn!("broker attach request invalid: {e}");
                    send_response(
                        peer.as_fd(),
                        request_id,
                        ResponseCode::InvalidRequest,
                        &[],
                        &[],
                    )?;
                    continue;
                }
                match backend.attach(&spec) {
                    Ok(attachment) => {
                        // The privileged attach already happened. Even if the
                        // response cannot be formed or delivered, no second
                        // attach may replace the loaded object; the connection
                        // is about to end (or fail closed) instead.
                        attached = true;
                        let data = match attachment.metadata.encode() {
                            Ok(data) if data.len() <= RESPONSE_DATA_LIMIT => data,
                            Ok(data) => {
                                log::warn!(
                                    "broker metadata is {} bytes, over the {RESPONSE_DATA_LIMIT}-byte response limit",
                                    data.len()
                                );
                                send_best_effort_error(
                                    peer.as_fd(),
                                    request_id,
                                    ResponseCode::InternalError,
                                );
                                // R27-T1-04: Bail so backend drops and detaches orphaned links.
                                bail!("broker metadata exceeded {RESPONSE_DATA_LIMIT}-byte response limit");
                            }
                            Err(e) => {
                                log::warn!("broker metadata encoding failed: {e}");
                                send_best_effort_error(
                                    peer.as_fd(),
                                    request_id,
                                    ResponseCode::InternalError,
                                );
                                bail!("broker metadata encoding failed: {e}");
                            }
                        };
                        let raw: Vec<RawFd> = attachment
                            .map_fds
                            .fds
                            .iter()
                            .map(|fd| fd.as_raw_fd())
                            .collect();
                        if raw.len() > MAX_FDS_PER_MESSAGE {
                            log::warn!(
                                "broker attach produced {} descriptors, over limit {MAX_FDS_PER_MESSAGE}",
                                raw.len()
                            );
                            send_best_effort_error(
                                peer.as_fd(),
                                request_id,
                                ResponseCode::InternalError,
                            );
                            bail!("broker attach produced {} descriptors, over limit {MAX_FDS_PER_MESSAGE}", raw.len());
                        }
                        match send_message(
                            peer.as_fd(),
                            &Message::Response {
                                request_id,
                                code: ResponseCode::Ok,
                                data,
                            },
                            &raw,
                        ) {
                            Ok(()) => {
                                // R27-T1-01 / R32-T1-07: Clear receive timeout once attached so the
                                // idle lifetime connection waits cleanly for Shutdown/EOF.
                                super::set_receive_timeout(peer.as_fd(), std::time::Duration::ZERO)
                                    .context(
                                        "clearing broker session receive timeout after attach",
                                    )?;
                            }
                            Err(e) => {
                                log::warn!("broker failed to hand off map descriptors: {e}");
                                return Err(e.context("sending attach response"));
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("broker attach failed: {e:#}");
                        send_response(
                            peer.as_fd(),
                            request_id,
                            ResponseCode::InternalError,
                            &[],
                            &[],
                        )?;
                        if let Some(fatal) = backend.fatal_error() {
                            bail!("broker entered a fatal state: {fatal}");
                        }
                    }
                }
            }
            Message::Status { request_id } => {
                send_response(
                    peer.as_fd(),
                    request_id,
                    ResponseCode::Ok,
                    &[u8::from(attached)],
                    &[],
                )?;
            }
            Message::Shutdown { request_id } => {
                send_response(peer.as_fd(), request_id, ResponseCode::Ok, &[], &[])?;
                return Ok(());
            }
            Message::Response { .. } => {
                send_best_effort_error(peer.as_fd(), request_id, ResponseCode::InvalidRequest);
                bail!("broker client sent a response message on the request channel");
            }
        }
    }
}

/// Authenticate the peer with `SO_PEERCRED` before handing it to the session
/// loop.
#[allow(dead_code)] // exercised by tests; run_broker keeps accepting after auth rejection
pub fn serve_authenticated_session<B: BrokerBackend>(
    peer: OwnedFd,
    expected_uid: u32,
    expected_gid: u32,
    backend: &mut B,
) -> anyhow::Result<()> {
    authorize_peer(peer.as_fd(), expected_uid, expected_gid)?;
    handle_broker_session(peer, backend)
}

/// Bind the broker socket, accept one core session and exit when it ends. The
/// process stays alive for the session lifetime because `backend` owns the
/// loaded eBPF object and its links.
#[allow(dead_code)] // public 0600 convenience entry point used by tests
pub fn run_broker(socket_path: &Path, expected_uid: u32, expected_gid: u32) -> anyhow::Result<()> {
    run_broker_with_options(socket_path, expected_uid, expected_gid, 0o600, None)
}

/// Variant used by the `--broker` entry point when the core runs under a
/// different account/group and the socket must be group-accessible.
pub fn run_broker_with_options(
    socket_path: &Path,
    expected_uid: u32,
    expected_gid: u32,
    socket_mode: u32,
    socket_gid: Option<u32>,
) -> anyhow::Result<()> {
    super::verify_embedded_object()?;
    let (listener, acquisition) =
        super::acquire_seqpacket_listener_restricted(socket_path, socket_mode, socket_gid)?;
    log::info!(
        "warden broker listener ready: socket={} source={:?}",
        socket_path.display(),
        acquisition
    );
    let result = (|| -> anyhow::Result<()> {
        let peer = loop {
            let candidate = accept_peer(listener.as_fd())?;
            // A rejected peer (wrong uid/gid, e.g. another member of a shared
            // socket group) must not take the broker down: close it and keep
            // waiting for the real core. Authentication happens before any
            // frame is read.
            match authorize_peer(candidate.as_fd(), expected_uid, expected_gid) {
                Ok(_) => break candidate,
                Err(e) => {
                    log::warn!("broker rejected peer before any request: {e}");
                    drop(candidate);
                }
            }
        };
        let mut backend = RealBrokerBackend::new();
        handle_broker_session(peer, &mut backend)
    })();
    if acquisition == super::ListenerAcquisition::ManualBind {
        let _ = std::fs::remove_file(socket_path);
    }
    result
}

fn connect_seqpacket(socket_path: &Path) -> anyhow::Result<OwnedFd> {
    let bytes = socket_path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        bail!("broker socket path is empty or contains a NUL byte");
    }
    // SAFETY: zeroed sockaddr_un is valid before fields are set.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        bail!(
            "broker socket path is {} bytes; Unix socket limit is {}",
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
        return Err(io::Error::last_os_error()).context("socket(AF_UNIX, SOCK_SEQPACKET) failed");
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
        return Err(io::Error::last_os_error()).context("connect to broker socket failed");
    }
    Ok(owned)
}

fn await_response(
    conn: BorrowedFd<'_>,
    request_id: u32,
) -> anyhow::Result<(ResponseCode, Vec<u8>, Vec<OwnedFd>)> {
    let Some((message, fds)) = recv_message(conn)? else {
        bail!("broker closed the connection before answering request {request_id}");
    };
    match message {
        Message::Response {
            request_id: got,
            code,
            data,
        } if got == request_id => Ok((code, data, fds)),
        other => bail!(
            "broker answered request {request_id} with unexpected message kind/id {}",
            other.request_id()
        ),
    }
}

/// Perform the Hello/Attach handshake and return the still-open connection plus
/// metadata and duplicated descriptors. The caller must keep `conn` alive for
/// as long as the handles are used: closing it makes the broker detach.
pub fn request_attach(
    socket_path: &Path,
    expected_broker_uid: u32,
    expected_broker_gid: u32,
    spec: AttachSpec,
) -> anyhow::Result<(OwnedFd, BrokerAttachMeta, MapFdBundle)> {
    let conn = connect_seqpacket(socket_path)?;
    // R27-T1-01: Bound client handshake waits so a wedged broker fails closed instead of hanging startup.
    super::set_receive_timeout(conn.as_fd(), std::time::Duration::from_secs(15))
        .context("setting broker client receive timeout")?;
    super::set_send_timeout(conn.as_fd(), std::time::Duration::from_secs(15))
        .context("setting broker client send timeout")?;
    authorize_peer(conn.as_fd(), expected_broker_uid, expected_broker_gid)
        .context("authenticating broker peer credentials")?;

    send_message(conn.as_fd(), &Message::Hello { request_id: 1 }, &[])?;
    let (code, data, fds) = await_response(conn.as_fd(), 1)?;
    if !fds.is_empty() {
        bail!("broker Hello response unexpectedly carried descriptors");
    }
    if code != ResponseCode::Ok {
        bail!("broker Hello refused: {}", code_name(code));
    }
    let manifest = manifest_from_bytes(&data)?;
    let pinned = ObjectManifest::pinned();
    if manifest != pinned {
        bail!(
            "broker embedded object mismatch: len={} fnv=0x{:016x} sha256={} does not match pinned {} / 0x{:016x} / {}",
            manifest.len,
            manifest.fnv1a64,
            super::hex_lower(&manifest.sha256),
            pinned.len,
            pinned.fnv1a64,
            super::hex_lower(&pinned.sha256)
        );
    }

    send_message(
        conn.as_fd(),
        &Message::Attach {
            request_id: 2,
            spec,
        },
        &[],
    )?;
    let (code, data, fds) = await_response(conn.as_fd(), 2)?;
    if code != ResponseCode::Ok {
        bail!("broker Attach refused: {}", code_name(code));
    }
    let metadata = BrokerAttachMeta::decode(&data)
        .map_err(|e: ProtocolError| anyhow!("decoding broker attach metadata: {e}"))?;
    let present_mask = metadata.map_present_mask;
    let expected = present_mask.count_ones() as usize;
    if fds.len() != expected {
        bail!(
            "broker passed {} descriptors but metadata mask declares {expected}",
            fds.len()
        );
    }
    Ok((conn, metadata, MapFdBundle { present_mask, fds }))
}

/// Core-side attach through a broker socket. The returned `Loaded` keeps the
/// broker connection open; dropping it detaches via broker exit.
pub fn attach_via_broker(
    socket_path: &Path,
    expected_broker_uid: u32,
    expected_broker_gid: u32,
    spec: AttachSpec,
) -> anyhow::Result<Loaded> {
    let (conn, metadata, map_fds) =
        request_attach(socket_path, expected_broker_uid, expected_broker_gid, spec)?;
    Loaded::from_broker(metadata, map_fds, conn)
}

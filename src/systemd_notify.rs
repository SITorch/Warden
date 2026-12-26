//! Minimal sd_notify(3) client for `Type=notify-reload` service integration.
//!
//! When Warden runs under the shipped systemd unit, PID 1 signals the main
//! process directly instead of spawning an `ExecReload` helper that would have
//! to enter the guarded service cgroup. This module sends the readiness and
//! reload notifications that protocol requires. Without `NOTIFY_SOCKET` (for
//! example, a direct test invocation), every call is a no-op.

use std::ffi::OsStr;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;

/// Send `READY=1` to the systemd notification socket, if one is configured.
pub(crate) fn notify_ready() {
    if let Err(e) = notify_payload("READY=1\n") {
        log::warn!("systemd notify: READY=1 failed: {e}");
    }
}

/// Send `RELOADING=1` plus the monotonic timestamp systemd requires for the
/// `Type=notify-reload` handshake. `monotonic_usec` is CLOCK_MONOTONIC in μs.
pub(crate) fn notify_reloading(monotonic_usec: u64) {
    let payload = format!("RELOADING=1\nMONOTONIC_USEC={monotonic_usec}\n");
    if let Err(e) = notify_payload(&payload) {
        log::warn!("systemd notify: RELOADING=1 failed: {e}");
    }
}

fn notify_payload(payload: &str) -> io::Result<()> {
    let Some(raw) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    if raw.is_empty() {
        return Ok(());
    }
    send_payload(raw.as_os_str().as_bytes(), payload)
}

/// R38-T1-09: Validate `NOTIFY_SOCKET` target in production: pathname sockets must
/// reside under `/run/systemd/` (with no `..` components), and abstract sockets are
/// rejected outside unit tests.
pub(crate) fn validate_notify_socket_strict(raw: &[u8]) -> io::Result<()> {
    if let Some(name) = raw.strip_prefix(b"@") {
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty abstract NOTIFY_SOCKET name",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "abstract NOTIFY_SOCKET names are refused in production",
        ));
    }
    if raw.is_empty() || !raw.starts_with(b"/run/systemd/") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "NOTIFY_SOCKET pathname must reside under /run/systemd/",
        ));
    }
    let path = Path::new(OsStr::from_bytes(raw));
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NOTIFY_SOCKET pathname must not contain parent-dir traversal",
        ));
    }
    Ok(())
}

fn send_payload(raw: &[u8], payload: &str) -> io::Result<()> {
    #[cfg(not(test))]
    validate_notify_socket_strict(raw)?;
    let addr = if let Some(name) = raw.strip_prefix(b"@") {
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty abstract NOTIFY_SOCKET name",
            ));
        }
        SocketAddr::from_abstract_name(name)?
    } else {
        if raw.is_empty() || !raw.starts_with(b"/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET pathname must be absolute",
            ));
        }
        SocketAddr::from_pathname(Path::new(OsStr::from_bytes(raw)))?
    };
    let socket = UnixDatagram::unbound()?;
    // R25-T1-04: Bound send latency so a wedged init socket can never stall the main loop.
    let _ = socket.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    socket.send_to_addr(payload.as_bytes(), &addr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_suffix() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{}-{nanos}", std::process::id())
    }

    #[test]
    fn sends_notification_to_filesystem_socket() {
        let path = std::env::temp_dir().join(format!("wdn-{}.sock", unique_suffix()));
        let server = UnixDatagram::bind(&path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_payload(path.as_os_str().as_bytes(), "READY=1\n").unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\n");
        drop(server);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sends_notification_to_abstract_socket() {
        let name = format!("wdn-{}", unique_suffix());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let server = UnixDatagram::bind_addr(&addr).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let raw = format!("@{name}");
        send_payload(raw.as_bytes(), "RELOADING=1\nMONOTONIC_USEC=12345\n").unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"RELOADING=1\nMONOTONIC_USEC=12345\n");
    }

    #[test]
    fn empty_abstract_name_is_rejected() {
        assert!(send_payload(b"@", "READY=1\n").is_err());
    }
}

//! tls.rs — optional mutual TLS for the WardenCloud bridge.
//!
//! Phase 8 needs the agent to authenticate with its OWN certificate, not with a
//! shared `X-API-Key` string. The rc.9 crypto boundary replaces the previous
//! dynamic OpenSSL binding with `rustls` and its `ring` provider, pinned in
//! `Cargo.lock`; the daemon no longer links `libssl` or `libcrypto`.
//!
//! Safety contract:
//!
//! * The client config is created only from explicit CA/cert/key files and is
//!   never populated from ambient system trust by accident.
//! * Peer verification is mandatory; rustls has no "verify off" spelling in
//!   this module. The destination is authenticated per connection through the
//!   rustls `ServerName` (DNS names as DNS SANs with SNI, IP literals as
//!   iPAddress SANs with no SNI). Shared config is immutable, so concurrent
//!   attempts cannot contaminate each other.
//! * The private key is parsed from validated file bytes and never copied into
//!   a Rust string, a log line, an envelope, or the spool; the raw PEM bytes
//!   are zeroized after parsing.
//! * Every failure path returns an error before a usable stream exists; there
//!   is no cleartext or unauthenticated fallback.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use rustls::client::ClientConnection;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, StreamOwned};

/// Zeroize sensitive byte buffers (e.g. PEM private keys) using volatile writes.
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Open a TLS PEM file with `O_NOFOLLOW | O_CLOEXEC`, validate regular-file type,
/// size ceiling, and (for private keys) strict `0600`/`0400` permissions on the
/// opened fd, then read its bytes directly from that same fd (eliminating TOCTOU).
/// W8-M34: Validate a TLS PEM file's parent directory via `secure_fs`, open it
/// with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, and verify regular-file type,
/// ownership (`root` or current service UID), non-group/world-writable mode
/// (`mode & 0o022 == 0`), and strict `0600`/`0400` permissions for private keys.
pub(crate) fn read_validated_pem_file(
    path: &Path,
    label: &str,
    is_private_key: bool,
) -> anyhow::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    const MAX_TLS_PEM_BYTES: u64 = 1024 * 1024;
    // FINDING-006: open the file through `open_trusted_read`, which walks every
    // ancestor with O_NOFOLLOW, opens the final component with openat2
    // (RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS) relative to that held directory
    // descriptor, and verifies the opened inode. The previous shape validated
    // the parent and then re-opened by full path, leaving a window in which the
    // final component could be swapped between the check and the read.
    //
    // `TrustPolicy::tls()` keeps this reader's historical acceptance — a
    // root-owned, non-group/world-writable PEM in any group — while adding the
    // descriptor-relative ancestor checks. A private key is separately required
    // to be 0600/0400 below.
    let file = crate::secure_fs::open_trusted_read(path, crate::secure_fs::TrustPolicy::tls())
        .with_context(|| format!("refusing untrusted {label} at {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("cannot fstat {label} at {}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(anyhow!(
            "refusing non-regular {label} at {}",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(anyhow!(
            "refusing {label} owned by uid {} (expected root or uid {euid}) at {}",
            meta.uid(),
            path.display()
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(anyhow!(
            "refusing group- or world-writable {label} (mode {:04o}) at {}",
            meta.mode() & 0o7777,
            path.display()
        ));
    }
    if meta.len() > MAX_TLS_PEM_BYTES {
        return Err(anyhow!(
            "refusing oversized {label} ({} bytes > {MAX_TLS_PEM_BYTES}) at {}",
            meta.len(),
            path.display()
        ));
    }
    if is_private_key && (meta.mode() & 0o077) != 0 {
        return Err(anyhow!(
            "refusing group- or world-accessible {label} (mode {:04o}; expected 0600 or 0400) at {}",
            meta.mode() & 0o7777,
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_TLS_PEM_BYTES) as usize);
    if let Err(e) = file.take(MAX_TLS_PEM_BYTES + 1).read_to_end(&mut bytes) {
        if is_private_key {
            zeroize_bytes(&mut bytes);
        }
        return Err(e).with_context(|| format!("cannot read {label} at {}", path.display()));
    }
    if (bytes.len() as u64) > MAX_TLS_PEM_BYTES {
        if is_private_key {
            zeroize_bytes(&mut bytes);
        }
        return Err(anyhow!(
            "refusing oversized {label} (grew beyond {MAX_TLS_PEM_BYTES} bytes) at {}",
            path.display()
        ));
    }
    if bytes.is_empty() {
        return Err(anyhow!("refusing empty {label} at {}", path.display()));
    }
    Ok(bytes)
}

/// Shared TLS material. Constructed once when the delivery thread starts.
pub struct TlsContext {
    config: Arc<ClientConfig>,
}

impl TlsContext {
    /// Load CA certificate, client certificate and client key from explicit
    /// paths. Any failure is fatal at startup — a bridge that claims mTLS but
    /// silently falls back to cleartext is worse than no bridge.
    pub fn new(ca_file: &Path, cert_file: &Path, key_file: &Path) -> anyhow::Result<Self> {
        // FINDING-006: Read CA, cert chain, and private key directly from the
        // validated O_NOFOLLOW file descriptors into memory, eliminating any
        // path-based TOCTOU window before rustls parses them.
        let ca_bytes = read_validated_pem_file(ca_file, "CA certificate", false)?;
        let cert_bytes = read_validated_pem_file(cert_file, "client certificate", false)?;
        let mut key_bytes = read_validated_pem_file(key_file, "client key", true)?;

        let loaded = (|| -> anyhow::Result<Arc<ClientConfig>> {
            let mut roots = RootCertStore::empty();
            let mut ca_count = 0usize;
            for item in CertificateDer::pem_slice_iter(&ca_bytes) {
                let cert = item
                    .map_err(|e| anyhow!("cannot load bridge TLS CA {}: {e}", ca_file.display()))?;
                roots
                    .add(cert)
                    .map_err(|e| anyhow!("cannot add bridge TLS CA {}: {e}", ca_file.display()))?;
                ca_count += 1;
            }
            if ca_count == 0 {
                return Err(anyhow!(
                    "cannot load bridge TLS CA {}: no CERTIFICATE PEM section found",
                    ca_file.display()
                ));
            }

            let mut chain: Vec<CertificateDer<'static>> = Vec::new();
            for item in CertificateDer::pem_slice_iter(&cert_bytes) {
                let cert = item.map_err(|e| {
                    anyhow!(
                        "cannot load bridge TLS client certificate {}: {e}",
                        cert_file.display()
                    )
                })?;
                chain.push(cert);
            }
            if chain.is_empty() {
                return Err(anyhow!(
                    "cannot load bridge TLS client certificate {}: no CERTIFICATE PEM section found",
                    cert_file.display()
                ));
            }

            let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
                anyhow!(
                    "cannot load bridge TLS client key {}: {e} (encrypted keys are refused)",
                    key_file.display()
                )
            })?;

            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
            let builder = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&versions)
                .map_err(|e| anyhow!("cannot configure bridge TLS protocol versions: {e}"))?
                .with_root_certificates(roots);
            let config = builder.with_client_auth_cert(chain, key).map_err(|e| {
                anyhow!(
                    "bridge TLS client certificate and key are not usable together ({}): {e}",
                    cert_file.display()
                )
            })?;
            Ok(Arc::new(config))
        })();
        zeroize_bytes(&mut key_bytes);
        let config = loaded?;
        Ok(Self { config })
    }

    /// Perform the TLS handshake on an already-connected TCP stream.
    ///
    /// `hostname` is the identity to authenticate, not a hint. A DNS name is
    /// matched against DNS SANs and sent as SNI; an IP literal is matched
    /// against iPAddress SANs and sends no SNI.
    pub fn connect(&self, stream: TcpStream, hostname: &str) -> anyhow::Result<TlsStream> {
        // L4-03: Validate IPv6 zone indexes through the shared canonical parser;
        // malformed zones on IPv4/mapped-IPv6 literals fail closed instead of
        // being silently stripped into an IP SAN pin.
        let hostname = hostname.trim();
        if hostname.is_empty() {
            return Err(anyhow!("bridge TLS hostname must not be empty"));
        }
        let canonical_ip = crate::net_canon::parse_canonical_ip(hostname);
        if canonical_ip.is_none()
            && (hostname.contains('%') || hostname.contains('[') || hostname.contains(']'))
        {
            return Err(anyhow!(
                "invalid bridge TLS hostname {hostname:?}: malformed IP literal or zone"
            ));
        }
        let pin_owned;
        let pin_str = if let Some(ip) = canonical_ip {
            pin_owned = ip.to_string();
            pin_owned.as_str()
        } else {
            hostname
        };
        let server_name = ServerName::try_from(pin_str.to_owned())
            .map_err(|e| anyhow!("invalid bridge TLS hostname {hostname:?}: {e}"))?;

        let mut conn = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|e| anyhow!("cannot create bridge TLS session for {hostname:?}: {e}"))?;
        let mut stream = stream;
        while conn.is_handshaking() {
            conn.complete_io(&mut stream)
                .map_err(|e| anyhow!("bridge TLS handshake failed: {e}"))?;
        }
        if conn
            .peer_certificates()
            .is_none_or(|certs| certs.is_empty())
        {
            return Err(anyhow!(
                "bridge TLS peer presented no certificate (refusing anonymous session)"
            ));
        }
        Ok(TlsStream {
            inner: StreamOwned::new(conn, stream),
        })
    }
}

impl std::fmt::Debug for TlsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsContext { config: <opaque rustls client config> }")
    }
}

/// One TLS connection. Implements `Read`/`Write` so the existing HTTP/1.1 code
/// can stay byte-for-byte the same on both transports.
pub struct TlsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
}

impl TlsStream {
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(timeout)
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests;

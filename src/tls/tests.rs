#![cfg(test)]
use super::*;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn openssl(args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("openssl must be available for the mandatory TLS matrix");
    // A failing OpenSSL invocation must not print its argv: those values
    // include private-key and certificate paths. The allowlisted flag/command
    // summary keeps enough context to identify the failing test step.
    assert!(
        out.status.success(),
        "openssl command failed ({})",
        crate::safe_log::safe_command_summary(args)
    );
    // Ensure generated test private keys satisfy VULN-14's strict 0600 permission gate.
    for pair in args.windows(2) {
        if pair[0] == "-keyout" {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(pair[1], std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[test]
fn refuses_world_readable_private_key() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixtures::new("loose-key");
    std::fs::set_permissions(&f.client_key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = TlsContext::new(&f.ca, &f.client_cert, &f.client_key)
        .expect_err("group/world-readable client private key must be refused");
    assert!(
        err.to_string().contains("group- or world-accessible"),
        "unexpected error: {err}"
    );
}

#[test]
fn openssl_diagnostics_do_not_echo_private_key_paths() {
    const KEY_PATH_CANARY: &str = "/tmp/CANARY_NOT_REAL_PRIVATE_KEY_PATH_2b17.pem";
    let summary = crate::safe_log::safe_command_summary(&[
        "openssl",
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        KEY_PATH_CANARY,
        "-subj",
        "/CN=warden-agent",
    ]);
    assert!(
        !summary.contains(KEY_PATH_CANARY),
        "command diagnostics must not echo the key path"
    );
    assert!(summary.contains("req"));
    assert!(summary.contains("-keyout"));
}

struct Fixtures {
    dir: PathBuf,
    ca: PathBuf,
    ca_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    next_serial: u64,
}

impl Fixtures {
    fn new(tag: &str) -> Self {
        assert!(
            openssl(&["version"]),
            "OpenSSL CLI is required for TLS tests"
        );
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("warden-tls-{tag}-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        let ca_key = dir.join("ca.key");
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca.to_str().unwrap(),
            "-subj",
            "/CN=warden-test-ca",
        ]);
        let client_cert = dir.join("client.pem");
        let client_key = dir.join("client.key");
        let client_csr = dir.join("client.csr");
        let client_ext = dir.join("client-ext.cnf");
        std::fs::write(&client_ext, "[client]\nextendedKeyUsage=clientAuth\n").unwrap();
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            client_key.to_str().unwrap(),
            "-out",
            client_csr.to_str().unwrap(),
            "-subj",
            "/CN=warden-agent",
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            client_csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-set_serial",
            "10",
            "-days",
            "1",
            "-extfile",
            client_ext.to_str().unwrap(),
            "-extensions",
            "client",
            "-out",
            client_cert.to_str().unwrap(),
        ]);
        Self {
            dir,
            ca,
            ca_key,
            client_cert,
            client_key,
            next_serial: 100,
        }
    }

    fn context(&self) -> TlsContext {
        TlsContext::new(&self.ca, &self.client_cert, &self.client_key)
            .expect("valid client material must load")
    }

    fn serial(&mut self) -> u64 {
        let n = self.next_serial;
        self.next_serial += 1;
        n
    }

    fn sign_server(&mut self, name: &str, san: &str) -> (PathBuf, PathBuf) {
        let cert = self.dir.join(format!("{name}.pem"));
        let key = self.dir.join(format!("{name}.key"));
        let csr = self.dir.join(format!("{name}.csr"));
        let ext = self.dir.join(format!("{name}-san.cnf"));
        std::fs::write(&ext, format!("[v3]\nsubjectAltName={san}\n")).unwrap();
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            &format!("/CN={name}"),
        ]);
        let serial = self.serial().to_string();
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            self.ca.to_str().unwrap(),
            "-CAkey",
            self.ca_key.to_str().unwrap(),
            "-set_serial",
            &serial,
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
            "-extensions",
            "v3",
            "-out",
            cert.to_str().unwrap(),
        ]);
        (cert, key)
    }

    fn sign_server_with_untrusted_ca(&self, name: &str, san: &str) -> (PathBuf, PathBuf) {
        let ca = self.dir.join(format!("{name}-other-ca.pem"));
        let ca_key = self.dir.join(format!("{name}-other-ca.key"));
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca.to_str().unwrap(),
            "-subj",
            "/CN=warden-untrusted-ca",
        ]);
        let key = self.dir.join(format!("{name}.key"));
        let csr = self.dir.join(format!("{name}.csr"));
        let ext = self.dir.join(format!("{name}-san.cnf"));
        std::fs::write(&ext, format!("[v3]\nsubjectAltName={san}\n")).unwrap();
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            &format!("/CN={name}"),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-set_serial",
            "900",
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
            "-extensions",
            "v3",
            "-out",
            self.dir.join(format!("{name}.pem")).to_str().unwrap(),
        ]);
        (self.dir.join(format!("{name}.pem")), key)
    }

    fn sign_expired_server(&self, name: &str, san: &str) -> (PathBuf, PathBuf) {
        let key = self.dir.join(format!("{name}.key"));
        let csr = self.dir.join(format!("{name}.csr"));
        let cert = self.dir.join(format!("{name}.pem"));
        let ext = self.dir.join(format!("{name}-san.cnf"));
        let db = self.dir.join(format!("{name}-index.txt"));
        let serial_file = self.dir.join(format!("{name}-serial"));
        let config = self.dir.join(format!("{name}-ca.cnf"));
        std::fs::write(&db, "").unwrap();
        std::fs::write(&serial_file, "1000\n").unwrap();
        std::fs::write(
            &config,
            format!(
                "[ca]\ndefault_ca = CA_default\n[CA_default]\ndir = {}\n\
                     database = $dir/{}-index.txt\nnew_certs_dir = $dir\n\
                     serial = $dir/{}-serial\ndefault_md = sha256\npolicy = policy_any\n\
                     email_in_dn = no\nunique_subject = no\n\
                     [policy_any]\ncommonName = supplied\n",
                self.dir.display(),
                name,
                name
            ),
        )
        .unwrap();
        std::fs::write(&ext, format!("[v3]\nsubjectAltName={san}\n")).unwrap();
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            &format!("/CN={name}"),
        ]);
        run_openssl(&[
            "ca",
            "-batch",
            "-config",
            config.to_str().unwrap(),
            "-cert",
            self.ca.to_str().unwrap(),
            "-keyfile",
            self.ca_key.to_str().unwrap(),
            "-in",
            csr.to_str().unwrap(),
            "-extfile",
            ext.to_str().unwrap(),
            "-extensions",
            "v3",
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200102000000Z",
            "-notext",
            "-out",
            cert.to_str().unwrap(),
        ]);
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600));
        }
        (cert, key)
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct TlsServer {
    child: Child,
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn listen_port(ip: IpAddr) -> TcpListener {
    TcpListener::bind(SocketAddr::new(ip, 0)).unwrap()
}

fn spawn_server_on(listener: TcpListener, cert: &Path, key: &Path, ca: &Path) -> (TlsServer, u16) {
    let ip = listener.local_addr().unwrap().ip();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let accept = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    let child = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &accept,
            "-cert",
            cert.to_str().unwrap(),
            "-key",
            key.to_str().unwrap(),
            "-CAfile",
            ca.to_str().unwrap(),
            "-Verify",
            "1",
            "-quiet",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl s_server must start");
    let server = TlsServer { child };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(SocketAddr::new(ip, port)).is_ok() {
            return (server, port);
        }
        if Instant::now() >= deadline {
            panic!("openssl s_server did not listen on {accept}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn connect_ok(ctx: &TlsContext, ip: IpAddr, port: u16, host: &str) {
    let tcp = TcpStream::connect(SocketAddr::new(ip, port)).unwrap();
    let tls = ctx
        .connect(tcp, host)
        .unwrap_or_else(|e| panic!("TLS to {host} should succeed: {e:#}"));
    drop(tls);
}

fn connect_err(ctx: &TlsContext, ip: IpAddr, port: u16, host: &str) -> String {
    let tcp = TcpStream::connect(SocketAddr::new(ip, port)).unwrap();
    match ctx.connect(tcp, host) {
        Ok(_) => panic!("TLS to {host} must be rejected"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn l4_03_malformed_ip_literal_zones_fail_closed_before_handshake() {
    let listener = listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let port = listener.local_addr().unwrap().port();
    let f = Fixtures::new("badzone");
    let ctx = f.context();
    for bad in [
        "10.0.0.5%eth0",
        "::ffff:10.0.0.5%eth0",
        "fe80::1%",
        "[fe80::1",
        "fe80::1]",
        "fe80::1%bad!zone",
        "fe80::1%eth0%extra",
    ] {
        let err = connect_err(&ctx, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port, bad);
        assert!(
            err.contains("invalid bridge TLS hostname"),
            "hostname {bad:?} must fail closed before handshake: {err}"
        );
    }
}

#[test]
fn missing_material_is_refused_without_touching_a_socket() {
    let dir = std::env::temp_dir();
    let missing = dir.join(format!("warden-tls-missing-{}", std::process::id()));
    let err = TlsContext::new(&missing, &missing, &missing).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("CA certificate"),
        "missing-material error must name the CA certificate"
    );
}

#[test]
fn generated_client_material_loads_and_a_wrong_key_is_refused() {
    let f = Fixtures::new("keymatch");
    let _ = f.context();
    let wrong = f.dir.join("wrong.key");
    run_openssl(&["genrsa", "-out", wrong.to_str().unwrap(), "2048"]);
    assert!(TlsContext::new(&f.ca, &f.client_cert, &wrong).is_err());
}

#[test]
fn trusted_ca_and_matching_dns_san_are_accepted() {
    let mut f = Fixtures::new("dns-ok");
    let (cert, key) = f.sign_server("dns-ok", "DNS:warden.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    connect_ok(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "warden.test",
    );
    drop(server);
}

#[test]
fn trusted_ca_with_wrong_dns_san_is_rejected() {
    let mut f = Fixtures::new("dns-wrong");
    let (cert, key) = f.sign_server("dns-wrong", "DNS:warden.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "attacker.test",
    );
    assert!(
        err.contains("handshake") || err.contains("verification"),
        "{err}"
    );
    drop(server);
}

#[test]
fn untrusted_ca_is_rejected() {
    let f = Fixtures::new("untrusted");
    let (cert, key) = f.sign_server_with_untrusted_ca("untrusted", "DNS:warden.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "warden.test",
    );
    assert!(
        err.contains("certificate") || err.contains("verification") || err.contains("handshake"),
        "{err}"
    );
    drop(server);
}

#[test]
fn expired_certificate_is_rejected() {
    let f = Fixtures::new("expired");
    let (cert, key) = f.sign_expired_server("expired", "DNS:warden.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "warden.test",
    );
    assert!(
        err.contains("certificate") || err.contains("verification") || err.contains("handshake"),
        "{err}"
    );
    drop(server);
}

#[test]
fn ipv4_ip_san_is_accepted() {
    let mut f = Fixtures::new("ipv4-ok");
    let (cert, key) = f.sign_server("ipv4-ok", "IP:127.0.0.1");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    connect_ok(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "127.0.0.1",
    );
    drop(server);
}

#[test]
fn ipv6_ip_san_is_accepted() {
    let mut f = Fixtures::new("ipv6-ok");
    let (cert, key) = f.sign_server("ipv6-ok", "IP:::1");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    connect_ok(
        &f.context(),
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        port,
        "::1",
    );
    drop(server);
}

#[test]
fn mismatched_ip_san_is_rejected() {
    let mut f = Fixtures::new("ip-mismatch");
    let (cert, key) = f.sign_server("ip-mismatch", "IP:127.0.0.2");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "127.0.0.1",
    );
    assert!(
        err.contains("handshake") || err.contains("verification"),
        "{err}"
    );
    drop(server);
}

#[test]
fn dns_only_san_does_not_authenticate_an_ip_literal() {
    let mut f = Fixtures::new("ip-no-san");
    let (cert, key) = f.sign_server("ip-no-san", "DNS:warden.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "127.0.0.1",
    );
    assert!(
        err.contains("handshake") || err.contains("verification"),
        "{err}"
    );
    drop(server);
}

#[test]
fn failed_handshake_never_returns_a_stream_or_downgrades_to_http() {
    let mut f = Fixtures::new("downgrade");
    let (cert, key) = f.sign_server("downgrade", "DNS:warden.test");
    let listener = listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let port = listener.local_addr().unwrap().port();
    let recorder = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        buf[..n].to_vec()
    });
    let err = connect_err(
        &f.context(),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
        "warden.test",
    );
    assert!(err.contains("handshake"), "{err}");
    let bytes = recorder.join().unwrap();
    assert!(!bytes.is_empty(), "a TLS ClientHello should have been sent");
    assert!(
        !String::from_utf8_lossy(&bytes)
            .to_ascii_uppercase()
            .contains("HTTP/"),
        "a failed TLS handshake must never emit an HTTP request"
    );
    drop((cert, key));
}

#[test]
fn concurrent_connections_do_not_leak_verification_settings() {
    let mut f = Fixtures::new("concurrent");
    let (a_cert, a_key) = f.sign_server("host-a", "DNS:a.test");
    let (b_cert, b_key) = f.sign_server("host-b", "DNS:b.test");
    let (server_a, port_a) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &a_cert,
        &a_key,
        &f.ca,
    );
    let (server_b, port_b) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &b_cert,
        &b_key,
        &f.ca,
    );
    let ctx = Arc::new(f.context());
    let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    let check = |port: u16, host: &'static str, should_pass: bool| {
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            let result = (|| -> anyhow::Result<()> {
                let tcp = TcpStream::connect(SocketAddr::new(ip, port))?;
                let tls = ctx.connect(tcp, host)?;
                drop(tls);
                Ok(())
            })();
            result.is_ok() == should_pass
        })
    };
    let handles = vec![
        check(port_a, "a.test", true),
        check(port_b, "b.test", true),
        check(port_a, "b.test", false),
        check(port_b, "a.test", false),
    ];
    for (i, handle) in handles.into_iter().enumerate() {
        assert!(
            handle.join().unwrap(),
            "concurrent case {i} leaked verification state"
        );
    }
    drop((server_a, server_b));
}

#[test]
fn bug_02_clean_tls_shutdown_returns_eof_ok_zero() {
    let mut f = Fixtures::new("eof");
    let (cert, key) = f.sign_server("eof-srv", "DNS:eof.test");
    let (server, port) = spawn_server_on(
        listen_port(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        &cert,
        &key,
        &f.ca,
    );
    let tcp = TcpStream::connect(SocketAddr::new(
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port,
    ))
    .expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = f.context().connect(tcp, "eof.test").expect("handshake");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: eof.test\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    // `read_to_end` fails if clean TLS close_notify returns Err(UnexpectedEof) instead of Ok(0).
    tls.read_to_end(&mut out)
        .expect("clean TLS close_notify must return Ok(0) EOF");
    let mut one = [0u8; 8];
    assert_eq!(
        tls.read(&mut one)
            .expect("subsequent read at EOF must be Ok(0)"),
        0
    );
    drop(server);
}

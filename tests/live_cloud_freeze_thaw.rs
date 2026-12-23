//! Live cross-process Phase 1 freezer round-trip against the real WardenCloud:
//!
//! Spawns the real compiled `WardenCloud` binary (`bin/warden-cloud`) with TLS +
//! mTLS, enrolls a node, connects `warden::cloud_sync` over mTLS + SSE
//! (`/api/v1/agent/stream`), then issues real signed `freeze_cgroup` and
//! `thaw_cgroup` commands through the WardenCloud REST API. The agent verifies
//! each Ed25519 signature/TTL/replay envelope, executes the shipped product
//! freezer (`remote_control::set_cgroup_freeze`) against a real disposable
//! cgroup v2 leaf, ACKs back to WardenCloud, and the test asserts:
//!
//!   * `freeze_cgroup` makes `cgroup.freeze=1` and actually stops the workload;
//!   * WardenCloud records the ACK with the read-back summary;
//!   * `thaw_cgroup` restores `cgroup.freeze=0` and the workload resumes;
//!   * a signed command that the product refuses (a reserved target such as
//!     `init.scope`) is ACKed as FAILED and leaves kernel state untouched.
//!
//! This is the cloud command round-trip boundary, not a replacement for
//! `tests/freeze_thaw_privileged.rs` (which exercises the kernel freezer on
//! every guest kernel). Run ONLY as root inside a disposable privileged VM.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use warden::cloud_sync::{self, CommandAck, ControlPlaneUpdate, RemoteAction};
use warden::config::{Bridge, CloudControl};
use warden::remote_control::set_cgroup_freeze;

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ChildGuard {
    child: Child,
    cg: PathBuf,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        // A frozen task cannot be reaped until it thaws; always thaw first.
        let _ = set_cgroup_freeze(&leaf_name(&self.cg), false, None);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct CgroupGuard(PathBuf);
impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = set_cgroup_freeze(&leaf_name(&self.0), false, None);
        for pid in fs::read_to_string(self.0.join("cgroup.procs"))
            .unwrap_or_default()
            .split_whitespace()
        {
            let _ = fs::write("/sys/fs/cgroup/cgroup.procs", pid);
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn leaf_name(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

fn free_loopback_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn counter(path: &Path) -> u64 {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .rev()
        .find_map(|l| l.trim().parse().ok())
        .unwrap_or(0)
}

fn wait_cloud_status(
    curl_json: &dyn Fn(&str, &str, Option<&str>) -> String,
    node_id: &str,
    action: &str,
    want_status: &str,
    want_summary_substr: &str,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let cmds_v: serde_json::Value = serde_json::from_str(&curl_json(
            "GET",
            &format!("/api/v1/nodes/{node_id}/commands"),
            None,
        ))
        .unwrap();
        if let Some(cmd) = cmds_v["commands"].as_array().and_then(|arr| {
            arr.iter().find(|c| {
                c["action"].as_str() == Some(action)
                    && c["status"].as_str() == Some(want_status)
                    && c["result_summary"]
                        .as_str()
                        .is_some_and(|s| s.contains(want_summary_substr))
            })
        }) {
            return cmd.clone();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for WardenCloud command {action} status={want_status} summary containing {want_summary_substr:?}; cmds={cmds_v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "live cross-process freezer test against warden-cloud (WARDEN_CLOUD_BIN or /usr/local/bin/warden-cloud); root + cgroup v2 required"]
fn live_freeze_cgroup_and_thaw_cgroup_command_round_trip() {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .is_test(true)
        .try_init();

    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "the live freezer round-trip modifies a real cgroup v2 leaf and requires root"
    );
    assert!(
        Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        "cgroup v2 unified hierarchy is required for the live freezer round-trip"
    );

    let wc_bin_env = std::env::var("WARDEN_CLOUD_BIN")
        .unwrap_or_else(|_| "/usr/local/bin/warden-cloud".to_string());
    let wc_bin = std::path::Path::new(&wc_bin_env);
    assert!(
        wc_bin.exists(),
        "WardenCloud binary not found at {}",
        wc_bin.display()
    );

    let dir = std::env::temp_dir().join(format!("warden_live_freeze_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state_dir = dir.join("agent_state");
    let cloud_data_dir = dir.join("cloud_data");
    for d in [&state_dir, &cloud_data_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Generate a throwaway CA and a CA-signed leaf server certificate for
    // 127.0.0.1 / localhost. rustls correctly refuses a certificate with
    // basicConstraints=CA:TRUE as an end-entity server certificate.
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("server.key");
    let srv_crt = dir.join("server.crt");
    let srv_csr = dir.join("server.csr");
    let ca_serial = dir.join("ca.srl");
    let ca_cnf = dir.join("ca.cnf");
    let srv_cnf = dir.join("server.cnf");
    let ext_cnf = dir.join("server.ext");
    std::fs::write(
        &ca_cnf,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Warden Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    std::fs::write(
        &srv_cnf,
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n",
    )
    .unwrap();
    std::fs::write(
        &ext_cnf,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    assert!(Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"])
        .arg("-keyout")
        .arg(&ca_key)
        .arg("-out")
        .arg(&ca_crt)
        .arg("-config")
        .arg(&ca_cnf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args(["req", "-new", "-newkey", "rsa:2048", "-nodes"])
        .arg("-keyout")
        .arg(&srv_key)
        .arg("-out")
        .arg(&srv_csr)
        .arg("-config")
        .arg(&srv_cnf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&srv_csr)
        .arg("-CA")
        .arg(&ca_crt)
        .arg("-CAkey")
        .arg(&ca_key)
        .arg("-CAcreateserial")
        .arg("-CAserial")
        .arg(&ca_serial)
        .args(["-days", "2"])
        .arg("-out")
        .arg(&srv_crt)
        .arg("-extfile")
        .arg(&ext_cnf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());
    for (path, mode) in [
        (&ca_key, 0o600),
        (&srv_key, 0o600),
        (&ca_crt, 0o644),
        (&srv_crt, 0o644),
    ] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    let port = free_loopback_port();
    let admin_token = "wca_live_freeze_thaw_admin_token_987654";
    let child = Command::new(wc_bin)
        .env("WC_LISTEN_ADDR", format!("127.0.0.1:{port}"))
        .env("WC_DATA_DIR", &cloud_data_dir)
        .env("WC_ADMIN_TOKEN", admin_token)
        .env("WC_TLS_CERT_FILE", &srv_crt)
        .env("WC_TLS_KEY_FILE", &srv_key)
        .env("WC_REQUIRE_MTLS", "true")
        .env("WC_WATCHDOG_SECS", "5")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start bin/warden-cloud");
    let _guard = KillOnDrop(child);

    let base_url = format!("https://127.0.0.1:{port}");
    let curl_json = |method: &str, path: &str, body: Option<&str>| -> String {
        let mut cmd = Command::new("curl");
        cmd.args(["-fsS", "--cacert"])
            .arg(&ca_crt)
            .args(["-X", method])
            .args(["-H", &format!("Authorization: Bearer {admin_token}")])
            .args(["-H", "Content-Type: application/json"]);
        if let Some(b) = body {
            cmd.args(["-d", b]);
        }
        cmd.arg(format!("{base_url}{path}"));
        let out = cmd.output().expect("run curl");
        assert!(
            out.status.success(),
            "curl {method} {path} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // Wait for WardenCloud readiness.
    let start_wait = Instant::now();
    loop {
        let chk = Command::new("curl")
            .args(["-fsS", "--cacert"])
            .arg(&ca_crt)
            .arg(format!("{base_url}/healthz"))
            .output();
        if matches!(chk, Ok(ref o) if o.status.success()) {
            break;
        }
        assert!(
            start_wait.elapsed() < Duration::from_secs(10),
            "WardenCloud did not become healthy within 10s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 1. Provision site, cluster, and enroll the real agent via WardenCloud REST API.
    let site_v: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/sites",
        Some(r#"{"name":"dc-freeze","region":"eu-central-1"}"#),
    ))
    .unwrap();
    let site_id = site_v["id"].as_str().unwrap();

    let cluster_body =
        format!(r#"{{"site_id":"{site_id}","name":"prod-freeze","environment":"production"}}"#);
    let cluster_v: serde_json::Value =
        serde_json::from_str(&curl_json("POST", "/api/v1/clusters", Some(&cluster_body))).unwrap();
    let cluster_id = cluster_v["id"].as_str().unwrap();

    let tok_body = format!(r#"{{"site_id":"{site_id}","cluster_id":"{cluster_id}","max_uses":2}}"#);
    let tok_v: serde_json::Value =
        serde_json::from_str(&curl_json("POST", "/api/v1/enroll/tokens", Some(&tok_body))).unwrap();
    let enroll_token = tok_v["token"].as_str().unwrap();

    let enroll_req = serde_json::json!({
        "enrollment_token": enroll_token,
        "hostname": "live-freeze-01",
        "kernel_version": "6.12.0-live",
        "agent_version": env!("CARGO_PKG_VERSION"),
        "hb_interval_secs": 15,
    })
    .to_string();
    let enroll_res: serde_json::Value =
        serde_json::from_str(&curl_json("POST", "/api/v1/enroll", Some(&enroll_req))).unwrap();

    let node_id = enroll_res["node"]["id"].as_str().unwrap().to_string();
    let api_key = enroll_res["api_key"].as_str().unwrap().to_string();
    let client_cert = dir.join("agent.crt");
    let client_key = dir.join("agent.key");
    std::fs::write(
        &client_cert,
        enroll_res["client_cert_pem"].as_str().unwrap(),
    )
    .unwrap();
    std::fs::write(&client_key, enroll_res["client_key_pem"].as_str().unwrap()).unwrap();
    std::fs::set_permissions(&client_cert, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&client_key, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Spawn cloud_sync over mTLS + SSE against the live WardenCloud.
    let bridge: Bridge = toml::from_str(&format!(
        r#"
url = "{base_url}/api/v1/ingest/findings"
api_key = "{api_key}"
host = "live-freeze-01"
spool_path = "{spool}"
tls_ca_file = "{ca}"
tls_cert_file = "{cert}"
tls_key_file = "{key}"
tls_sni = "localhost"
"#,
        spool = state_dir.join("bridge_spool.jsonl").display(),
        ca = ca_crt.display(),
        cert = client_cert.display(),
        key = client_key.display(),
    ))
    .unwrap();

    let cfg = CloudControl {
        enabled: true,
        poll_interval_secs: 60, // Large poll interval proves SSE wakes commands immediately.
        node_id: Some(node_id.clone()),
        tenant_id: Some("default".into()),
        replay_state_path: Some(state_dir.join("replay_ledger.txt")),
        apply_signed_bundles: false,
        apply_signed_shuns: false,
        require_sig_v2: false, // A2 explicit legacy compatibility mode for v1-only local WardenCloud
        allow_remote_commands: true,
        pinned_public_key_hex: None, // Exercises live TLS TOFU key fetch + pin.
        stream_enabled: true,
        posture_enabled: false,
        ..Default::default()
    };

    let mut handle =
        cloud_sync::spawn(&cfg, &bridge).expect("spawn cloud_control against live WardenCloud");

    let w_stream = Instant::now();
    loop {
        let n_v: serde_json::Value =
            serde_json::from_str(&curl_json("GET", &format!("/api/v1/nodes/{node_id}"), None))
                .unwrap();
        if n_v["stream_connected"].as_bool() == Some(true) {
            break;
        }
        assert!(
            w_stream.elapsed() < Duration::from_secs(5),
            "WardenCloud did not report stream_connected=true: {n_v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 3. Create a real disposable cgroup v2 leaf and a workload that writes a counter.
    let cg = PathBuf::from(format!(
        "/sys/fs/cgroup/warden_cloud_frz_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir(&cg);
    fs::create_dir(&cg).expect("create disposable cgroup2 leaf");
    let _cg_guard = CgroupGuard(cg.clone());
    let cg_rel = leaf_name(&cg);

    let counter_file = dir.join("workload.count");
    // Open the file once and let the workload append to its stdout: every
    // counter sample is then monotonic with no truncate-vs-read race.
    let counter_out = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&counter_file)
        .expect("open workload counter file");
    let workload = ChildGuard {
        child: Command::new("sh")
            .arg("-c")
            .arg("i=0; while :; do i=$((i+1)); echo $i; done")
            .stdin(Stdio::null())
            .stdout(Stdio::from(counter_out))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cgroup workload"),
        cg: cg.clone(),
    };
    fs::write(cg.join("cgroup.procs"), workload.child.id().to_string())
        .expect("move workload into the disposable cgroup");

    let progress_deadline = Instant::now() + Duration::from_secs(5);
    while counter(&counter_file) < 100 {
        assert!(
            progress_deadline > Instant::now(),
            "workload never advanced before the freeze; the progress check itself is invalid"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // 4. Issue a real signed `freeze_cgroup` command via WardenCloud's REST API.
    let freeze_body = serde_json::json!({
        "action": "freeze_cgroup",
        "payload": { "cgroup": cg_rel },
        "ttl_secs": 300,
    })
    .to_string();
    let issued_freeze: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        &format!("/api/v1/nodes/{node_id}/commands"),
        Some(&freeze_body),
    ))
    .unwrap();
    let freeze_id = issued_freeze["id"].as_str().unwrap().to_string();

    let deadline = Instant::now() + Duration::from_secs(8);
    let ack = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out receiving the live signed freeze_cgroup command from WardenCloud"
        );
        let ControlPlaneUpdate::Command(cmd) = handle
            .updates_rx
            .recv_timeout(left)
            .expect("freeze command")
        else {
            continue;
        };
        assert_eq!(cmd.id, freeze_id, "unexpected command ID for freeze_cgroup");
        match &cmd.action {
            RemoteAction::FreezeCgroup { cgroup } => {
                assert_eq!(cgroup, &cg_rel);
                let msg = set_cgroup_freeze(cgroup, true, None)
                    .expect("execute shipped set_cgroup_freeze(true)");
                assert!(
                    msg.contains("cgroup.freeze=1"),
                    "freeze readback did not confirm the kernel state: {msg}"
                );
                break CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary: msg,
                };
            }
            other => panic!("unexpected live action {other:?} (expected FreezeCgroup)"),
        }
    };
    handle.ack_tx.send(ack).unwrap();

    assert_eq!(
        fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim(),
        "1",
        "kernel cgroup.freeze is not 1 after the signed freeze command"
    );
    std::thread::sleep(Duration::from_millis(200));
    let at_freeze = counter(&counter_file);
    std::thread::sleep(Duration::from_millis(600));
    let while_frozen = counter(&counter_file);
    assert_eq!(
        at_freeze, while_frozen,
        "a frozen workload kept writing ({at_freeze} -> {while_frozen}); the freeze did not take effect"
    );
    let acked_freeze = wait_cloud_status(
        &curl_json,
        &node_id,
        "freeze_cgroup",
        "ACKED",
        "cgroup.freeze=1",
    );
    assert_eq!(
        acked_freeze["result_summary"].as_str().unwrap_or(""),
        format!("cgroup={cg_rel} action=freeze cgroup.freeze=1"),
        "WardenCloud did not retain the agent's read-back summary"
    );

    // 5. Issue a real signed `thaw_cgroup` command via WardenCloud's REST API.
    let thaw_body = serde_json::json!({
        "action": "thaw_cgroup",
        "payload": { "cgroup": cg_rel },
        "ttl_secs": 300,
    })
    .to_string();
    let issued_thaw: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        &format!("/api/v1/nodes/{node_id}/commands"),
        Some(&thaw_body),
    ))
    .unwrap();
    let thaw_id = issued_thaw["id"].as_str().unwrap().to_string();

    let deadline = Instant::now() + Duration::from_secs(8);
    let ack = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out receiving the live signed thaw_cgroup command from WardenCloud"
        );
        let ControlPlaneUpdate::Command(cmd) =
            handle.updates_rx.recv_timeout(left).expect("thaw command")
        else {
            continue;
        };
        assert_eq!(cmd.id, thaw_id, "unexpected command ID for thaw_cgroup");
        match &cmd.action {
            RemoteAction::ThawCgroup { cgroup } => {
                assert_eq!(cgroup, &cg_rel);
                let msg = set_cgroup_freeze(cgroup, false, None)
                    .expect("execute shipped set_cgroup_freeze(false)");
                assert!(
                    msg.contains("cgroup.freeze=0"),
                    "thaw readback did not confirm the kernel state: {msg}"
                );
                break CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary: msg,
                };
            }
            other => panic!("unexpected live action {other:?} (expected ThawCgroup)"),
        }
    };
    handle.ack_tx.send(ack).unwrap();

    assert_eq!(
        fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim(),
        "0",
        "kernel cgroup.freeze is not 0 after the signed thaw command"
    );
    let after_thaw = counter(&counter_file);
    let resume_deadline = Instant::now() + Duration::from_secs(5);
    while counter(&counter_file) <= after_thaw {
        assert!(
            resume_deadline > Instant::now(),
            "workload did not resume after the signed thaw (stuck at {after_thaw})"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let acked_thaw = wait_cloud_status(
        &curl_json,
        &node_id,
        "thaw_cgroup",
        "ACKED",
        "cgroup.freeze=0",
    );
    assert_eq!(
        acked_thaw["result_summary"].as_str().unwrap_or(""),
        format!("cgroup={cg_rel} action=thaw cgroup.freeze=0")
    );

    // 6. Negative round-trip: a signed command naming a reserved target must be
    // refused by the product and surface as a FAILED ACK on WardenCloud, without
    // changing kernel state.
    let bad_body = serde_json::json!({
        "action": "freeze_cgroup",
        "payload": { "cgroup": "init.scope" },
        "ttl_secs": 300,
    })
    .to_string();
    let issued_bad: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        &format!("/api/v1/nodes/{node_id}/commands"),
        Some(&bad_body),
    ))
    .unwrap();
    let bad_id = issued_bad["id"].as_str().unwrap().to_string();

    let deadline = Instant::now() + Duration::from_secs(8);
    let bad_ack = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out receiving the live signed refusal command from WardenCloud"
        );
        let ControlPlaneUpdate::Command(cmd) = handle
            .updates_rx
            .recv_timeout(left)
            .expect("refusal command")
        else {
            continue;
        };
        assert_eq!(cmd.id, bad_id, "unexpected command ID for refusal case");
        match &cmd.action {
            RemoteAction::FreezeCgroup { cgroup } => {
                assert_eq!(cgroup, "init.scope");
                let err = set_cgroup_freeze(cgroup, true, None)
                    .expect_err("init.scope must be refused by the shipped freezer");
                assert!(
                    err.to_string().contains("refusing"),
                    "unexpected refusal message: {err}"
                );
                break CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: false,
                    summary: format!("freeze_cgroup failed: {err}"),
                };
            }
            other => panic!("unexpected live action {other:?} (expected FreezeCgroup refusal)"),
        }
    };
    handle.ack_tx.send(bad_ack).unwrap();
    let failed = wait_cloud_status(
        &curl_json,
        &node_id,
        "freeze_cgroup",
        "FAILED",
        "freeze_cgroup failed",
    );
    assert_eq!(
        failed["status"].as_str(),
        Some("FAILED"),
        "refused signed command was not recorded as FAILED"
    );
    assert_eq!(
        fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim(),
        "0",
        "refused signed command changed kernel freezer state"
    );

    drop(workload);
    handle.shutdown();
    drop(_cg_guard);
    drop(_guard);
    let _ = std::fs::remove_dir_all(&dir);
}

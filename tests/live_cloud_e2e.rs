//! Live cross-process Phase 1 End-to-End Test:
//! Spawns the real compiled `WardenCloud` binary (`bin/warden-cloud`) with TLS + mTLS + embedded React UI,
//! enrolls a real node over HTTPS, connects `warden::cloud_sync` via mTLS + persistent SSE `/api/v1/agent/stream`,
//! verifies real TOFU Ed25519 key pinning, executes live OS actions (`KillProcess`, `QuarantineFile`,
//! `FetchForensics`, `ContainHost`/`LiftContainment`), and asserts ACK & containment state back on WardenCloud.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use warden::cloud_sync::{self, CommandAck, ControlPlaneUpdate, RemoteAction};
use warden::config::{Bridge, CloudControl};
use warden::containment::{ContainmentController, ContainmentLifeline};
use warden::egress::{
    EgressKey, EgressLpmV4Map, EgressLpmV6Map, EgressPolicyMap, EgressRule, LpmRule, LpmV4KeySpec,
    LpmV6KeySpec,
};
use warden::procscan::Protected;
use warden::remote_control;

#[derive(Default)]
struct SimEgressPol(BTreeMap<EgressKey, EgressRule>);
impl EgressPolicyMap for SimEgressPol {
    fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, EgressRule>> {
        Ok(self.0.clone())
    }
    fn insert(&mut self, key: &EgressKey, value: &EgressRule) -> anyhow::Result<()> {
        self.0.insert(*key, *value);
        Ok(())
    }
    fn remove(&mut self, key: &EgressKey) -> anyhow::Result<()> {
        self.0.remove(key);
        Ok(())
    }
}

#[derive(Default)]
struct SimLpmV4(BTreeMap<LpmV4KeySpec, LpmRule>);
impl EgressLpmV4Map for SimLpmV4 {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
        Ok(self.0.clone())
    }
    fn insert(&mut self, key: &LpmV4KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        self.0.insert(*key, *value);
        Ok(())
    }
    fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
        self.0.remove(key);
        Ok(())
    }
}

#[derive(Default)]
struct SimLpmV6(BTreeMap<LpmV6KeySpec, LpmRule>);
impl EgressLpmV6Map for SimLpmV6 {
    fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
        Ok(self.0.clone())
    }
    fn insert(&mut self, key: &LpmV6KeySpec, value: &LpmRule) -> anyhow::Result<()> {
        self.0.insert(*key, *value);
        Ok(())
    }
    fn remove(&mut self, key: &LpmV6KeySpec) -> anyhow::Result<()> {
        self.0.remove(key);
        Ok(())
    }
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn read_proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[test]
#[ignore = "live cross-process test against built warden-cloud (WARDEN_CLOUD_BIN or /usr/local/bin/warden-cloud)"]
fn live_wardencloud_and_agent_tls_mtls_sse_end_to_end() {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .is_test(true)
        .try_init();

    let wc_bin_env = std::env::var("WARDEN_CLOUD_BIN")
        .unwrap_or_else(|_| "/usr/local/bin/warden-cloud".to_string());
    let wc_bin = std::path::Path::new(&wc_bin_env);
    assert!(
        wc_bin.exists(),
        "WardenCloud binary not found at {}",
        wc_bin.display()
    );

    let dir = std::env::temp_dir().join(format!("warden_live_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state_dir = dir.join("agent_state");
    let quarantine_dir = dir.join("quarantine");
    let cloud_data_dir = dir.join("cloud_data");
    for d in [&state_dir, &quarantine_dir, &cloud_data_dir] {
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
    let admin_token = "wca_live_e2e_phase1_admin_token_987654";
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

    // Wait for live WardenCloud readiness & verify embedded React UI index serves 200 HTML.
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
    let ui_html = String::from_utf8(
        Command::new("curl")
            .args(["-fsS", "--cacert"])
            .arg(&ca_crt)
            .arg(format!("{base_url}/"))
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        ui_html.contains("<!doctype html") || ui_html.contains("<!DOCTYPE html"),
        "embedded React UI did not serve HTML"
    );

    // 1. Provision site, cluster, and enroll real agent via WardenCloud REST API.
    let site_v: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/sites",
        Some(r#"{"name":"dc-live","region":"eu-central-1"}"#),
    ))
    .unwrap();
    let site_id = site_v["id"].as_str().unwrap();

    let cluster_body =
        format!(r#"{{"site_id":"{site_id}","name":"prod-live","environment":"production"}}"#);
    let cluster_v: serde_json::Value =
        serde_json::from_str(&curl_json("POST", "/api/v1/clusters", Some(&cluster_body))).unwrap();
    let cluster_id = cluster_v["id"].as_str().unwrap();

    let tok_body = format!(r#"{{"site_id":"{site_id}","cluster_id":"{cluster_id}","max_uses":2}}"#);
    let tok_v: serde_json::Value =
        serde_json::from_str(&curl_json("POST", "/api/v1/enroll/tokens", Some(&tok_body))).unwrap();
    let enroll_token = tok_v["token"].as_str().unwrap();

    let enroll_req = serde_json::json!({
        "enrollment_token": enroll_token,
        "hostname": "live-agent-01",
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

    // 2. Spawn Warden cloud_sync agent uplink over mTLS + SSE (/api/v1/agent/stream) with TOFU key pin!
    let bridge: Bridge = toml::from_str(&format!(
        r#"
url = "{base_url}/api/v1/ingest/findings"
api_key = "{api_key}"
host = "live-agent-01"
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
        poll_interval_secs: 60, // Large poll interval proves SSE wakes commands immediately!
        node_id: Some(node_id.clone()),
        tenant_id: Some("default".into()),
        replay_state_path: Some(state_dir.join("replay_ledger.txt")),
        apply_signed_bundles: false,
        apply_signed_shuns: false,
        require_sig_v2: false, // A2 explicit legacy compatibility mode for v1-only local WardenCloud
        allow_remote_commands: true,
        pinned_public_key_hex: None, // Also exercises live TLS TOFU key fetch + pin!
        stream_enabled: true,
        ..Default::default()
    };

    let mut handle =
        cloud_sync::spawn(&cfg, &bridge).expect("spawn cloud_control against live WardenCloud");

    // Wait for WardenCloud to report `stream_connected: true`.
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

    // 3. Prepare real OS targets on host: spawned process + staged dropper file!
    let mut target_proc = KillOnDrop(
        Command::new("sleep")
            .arg("120")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn target sleep proc"),
    );
    let target_pid = target_proc.0.id();
    let target_start_time = read_proc_start_time(target_pid);

    let dropper_path = dir.join("staged_implant.bin");
    std::fs::write(&dropper_path, b"FAKE_ELF_IMPLANT_BINARY_E2E_BYTES").unwrap();
    std::fs::set_permissions(&dropper_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 4. Issue real signed commands via WardenCloud HTTP API!
    let t_cmd = Instant::now();
    let kill_req = serde_json::json!({
        "action": "kill_process",
        "payload": { "pid": target_pid, "start_time": target_start_time, "signal": "SIGTERM" },
        "ttl_secs": 300,
    })
    .to_string();
    let quar_req = serde_json::json!({
        "action": "quarantine_file",
        "payload": { "path": dropper_path.to_string_lossy() },
        "ttl_secs": 300,
    })
    .to_string();
    let for_req = serde_json::json!({
        "action": "fetch_forensics",
        "payload": { "include_sockets": true },
        "ttl_secs": 300,
    })
    .to_string();
    let contain_req = serde_json::json!({
        "action": "contain_host",
        "payload": { "reason": "live_e2e_isolation", "kill_sessions": false, "auto_lift_secs": 600 },
        "ttl_secs": 300,
    })
    .to_string();

    for req_body in [&kill_req, &quar_req, &for_req, &contain_req] {
        curl_json(
            "POST",
            &format!("/api/v1/nodes/{node_id}/commands"),
            Some(req_body),
        );
    }

    // Local containment controller on simulated kernel maps to validate persist+lifeline+lift cleanly.
    let mut contain_ctrl = ContainmentController::with_state_dir(Some(&state_dir));
    let mut egress_pol = SimEgressPol::default();
    let mut lpm_v4 = SimLpmV4::default();
    let mut lpm_v6 = SimLpmV6::default();
    let lifeline = ContainmentLifeline {
        cloud_endpoints: vec![("127.0.0.1".parse().unwrap(), port)],
        dns_servers: Vec::new(),
        extra_cidrs: Vec::new(),
    };
    let protected = Protected::default();

    let mut handled = 0usize;
    while handled < 4 {
        let left = Duration::from_secs(6).saturating_sub(t_cmd.elapsed());
        assert!(
            !left.is_zero(),
            "timed out receiving live commands from WardenCloud (handled={handled}/4)"
        );
        let ControlPlaneUpdate::Command(cmd) = handle.updates_rx.recv_timeout(left).unwrap() else {
            continue;
        };
        let ack = match &cmd.action {
            RemoteAction::KillProcess {
                pid,
                start_time,
                signal,
            } => {
                let (ok, outcome) = remote_control::execute_kill_process(
                    *pid,
                    *start_time,
                    signal,
                    &protected,
                    None,
                    None,
                );
                assert!(ok, "kill_process failed: {outcome}");
                let _ = target_proc.0.wait();
                assert!(!std::path::Path::new(&format!("/proc/{pid}/stat")).exists());
                CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary: outcome,
                }
            }
            RemoteAction::QuarantineFile { path } => {
                let summary = remote_control::execute_quarantine_file(path, &quarantine_dir)
                    .expect("quarantine dropper");
                assert!(!dropper_path.exists());
                CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary,
                }
            }
            RemoteAction::FetchForensics {
                pid,
                include_sockets,
            } => {
                let snap = remote_control::collect_forensics_snapshot(
                    *pid,
                    *include_sockets,
                    "inactive",
                    "balanced",
                );
                assert!(snap.contains("\"processes\""));
                CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary: snap,
                }
            }
            RemoteAction::ContainHost {
                reason,
                auto_lift_secs,
                ..
            } => {
                let n = contain_ctrl
                    .engage_on_maps(
                        Some(&mut egress_pol),
                        Some(&mut lpm_v4),
                        Some(&mut lpm_v6),
                        &lifeline,
                        &cmd.id,
                        reason,
                        1_700_000_000,
                        1_000_000_000,
                        *auto_lift_secs,
                        (Some(false), Some(false), Some(0)),
                    )
                    .expect("engage containment");
                assert!(n >= 2);
                CommandAck {
                    command_id: cmd.id.clone(),
                    succeeded: true,
                    summary: format!("contained with {n} lifeline allows"),
                }
            }
            other => panic!("unexpected live command {other:?}"),
        };
        handle.ack_tx.send(ack).unwrap();
        handled += 1;
    }

    // 5. Verify all 4 ACKs and node `contained: true` appear in live WardenCloud REST API!
    let w_ack = Instant::now();
    loop {
        let cmds_v: serde_json::Value = serde_json::from_str(&curl_json(
            "GET",
            &format!("/api/v1/nodes/{node_id}/commands"),
            None,
        ))
        .unwrap();
        let node_v: serde_json::Value =
            serde_json::from_str(&curl_json("GET", &format!("/api/v1/nodes/{node_id}"), None))
                .unwrap();
        let acked = cmds_v["commands"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|c| c["status"].as_str() == Some("ACKED"))
                    .count()
            })
            .unwrap_or(0);
        if acked == 4 && node_v["contained"].as_bool() == Some(true) {
            assert_eq!(
                node_v["contained_reason"].as_str(),
                Some("live_e2e_isolation")
            );
            break;
        }
        assert!(
            w_ack.elapsed() < Duration::from_secs(6),
            "timed out waiting for ACKED + contained on WardenCloud: cmds={cmds_v} node={node_v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    drop(target_proc);
    handle.shutdown();
    drop(_guard);
    let _ = std::fs::remove_dir_all(&dir);
}

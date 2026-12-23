//! Live cross-process Phase 2 End-to-End Test:
//! Spawns the real compiled `WardenCloud` binary (`bin/warden-cloud`) with TLS + mTLS + embedded React UI,
//! enrolls a real node, connects `warden::cloud_sync` over mTLS + SSE (`/api/v1/agent/stream`),
//! runs zero-subprocess `inventory::collect_from_roots` + `DeltaInventoryEngine` + `CisAuditEngine`
//! against a simulated Debian 12 rootfs + `/proc` socket table, pushes full + delta posture payloads
//! over `handle.posture_tx`, verifies runtime CVE prioritization (`NETWORK_EXPOSED` + CISA KEV),
//! CIS config drift alerts, `resync_required` hash-mismatch recovery, CVE waiver API, and live
//! SSE `scan_posture` remote command delivery + ACK.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use warden::binary_provenance::PackageIndex;
use warden::cis_audit::{AgentRuntimeContext, CisAuditEngine, CisStatus};
use warden::cloud_sync::{
    self, CommandAck, ControlPlaneUpdate, PostureUploadPayload, RemoteAction,
};
use warden::config::{Bridge, CloudControl, Mode};
use warden::inventory::{collect_from_roots, DeltaInventoryEngine, InventoryTransmission};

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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn to_cloud_payload(
    node_id: &str,
    hostname: &str,
    snap: &warden::inventory::InventorySnapshot,
    tx: InventoryTransmission,
    cis: warden::cis_audit::CisEvaluation,
) -> PostureUploadPayload {
    let (mode, hash, prev_hash, packages, removed_packages) = match tx {
        InventoryTransmission::Full { hash, packages } => {
            ("full".to_string(), hash, None, packages, Vec::new())
        }
        InventoryTransmission::Delta {
            hash,
            prev_hash,
            packages,
            removed_packages,
        } => (
            "delta".to_string(),
            hash,
            Some(prev_hash),
            packages,
            removed_packages,
        ),
        InventoryTransmission::Unchanged { hash } => {
            ("unchanged".to_string(), hash, None, Vec::new(), Vec::new())
        }
    };
    PostureUploadPayload {
        node_id: node_id.to_string(),
        hostname: hostname.to_string(),
        collected_at_unix: now_unix(),
        os: snap.os.clone(),
        inventory_mode: mode,
        inventory_hash: hash,
        prev_hash,
        packages,
        removed_packages,
        cis_score: cis.score,
        cis_checks: cis.checks,
        cis_drifts: cis.drifts,
        os_hardening: None,
    }
}

#[test]
#[ignore = "live cross-process Phase 2 test against warden-cloud (WARDEN_CLOUD_BIN or /usr/local/bin/warden-cloud)"]
fn live_phase2_posture_cve_drift_and_scan_cmd_end_to_end() {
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

    let dir = std::env::temp_dir().join(format!("warden_phase2_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state_dir = dir.join("agent_state");
    let cloud_data_dir = dir.join("cloud_data");
    let rootfs = dir.join("sim_rootfs");
    let procfs = dir.join("sim_proc");
    for d in [&state_dir, &cloud_data_dir, &rootfs, &procfs] {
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
    let admin_token = "wca_phase2_live_e2e_admin_token_123456";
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

    // Wait for readiness.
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

    // 1. Provision site, cluster & enroll agent.
    let site_v: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/sites",
        Some(r#"{"name":"dc-p2","region":"eu-west-1"}"#),
    ))
    .unwrap();
    let site_id = site_v["id"].as_str().unwrap();

    let cluster_v: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/clusters",
        Some(&format!(
            r#"{{"site_id":"{site_id}","name":"prod-p2","environment":"production"}}"#
        )),
    ))
    .unwrap();
    let cluster_id = cluster_v["id"].as_str().unwrap();

    let tok_v: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/enroll/tokens",
        Some(&format!(
            r#"{{"site_id":"{site_id}","cluster_id":"{cluster_id}","max_uses":2}}"#
        )),
    ))
    .unwrap();
    let enroll_token = tok_v["token"].as_str().unwrap();

    let enroll_res: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        "/api/v1/enroll",
        Some(
            &serde_json::json!({
                "enrollment_token": enroll_token,
                "hostname": "phase2-prod-01",
                "kernel_version": "6.12.0-warden",
                "agent_version": env!("CARGO_PKG_VERSION"),
                "hb_interval_secs": 15,
            })
            .to_string(),
        ),
    ))
    .unwrap();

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

    // 2. Connect agent cloud_sync over mTLS + SSE (/api/v1/agent/stream).
    let bridge: Bridge = toml::from_str(&format!(
        r#"
url = "{base_url}/api/v1/ingest/findings"
api_key = "{api_key}"
host = "phase2-prod-01"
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
        poll_interval_secs: 60,
        node_id: Some(node_id.clone()),
        tenant_id: Some("default".into()),
        replay_state_path: Some(state_dir.join("replay_ledger.txt")),
        apply_signed_bundles: false,
        apply_signed_shuns: false,
        require_sig_v2: false, // A2 explicit legacy compatibility mode for v1-only local WardenCloud
        allow_remote_commands: true,
        pinned_public_key_hex: None,
        stream_enabled: true,
        ..Default::default()
    };

    let mut handle = cloud_sync::spawn(&cfg, &bridge).expect("spawn cloud_sync");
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
            "WardenCloud did not connect SSE stream: {n_v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 3. Build realistic Debian 12 rootfs + /proc listening socket fixture on :22.
    std::fs::create_dir_all(rootfs.join("etc/ssh")).unwrap();
    std::fs::create_dir_all(rootfs.join("var/lib/dpkg")).unwrap();
    std::fs::create_dir_all(procfs.join("222/fd")).unwrap();
    std::fs::create_dir_all(procfs.join("net")).unwrap();
    std::fs::create_dir_all(procfs.join("sys/kernel")).unwrap();
    std::fs::write(
        rootfs.join("etc/os-release"),
        "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
    )
    .unwrap();
    std::fs::write(
        procfs.join("version"),
        "Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org)\n",
    )
    .unwrap();
    std::fs::write(
        rootfs.join("etc/ssh/sshd_config"),
        "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nMaxAuthTries 3\n",
    )
    .unwrap();
    std::fs::write(procfs.join("sys/kernel/randomize_va_space"), "2\n").unwrap();
    std::fs::write(
        rootfs.join("var/lib/dpkg/status"),
        "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:9.2p1-2+deb12u2\n\n\
         Package: curl\nStatus: install ok installed\nArchitecture: amd64\nSource: curl\nVersion: 7.88.1-10+deb12u5\n\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/usr/sbin/sshd", procfs.join("222/exe")).unwrap();
    std::fs::write(procfs.join("222/maps"), "").unwrap();
    std::os::unix::fs::symlink("socket:[778899]", procfs.join("222/fd/3")).unwrap();
    // 0.0.0.0:22 -> 00000000:0016, state 0A (LISTEN), inode 778899
    std::fs::write(
        procfs.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 778899 1 00000000 100 0 0 10 0\n",
    )
    .unwrap();

    let mut idx = PackageIndex::new();
    idx.insert_package_file("/usr/sbin/sshd", "openssh-server", None, None);
    idx.insert_package_file("/usr/bin/curl", "curl", None, None);

    let agent_ctx = AgentRuntimeContext {
        enforce_mode: Mode::Enforce,
        egress_armed: true,
        xdp_armed: true,
        state_degraded: false,
        os_hardening: warden::config::OsHardeningConfig::default(),
    };
    let mut delta = DeltaInventoryEngine::new();
    let mut cis_engine = CisAuditEngine::new();

    // First full posture push -> OpenSSH CVE-2024-6387 (NETWORK_EXPOSED :22, KEV) + dormant curl.
    let snap1 = collect_from_roots(&rootfs, &procfs, Some(&idx));
    let tx1 = delta.diff(&snap1, now_unix(), 21_600, true);
    let was_full1 = matches!(tx1, InventoryTransmission::Full { .. });
    assert!(was_full1);
    let cis1 = cis_engine.evaluate_from_roots(&rootfs, &procfs, &agent_ctx);
    assert!(cis1.drifts.is_empty());

    handle
        .posture_tx
        .send(to_cloud_payload(
            &node_id,
            "phase2-prod-01",
            &snap1,
            tx1,
            cis1,
        ))
        .unwrap();
    delta.commit(&snap1, now_unix(), was_full1);

    let w_posture = Instant::now();
    loop {
        let sum_v: serde_json::Value =
            serde_json::from_str(&curl_json("GET", "/api/v1/posture/summary", None)).unwrap();
        if sum_v["summary"]["nodes_scanned"].as_i64() == Some(1) {
            assert!(
                sum_v["summary"]["network_exposed_cves"]
                    .as_i64()
                    .unwrap_or(0)
                    >= 1,
                "expected network_exposed_cves >= 1, got {sum_v}"
            );
            assert!(
                sum_v["summary"]["kev_active_cves"].as_i64().unwrap_or(0) >= 1,
                "expected kev_active_cves >= 1, got {sum_v}"
            );
            break;
        }
        assert!(
            w_posture.elapsed() < Duration::from_secs(6),
            "posture summary did not reflect node within 6s: {sum_v}"
        );
        std::thread::sleep(Duration::from_millis(80));
    }

    let vulns_v: serde_json::Value = serde_json::from_str(&curl_json(
        "GET",
        &format!("/api/v1/posture/vulnerabilities?node_id={node_id}"),
        None,
    ))
    .unwrap();
    let ssh_vuln = vulns_v["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["cve_id"] == "CVE-2024-6387")
        .expect("CVE-2024-6387 missing");
    assert_eq!(ssh_vuln["reachability"], "NETWORK_EXPOSED");
    assert_eq!(ssh_vuln["kev"], true);
    assert_eq!(ssh_vuln["exposed_ports"], serde_json::json!([22]));

    // 4. Trigger real CIS config drift (PasswordAuthentication yes) + delta package add (`nano`).
    std::fs::write(
        rootfs.join("etc/ssh/sshd_config"),
        "PermitRootLogin no\nPasswordAuthentication yes\n",
    )
    .unwrap();
    std::fs::write(
        rootfs.join("var/lib/dpkg/status"),
        "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:9.2p1-2+deb12u2\n\n\
         Package: curl\nStatus: install ok installed\nArchitecture: amd64\nSource: curl\nVersion: 7.88.1-10+deb12u5\n\n\
         Package: nano\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.2-1\n\n",
    )
    .unwrap();

    let snap2 = collect_from_roots(&rootfs, &procfs, Some(&idx));
    let tx2 = delta.diff(&snap2, now_unix() + 5, 21_600, false);
    assert!(matches!(tx2, InventoryTransmission::Delta { .. }));
    let cis2 = cis_engine.evaluate_from_roots(&rootfs, &procfs, &agent_ctx);
    assert!(
        cis2.drifts
            .iter()
            .any(|d| d.control_id == "CIS-SSH-2" && d.new_status == CisStatus::Fail),
        "expected CIS-SSH-2 fail drift, got {:?}",
        cis2.drifts
    );

    handle
        .posture_tx
        .send(to_cloud_payload(
            &node_id,
            "phase2-prod-01",
            &snap2,
            tx2,
            cis2.clone(),
        ))
        .unwrap();
    delta.commit(&snap2, now_unix() + 5, false);

    let w_drift = Instant::now();
    loop {
        let dr_v: serde_json::Value =
            serde_json::from_str(&curl_json("GET", "/api/v1/posture/drifts", None)).unwrap();
        let arr = dr_v["drifts"].as_array().unwrap();
        if arr
            .iter()
            .any(|d| d["node_id"] == node_id && d["control_id"] == "CIS-SSH-2")
        {
            break;
        }
        assert!(
            w_drift.elapsed() < Duration::from_secs(6),
            "CIS drift event did not persist to WardenCloud: {dr_v}"
        );
        std::thread::sleep(Duration::from_millis(80));
    }

    // 5. Verify hash-mismatch delta triggers `resync_required` and `posture_resync_requested` recovery flag.
    handle
        .posture_tx
        .send(PostureUploadPayload {
            node_id: node_id.clone(),
            hostname: "phase2-prod-01".into(),
            collected_at_unix: now_unix(),
            os: snap2.os.clone(),
            inventory_mode: "delta".into(),
            inventory_hash: "corrupt-hash-0001".into(),
            prev_hash: Some("stale-prev-hash-9999".into()),
            packages: Vec::new(),
            removed_packages: Vec::new(),
            cis_score: cis2.score,
            cis_checks: cis2.checks.clone(),
            cis_drifts: Vec::new(),
            os_hardening: None,
        })
        .unwrap();
    let w_resync = Instant::now();
    while !handle.posture_resync_requested.load(Ordering::Acquire) {
        assert!(
            w_resync.elapsed() < Duration::from_secs(6),
            "cloud_sync did not surface posture_resync_requested=true"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    handle
        .posture_resync_requested
        .store(false, Ordering::Release);
    delta.invalidate();

    // 6. Test live vulnerability waiver (`ACCEPTED_RISK`).
    let status_res: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        &format!("/api/v1/posture/vulnerabilities/{node_id}/CVE-2024-6387/status"),
        Some(r#"{"status":"ACCEPTED_RISK"}"#),
    ))
    .unwrap();
    assert_eq!(status_res["status"], "ACCEPTED_RISK");
    let sum_after_waive: serde_json::Value =
        serde_json::from_str(&curl_json("GET", "/api/v1/posture/summary", None)).unwrap();
    assert!(
        sum_after_waive["summary"]["accepted_risk_cves"]
            .as_i64()
            .unwrap()
            >= 1
    );

    // 7. Dispatch signed `scan_posture` remote command & verify instant SSE wake + ACK.
    let cmd_res: serde_json::Value = serde_json::from_str(&curl_json(
        "POST",
        &format!("/api/v1/nodes/{node_id}/commands"),
        Some(r#"{"action":"scan_posture","payload":{"full_inventory":true},"ttl_secs":900}"#),
    ))
    .unwrap();
    let cmd_id = cmd_res["id"].as_str().unwrap().to_string();

    let mut received_scan = false;
    let w_cmd = Instant::now();
    while w_cmd.elapsed() < Duration::from_secs(4) {
        if let Ok(ControlPlaneUpdate::Command(cmd)) =
            handle.updates_rx.recv_timeout(Duration::from_millis(100))
        {
            if cmd.id == cmd_id {
                assert!(matches!(
                    cmd.action,
                    RemoteAction::ScanPosture {
                        full_inventory: true
                    }
                ));
                handle
                    .ack_tx
                    .send(CommandAck {
                        command_id: cmd.id,
                        succeeded: true,
                        summary: "posture full rescan scheduled".into(),
                    })
                    .unwrap();
                received_scan = true;
                break;
            }
        }
    }
    assert!(
        received_scan,
        "did not receive signed scan_posture command over SSE within 4s"
    );

    let w_ack = Instant::now();
    loop {
        let cmds_v: serde_json::Value = serde_json::from_str(&curl_json(
            "GET",
            &format!("/api/v1/nodes/{node_id}/commands"),
            None,
        ))
        .unwrap();
        let acked = cmds_v["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == cmd_id && c["status"] == "ACKED");
        if acked {
            break;
        }
        assert!(
            w_ack.elapsed() < Duration::from_secs(6),
            "scan_posture ACK did not reach WardenCloud: {cmds_v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

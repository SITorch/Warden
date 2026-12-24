//! Integration test for Phase 1 real-time cloud SSE wakeups and local remote_control execution.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warden::cloud_sync::{self, CommandAck, ControlPlaneUpdate, RemoteAction};
use warden::config::{Bridge, CloudControl};
use warden::remote_control;

fn gen_ed25519(dir: &std::path::Path) -> (std::path::PathBuf, String) {
    let pem = dir.join("ed25519.pem");
    assert!(std::process::Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&pem)
        .status()
        .unwrap()
        .success());
    let out = std::process::Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&pem)
        .args(["-pubout", "-outform", "DER"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let pub_hex = warden::hmac::hex(&out.stdout[out.stdout.len() - 32..]);
    (pem, pub_hex)
}

fn canonical_sha256_sorted(val: &serde_json::Value) -> String {
    fn normalize(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let mut sorted = BTreeMap::new();
                for (k, val) in m {
                    sorted.insert(k.clone(), normalize(val));
                }
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k, val);
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(normalize).collect())
            }
            other => other.clone(),
        }
    }
    let canon = serde_json::to_vec(&normalize(val)).unwrap();
    let d = warden::hmac::sha256(&canon);
    warden::hmac::hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn sign_cmd(
    dir: &std::path::Path,
    key_pem: &std::path::Path,
    id: &str,
    node_id: &str,
    tenant_id: &str,
    action: &str,
    payload: serde_json::Value,
    exp_rfc: &str,
    exp_unix: i64,
) -> serde_json::Value {
    let payload_sha = canonical_sha256_sorted(&payload);
    let exp_str = exp_unix.to_string();
    let mut msg = Vec::new();
    let fields: [&[u8]; 6] = [
        id.as_bytes(),
        node_id.as_bytes(),
        tenant_id.as_bytes(),
        action.as_bytes(),
        payload_sha.as_bytes(),
        exp_str.as_bytes(),
    ];
    msg.extend_from_slice(&(b"warden-cmd-v2".len() as u64).to_be_bytes());
    msg.extend_from_slice(b"warden-cmd-v2");
    for field in fields {
        msg.extend_from_slice(&(field.len() as u64).to_be_bytes());
        msg.extend_from_slice(field);
    }
    let msg_p = dir.join(format!("{id}.msg"));
    let sig_p = dir.join(format!("{id}.sig"));
    std::fs::write(&msg_p, msg).unwrap();
    assert!(std::process::Command::new("openssl")
        .args(["pkeyutl", "-sign", "-inkey"])
        .arg(key_pem)
        .args(["-rawin", "-in"])
        .arg(&msg_p)
        .args(["-out"])
        .arg(&sig_p)
        .status()
        .unwrap()
        .success());
    let sig_hex = warden::hmac::hex(&std::fs::read(&sig_p).unwrap());
    serde_json::json!({
        "id": id,
        "node_id": node_id,
        "tenant_id": tenant_id,
        "action": action,
        "payload": payload,
        "payload_sha256": payload_sha,
        "expires_at": exp_rfc,
        "signature_ed25519": sig_hex,
        "sig_version": "v2",
    })
}

#[test]
fn sse_stream_wakes_agent_under_two_seconds_and_executes_remote_controls() {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug"))
        .is_test(true)
        .try_init();
    let dir = std::env::temp_dir().join(format!("warden_p1_int_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let quarantine_dir = dir.join("quarantine");
    std::fs::create_dir_all(&quarantine_dir).unwrap();
    std::fs::set_permissions(&quarantine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let suspect_file = dir.join("staged_dropper.bin");
    std::fs::write(&suspect_file, b"ELF_FAKE_STAGE2_PAYLOAD_BYTES").unwrap();

    let (key_pem, pub_hex) = gen_ed25519(&dir);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let exp_unix = now_unix + 600;
    // Build RFC3339 string with `date -u` via unix epoch? Use simple UTC formatting:
    let exp_rfc = format_unix_rfc3339(exp_unix);

    let cmds_json = serde_json::json!({
        "commands": [
            sign_cmd(
                &dir,
                &key_pem,
                "cmd-p1-quar",
                "node-live-1",
                "tenant-live-1",
                "quarantine_file",
                serde_json::json!({ "path": suspect_file.to_string_lossy() }),
                &exp_rfc,
                exp_unix,
            ),
            sign_cmd(
                &dir,
                &key_pem,
                "cmd-p1-forensics",
                "node-live-1",
                "tenant-live-1",
                "fetch_forensics",
                serde_json::json!({ "include_sockets": false }),
                &exp_rfc,
                exp_unix,
            ),
        ]
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let server_running = Arc::new(AtomicBool::new(true));
    let release_cmds = Arc::new(AtomicBool::new(false));
    let acks = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let stream_connected = Arc::new(AtomicBool::new(false));

    let srv_run = Arc::clone(&server_running);
    let srv_rel = Arc::clone(&release_cmds);
    let srv_acks = Arc::clone(&acks);
    let srv_conn = Arc::clone(&stream_connected);
    let cmds_clone = cmds_json.clone();

    let srv = std::thread::spawn(move || {
        let mut conns = Vec::new();
        while srv_run.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let c_run = Arc::clone(&srv_run);
                    let c_rel = Arc::clone(&srv_rel);
                    let c_acks = Arc::clone(&srv_acks);
                    let c_conn = Arc::clone(&srv_conn);
                    let c_cmds = cmds_clone.clone();
                    conns.push(std::thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = match sock.read(&mut buf) {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let first_line = req.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /api/v1/agent/stream") {
                            c_conn.store(true, Ordering::Release);
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes());
                            let ready = "event: ready\ndata: {\"node_id\":\"node-live-1\"}\n\n";
                            let _ = sock.write_all(
                                format!("{:x}\r\n{}\r\n", ready.len(), ready).as_bytes(),
                            );
                            let _ = sock.flush();
                            while c_run.load(Ordering::Relaxed) && !c_rel.load(Ordering::Acquire) {
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            if c_run.load(Ordering::Relaxed) {
                                let wake = "event: sync_wake\ndata: {\"reason\":\"cmd\"}\n\n";
                                let _ = sock.write_all(
                                    format!("{:x}\r\n{}\r\n", wake.len(), wake).as_bytes(),
                                );
                                let _ = sock.flush();
                            }
                            while c_run.load(Ordering::Relaxed) {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                            let _ = sock.write_all(b"0\r\n\r\n");
                        } else if first_line.starts_with("GET /api/v1/agent/commands") {
                            let body = if c_rel.load(Ordering::Acquire) {
                                c_cmds.as_str()
                            } else {
                                "{\"commands\":[]}"
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        } else if first_line.starts_with("POST /api/v1/agent/commands/") {
                            let path = first_line.split_whitespace().nth(1).unwrap_or("").to_string();
                            let body_pos = req.find("\r\n\r\n").map(|p| p + 4).unwrap_or(req.len());
                            let body = req[body_pos..].to_string();
                            c_acks.lock().unwrap().push((path, body));
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
                            let _ = sock.write_all(resp.as_bytes());
                        } else {
                            let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes());
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for c in conns {
            let _ = c.join();
        }
    });

    let bridge: Bridge = toml::from_str(&format!(
        r#"
url = "http://{addr}/api/v1/ingest/findings"
api_key = "wk_live_test_secret"
host = "node-live-1"
spool_path = "{spool}"
"#,
        spool = dir.join("spool.jsonl").display()
    ))
    .unwrap();

    let cfg = CloudControl {
        enabled: true,
        poll_interval_secs: 60, // deliberately huge so only SSE wake can deliver fast!
        node_id: Some("node-live-1".into()),
        tenant_id: Some("tenant-live-1".into()),
        replay_state_path: Some(dir.join("replay.log")),
        apply_signed_bundles: false,
        apply_signed_shuns: false,
        allow_remote_commands: true,
        stream_enabled: true,
        pinned_public_key_hex: Some(pub_hex),
        ..Default::default()
    };

    let mut handle = cloud_sync::spawn(&cfg, &bridge).expect("spawn cloud_control");

    // Wait for initial empty poll & live SSE stream registration.
    let wait_conn = Instant::now();
    while !stream_connected.load(Ordering::Acquire) {
        assert!(
            wait_conn.elapsed() < Duration::from_secs(3),
            "SSE stream never connected"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(120));

    // Arm delayed commands + push SSE wake event, then time delivery!
    let t_wake = Instant::now();
    release_cmds.store(true, Ordering::Release);

    let mut got = Vec::new();
    while got.len() < 2 {
        let left = Duration::from_secs(3).saturating_sub(t_wake.elapsed());
        assert!(
            !left.is_zero(),
            "SSE wake took >= 3s (poll interval is 60s)"
        );
        if let Ok(ControlPlaneUpdate::Command(cmd)) = handle.updates_rx.recv_timeout(left) {
            let ack = match &cmd.action {
                RemoteAction::QuarantineFile { path } => {
                    let summary = remote_control::execute_quarantine_file(path, &quarantine_dir)
                        .expect("quarantine file");
                    assert!(!std::path::Path::new(path).exists());
                    let bin_entry = std::fs::read_dir(&quarantine_dir)
                        .unwrap()
                        .flatten()
                        .find(|e| e.file_name().to_string_lossy().ends_with(".bin"))
                        .expect("quarantined blob");
                    let mode = bin_entry.metadata().unwrap().permissions().mode() & 0o777;
                    assert_eq!(mode, 0o000);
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
                    assert!(snap.len() <= 3800);
                    assert!(snap.contains("\"processes\""));
                    CommandAck {
                        command_id: cmd.id.clone(),
                        succeeded: true,
                        summary: snap,
                    }
                }
                other => panic!("unexpected action {other:?}"),
            };
            handle.ack_tx.send(ack).unwrap();
            got.push(cmd);
        }
    }
    let elapsed = t_wake.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "expected sub-2s delivery via SSE, got {elapsed:?}"
    );

    // Wait for both ACKs to reach mock server.
    let wait_ack = Instant::now();
    loop {
        if acks.lock().unwrap().len() >= 2 {
            break;
        }
        assert!(
            wait_ack.elapsed() < Duration::from_secs(3),
            "missing command ACKs"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    server_running.store(false, Ordering::Relaxed);
    handle.shutdown();
    let _ = srv.join();
    let _ = std::fs::remove_dir_all(&dir);
}

fn format_unix_rfc3339(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

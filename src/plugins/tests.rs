#![cfg(test)]
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{Cursor, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::hmac::{hex, sha256};

use super::host::{CircuitState, PluginHandle, PluginHost, ProposalRejectionReason};
use super::manifest::{
    load_manifests_from_dir, verify_binary_sha256, verify_socket_path, PluginManifest,
    PluginTrustStore,
};
use super::protocol::{
    read_frame, validate_proposal, write_frame, EventEnvelope, HelloAckPayload, PluginCapability,
    PluginEventKind, PluginMessage, PluginProposal, ProposalSeverity, ResponsePayload,
    MAX_FRAME_BYTES, PLUGIN_PROTOCOL_VERSION,
};
use super::supervisor::{PluginSupervisor, SupervisorPolicy, SupervisorState};

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn current_gid() -> u32 {
    unsafe { libc::getegid() }
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "warden-plugin-test-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    dir
}

fn sample_manifest(id: &str, socket_path: PathBuf) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        version: "1.0.0".to_string(),
        enabled: true,
        socket_path,
        expected_uid: current_uid(),
        expected_gid: current_gid(),
        binary_path: None,
        binary_sha256: None,
        ed25519_pubkey_hex: None,
        manifest_signature_ed25519: None,
        allowed_events: vec![PluginEventKind::OnFinding],
        allowed_capabilities: vec![
            PluginCapability::EmitFinding,
            PluginCapability::EnrichMetadata,
        ],
        timeout_ms: 500,
        max_queue_len: 2,
        max_proposals_per_min: 2,
        circuit_breaker_threshold: 2,
        circuit_breaker_cooldown_secs: 1,
    }
}

fn sample_event(event_id: u64, kind: PluginEventKind) -> EventEnvelope {
    EventEnvelope {
        event_id,
        kind,
        timestamp_unix_ms: 1_796_227_200_000,
        payload: serde_json::json!({ "summary": "test finding" }),
    }
}

fn copy_real_sleep_elf(dir: &Path) -> (PathBuf, String) {
    let sleep_src = ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .expect("sleep binary not found");
    let dst = dir.join("sleep-plugin");
    let bytes = fs::read(&sleep_src).unwrap();
    fs::write(&dst, &bytes).unwrap();
    fs::set_permissions(&dst, Permissions::from_mode(0o755)).unwrap();
    (dst, hex(&sha256(&bytes)))
}

#[test]
fn frame_roundtrip_and_bounds() {
    let msg = PluginMessage::Ping { seq: 42 };
    let mut buf = Vec::new();
    write_frame(&mut buf, &msg).unwrap();
    let decoded = read_frame(&mut Cursor::new(&buf)).unwrap();
    assert_eq!(decoded, msg);

    let err = read_frame(&mut Cursor::new([0u8, 0, 0, 0])).unwrap_err();
    assert!(err.to_string().contains("rejected"));

    let big = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
    let err = read_frame(&mut Cursor::new(big)).unwrap_err();
    assert!(err.to_string().contains("rejected"));

    let mut trunc = Vec::new();
    trunc.extend_from_slice(&10u32.to_be_bytes());
    trunc.extend_from_slice(b"{}");
    assert!(read_frame(&mut Cursor::new(trunc)).is_err());

    let mut bad = Vec::new();
    bad.extend_from_slice(&3u32.to_be_bytes());
    bad.extend_from_slice(b"{xx");
    assert!(read_frame(&mut Cursor::new(bad)).is_err());
}

#[test]
fn manifest_validation_rejects_unsafe_configs() {
    let valid = r#"
id = "siem-forwarder"
version = "0.2.0"
socket_path = "/run/warden-plugins/siem.sock"
expected_uid = 1000
expected_gid = 1000
allowed_events = ["on_finding"]
allowed_capabilities = ["enrich_metadata"]
"#;
    assert!(PluginManifest::from_toml_str(valid).is_ok());

    let bad_cap = valid.replace("enrich_metadata", "exec_shell");
    assert!(PluginManifest::from_toml_str(&bad_cap).is_err());

    let extra = format!("{valid}\nrun_as_root = true\n");
    assert!(PluginManifest::from_toml_str(&extra).is_err());

    let trav = valid.replace("/run/warden-plugins/siem.sock", "/run/../tmp/siem.sock");
    assert!(PluginManifest::from_toml_str(&trav).is_err());

    let missing_hash = format!("{valid}\nbinary_path = \"/usr/local/bin/siem\"\n");
    assert!(PluginManifest::from_toml_str(&missing_hash).is_err());

    let bad_id = valid.replace("siem-forwarder", "Bad Id!");
    assert!(PluginManifest::from_toml_str(&bad_id).is_err());
}

#[test]
fn binary_sha256_owner_and_symlink_checks() {
    let dir = make_temp_dir("bin");
    let bin = dir.join("plugin.bin");
    // WRD-D-10: binary must carry ELF magic header.
    let mut payload = b"\x7fELF".to_vec();
    payload.extend_from_slice(b"hello-warden-plugin");
    fs::write(&bin, &payload).unwrap();
    fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
    let digest = hex(&sha256(&payload));

    verify_binary_sha256(&bin, &digest, Some(current_uid())).unwrap();

    // Non-ELF script rejected cleanly (WRD-D-10).
    let script = dir.join("script.sh");
    let sbytes = b"#!/bin/sh\necho hi\n";
    fs::write(&script, sbytes).unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();
    assert!(verify_binary_sha256(&script, &hex(&sha256(sbytes)), Some(current_uid())).is_err());

    // Wrong owner rejected when expected_owner_uid differs (WRD-P-02).
    assert!(verify_binary_sha256(&bin, &digest, Some(current_uid().wrapping_add(1))).is_err());

    let wrong = "0".repeat(64);
    assert!(verify_binary_sha256(&bin, &wrong, Some(current_uid())).is_err());

    let link = dir.join("plugin-link.bin");
    symlink(&bin, &link).unwrap();
    assert!(verify_binary_sha256(&link, &digest, Some(current_uid())).is_err());

    fs::set_permissions(&bin, Permissions::from_mode(0o777)).unwrap();
    assert!(verify_binary_sha256(&bin, &digest, Some(current_uid())).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn socket_and_manifest_dir_checks() {
    let dir = make_temp_dir("sockdir");
    let sock_path = dir.join("test.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600)).unwrap();

    verify_socket_path(&sock_path, current_uid()).unwrap();

    // Wrong socket owner rejected (WRD-P-04).
    assert!(verify_socket_path(&sock_path, current_uid().wrapping_add(1)).is_err());

    // Symlink to socket rejected.
    let link = dir.join("link.sock");
    symlink(&sock_path, &link).unwrap();
    assert!(verify_socket_path(&link, current_uid()).is_err());

    // Group-writable socket rejected (WRD-P-04).
    fs::set_permissions(&sock_path, Permissions::from_mode(0o660)).unwrap();
    assert!(verify_socket_path(&sock_path, current_uid()).is_err());

    // World-writable socket rejected.
    fs::set_permissions(&sock_path, Permissions::from_mode(0o666)).unwrap();
    assert!(verify_socket_path(&sock_path, current_uid()).is_err());

    let mpath = dir.join("echo.toml");
    let mut f = fs::File::create(&mpath).unwrap();
    write!(
        f,
        r#"
id = "echo-1"
version = "1.0.0"
socket_path = "{}"
expected_uid = {}
expected_gid = {}
allowed_events = ["on_finding"]
"#,
        sock_path.display(),
        current_uid(),
        current_gid()
    )
    .unwrap();
    fs::set_permissions(&mpath, Permissions::from_mode(0o640)).unwrap();
    let loaded = load_manifests_from_dir(&dir).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, "echo-1");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proposal_validation_rejects_reserved_and_private_ips() {
    for bad in [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "fe80::1",
        "fd00::1",
        "ff02::1",
    ] {
        let prop = PluginProposal::ProposeQuarantineIp {
            ip: bad.to_string(),
            ttl_secs: 300,
            reason: "test".to_string(),
        };
        assert!(
            validate_proposal(&prop, 1).is_err(),
            "expected reserved/private IP {bad} to be rejected (WRD-P-06)"
        );
    }

    let ok_ip = PluginProposal::ProposeQuarantineIp {
        ip: "203.0.113.10".to_string(),
        ttl_secs: 300,
        reason: "beacon detected".to_string(),
    };
    assert!(validate_proposal(&ok_ip, 1).is_ok());

    let bad_summary = PluginProposal::EmitFinding {
        rule_id: "r1".to_string(),
        severity: ProposalSeverity::Medium,
        summary: "bad\nline".to_string(),
        labels: BTreeMap::new(),
    };
    assert!(validate_proposal(&bad_summary, 1).is_err());

    let mut entries = BTreeMap::new();
    entries.insert("k".to_string(), "v".to_string());
    let bad_enrich = PluginProposal::EnrichMetadata {
        event_id: 99,
        entries,
    };
    assert!(validate_proposal(&bad_enrich, 1).is_err());
}

#[test]
fn end_to_end_unix_socket_handshake_proposals_and_rate_limit() {
    let dir = make_temp_dir("e2e");
    let sock_path = dir.join("plugin.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600)).unwrap();

    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let hello = read_frame(&mut conn).unwrap();
        let PluginMessage::Hello(h) = hello else {
            panic!("expected hello");
        };
        assert_eq!(h.protocol_version, PLUGIN_PROTOCOL_VERSION);
        write_frame(
            &mut conn,
            &PluginMessage::HelloAck(HelloAckPayload {
                protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                plugin_id: h.plugin_id,
                plugin_version: "1.0.0".to_string(),
                requested_events: vec![PluginEventKind::OnFinding],
                requested_capabilities: vec![
                    PluginCapability::EnrichMetadata,
                    PluginCapability::EmitFinding,
                    PluginCapability::ProposeQuarantineIp,
                ],
            }),
        )
        .unwrap();

        let PluginMessage::Ping { seq } = read_frame(&mut conn).unwrap() else {
            panic!("expected ping");
        };
        write_frame(&mut conn, &PluginMessage::Pong { seq }).unwrap();

        for _ in 0..2 {
            let PluginMessage::Event(ev) = read_frame(&mut conn).unwrap() else {
                panic!("expected event");
            };
            let mut entries = BTreeMap::new();
            entries.insert("tag".to_string(), "ok".to_string());
            let mut proposals = vec![
                PluginProposal::EnrichMetadata {
                    event_id: ev.event_id,
                    entries,
                },
                PluginProposal::ProposeQuarantineIp {
                    ip: "203.0.113.5".to_string(),
                    ttl_secs: 300,
                    reason: "escalation attempt".to_string(),
                },
                PluginProposal::EmitFinding {
                    rule_id: "custom-rule".to_string(),
                    severity: ProposalSeverity::Low,
                    summary: "advisory signal".to_string(),
                    labels: BTreeMap::new(),
                },
            ];
            if ev.event_id == 2 {
                proposals.truncate(1);
            }
            write_frame(
                &mut conn,
                &PluginMessage::Response(ResponsePayload {
                    event_id: ev.event_id,
                    ok: true,
                    proposals,
                    error: None,
                }),
            )
            .unwrap();
        }
    });

    // Explicit opt-out for unsigned manifest in unit test (default is require_signed=true).
    let mut host = PluginHost::with_trust_policy("0.1.0-test", PluginTrustStore::new(), false);
    host.register(sample_manifest("test-plugin", sock_path.clone()))
        .unwrap();
    let errs = host.connect_all();
    assert!(errs.is_empty(), "connect errors: {errs:?}");

    let now = Instant::now();
    host.get_mut("test-plugin").unwrap().ping(7, now).unwrap();

    assert_eq!(
        host.enqueue_event(&sample_event(1, PluginEventKind::OnFinding), now),
        1
    );
    assert_eq!(
        host.enqueue_event(&sample_event(2, PluginEventKind::OnFinding), now),
        1
    );
    assert_eq!(
        host.enqueue_event(&sample_event(3, PluginEventKind::OnFinding), now),
        0
    );

    let outcomes = host.flush_all(4, now);
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].accepted_proposals.len(), 2);
    assert_eq!(outcomes[0].rejected_proposals.len(), 1);
    assert_eq!(
        outcomes[0].rejected_proposals[0].reason,
        ProposalRejectionReason::CapabilityDenied
    );
    assert_eq!(outcomes[1].accepted_proposals.len(), 0);
    assert_eq!(outcomes[1].rejected_proposals.len(), 1);
    assert_eq!(
        outcomes[1].rejected_proposals[0].reason,
        ProposalRejectionReason::RateLimited
    );

    let snap = host.health_snapshots();
    assert_eq!(snap[0].metrics.events_dropped_full, 1);
    assert_eq!(snap[0].metrics.proposals_accepted, 2);
    assert_eq!(snap[0].metrics.proposals_rejected, 2);
    assert_eq!(snap[0].circuit_state, CircuitState::Closed);

    server.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn peer_cred_mismatch_rejected() {
    let dir = make_temp_dir("peercred");
    let sock_path = dir.join("plugin.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600)).unwrap();

    // Test SO_PEERCRED directly by matching sock owner check first: use a mismatched gid.
    let mut m = sample_manifest("wrong-gid", sock_path.clone());
    m.expected_gid = current_gid().wrapping_add(1);
    let mut handle = PluginHandle::new(m).unwrap();
    let err = handle
        .connect_and_handshake("0.1.0-test", &PluginTrustStore::new(), false)
        .unwrap_err();
    assert!(err.to_string().contains("SO_PEERCRED mismatch"));
    assert_eq!(handle.metrics().peer_cred_rejections, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn circuit_breaker_trips_and_recovers_to_half_open() {
    let dir = make_temp_dir("cb");
    let sock_path = dir.join("missing.sock");
    let mut handle = PluginHandle::new(sample_manifest("flaky", sock_path)).unwrap();
    let t0 = Instant::now();

    assert!(handle.try_enqueue(sample_event(1, PluginEventKind::OnFinding), t0));
    assert!(handle.try_enqueue(sample_event(2, PluginEventKind::OnFinding), t0));

    assert!(!handle.flush_one(t0).unwrap().delivered);
    assert_eq!(handle.circuit_state(), CircuitState::Closed);
    assert!(!handle.flush_one(t0).unwrap().delivered);
    assert_eq!(handle.circuit_state(), CircuitState::Open);

    assert!(!handle.try_enqueue(sample_event(3, PluginEventKind::OnFinding), t0));
    assert_eq!(handle.metrics().events_dropped_open, 1);

    let later = t0 + Duration::from_secs(2);
    handle.refresh_circuit(later);
    assert_eq!(handle.circuit_state(), CircuitState::HalfOpen);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ed25519_trust_store_rejects_self_signed_and_bound_tampering() {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_hex = hex(kp.public_key().as_ref());

    let mut m = sample_manifest("signed-plugin", PathBuf::from("/run/warden-plugins/s.sock"));
    let payload = m.canonical_signing_payload();
    let sig = kp.sign(&payload);
    m.ed25519_pubkey_hex = Some(pub_hex.clone());
    m.manifest_signature_ed25519 = Some(hex(sig.as_ref()));
    m.validate().unwrap();

    // WRD-P-01: Empty trust store MUST reject self-signed manifest!
    let empty_store = PluginTrustStore::new();
    assert!(m.verify_signature_with_trust(&empty_store, true).is_err());

    // Trusted store accepts valid signature.
    let trust = PluginTrustStore::from_pubkeys([&pub_hex]).unwrap();
    m.verify_signature_with_trust(&trust, true).unwrap();

    // Unsigned manifest MUST fail closed when require_signed=true.
    let unsigned = sample_manifest("unsigned", PathBuf::from("/run/warden-plugins/u.sock"));
    assert!(unsigned.verify_signature_with_trust(&trust, true).is_err());

    // WRD-P-05: Tampering with rate-limit/timeout bounds MUST invalidate signature!
    let mut tampered_rate = m.clone();
    tampered_rate.max_proposals_per_min = 600;
    assert!(tampered_rate
        .verify_signature_with_trust(&trust, true)
        .is_err());

    let mut tampered_timeout = m.clone();
    tampered_timeout.timeout_ms = 5_000;
    assert!(tampered_timeout
        .verify_signature_with_trust(&trust, true)
        .is_err());

    let mut tampered_cap = m.clone();
    tampered_cap
        .allowed_capabilities
        .push(PluginCapability::ProposeQuarantineIp);
    assert!(tampered_cap
        .verify_signature_with_trust(&trust, true)
        .is_err());
}

#[test]
fn supervisor_fexecve_starts_stops_and_rejects_tampered_binary() {
    let dir = make_temp_dir("sup");
    let (bin, digest) = copy_real_sleep_elf(&dir);

    let mut m = sample_manifest("sup-test", dir.join("sup.sock"));
    m.binary_path = Some(bin.clone());
    m.binary_sha256 = Some(digest);

    let policy = SupervisorPolicy {
        args: vec!["30".to_string()],
        max_restarts: 1,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        shutdown_grace: Duration::from_secs(2),
        require_signed: false,
        ..Default::default()
    };

    let mut sup = PluginSupervisor::new(m, policy).unwrap();
    assert_eq!(sup.state(), SupervisorState::Stopped);
    let pid = sup.start().unwrap();
    assert!(pid > 1);
    assert_eq!(sup.state(), SupervisorState::Running);
    assert_eq!(sup.tick(Instant::now()).unwrap(), SupervisorState::Running);

    sup.stop().unwrap();
    assert_eq!(sup.state(), SupervisorState::Stopped);
    assert!(sup.pid().is_none());

    // Tampering the binary after pinning must refuse fexecve.
    fs::write(&bin, b"tampered-bytes").unwrap();
    assert!(sup.start().is_err());
    assert_eq!(sup.state(), SupervisorState::Stopped);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn supervisor_enters_failed_after_max_restarts() {
    let dir = make_temp_dir("sup-fail");
    let (bin, digest) = copy_real_sleep_elf(&dir);

    let mut m = sample_manifest("exiter", dir.join("exit.sock"));
    m.binary_path = Some(bin);
    m.binary_sha256 = Some(digest);

    let policy = SupervisorPolicy {
        args: vec!["0.01".to_string()],
        max_restarts: 0,
        require_signed: false,
        ..Default::default()
    };
    let mut sup = PluginSupervisor::new(m, policy).unwrap();
    sup.start().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut state = SupervisorState::Running;
    while Instant::now() < deadline {
        state = sup.tick(Instant::now()).unwrap();
        if state == SupervisorState::Failed {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(state, SupervisorState::Failed);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn supervisor_clears_all_capabilities_in_spawned_child() {
    let dir = make_temp_dir("sup-caps");
    let (bin, digest) = copy_real_sleep_elf(&dir);

    let mut m = sample_manifest("caps-check", dir.join("caps.sock"));
    m.binary_path = Some(bin);
    m.binary_sha256 = Some(digest);

    let policy = SupervisorPolicy {
        args: vec!["10".to_string()],
        max_restarts: 0,
        require_signed: false,
        ..Default::default()
    };
    let mut sup = PluginSupervisor::new(m, policy).unwrap();
    let pid = sup.start().unwrap();
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        let line = status
            .lines()
            .find(|l| l.starts_with(field))
            .unwrap_or_else(|| panic!("missing {field} in /proc/{pid}/status"));
        assert!(
            line.ends_with("0000000000000000"),
            "WRD-D-01: expected zeroed capabilities for {field}, got: {line}"
        );
    }
    sup.stop().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

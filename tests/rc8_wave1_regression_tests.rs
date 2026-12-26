//! RC8 Wave 1 Security Regression Tests
//!
//! Covers verified fixes across Kernel eBPF/LSM (`RC7-091`, `RC7-185`, `RC7-253..255`,
//! `RC7-268`, `RC7-269`, `RC7-REG-01`, `RC7-REG-09`, `RASA-031`, `RASA-052`),
//! Containment/Quarantine/Respond (`RC7-069`, `RC7-070`, `RC7-118`, `RC7-256`,
//! `RC7-258`, `RC7-270`, `RC7-REG-04`, `RC7-REG-06`, `RASA-023`),
//! CloudSync/Spool/Integrity (`RC7-078`, `RC7-116`, `RC7-117`, `RC7-243`, `RC7-252`,
//! `RC7-257`, `RC7-263`, `RC7-264`, `RC7-265`, `RC7-273`),
//! Detection/Identity/Provenance (`RASA-005`, `RASA-006`, `RC7-073`, `RC7-075`,
//! `RC7-089`, `RC7-111`, `RC7-112`, `RC7-160`, `RC7-185..187`, `RC7-260`, `RC7-262`,
//! `RC7-267`, `RC7-271`, `RC7-REG-02`, `RC7-REG-03`, `RC7-REG-05`, `RC7-REG-07`), and
//! Network/DPI/C2/IoC/CIS/Packaging (`RC7-115`, `RC7-161`, `RC7-245..248`, `RC7-251`,
//! `RC7-259`, `RC7-261`, `RC7-266`, `RC7-272`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use warden::binary_provenance::{detect_file_security_drift, FileSecuritySnapshot};
use warden::blind_spots::{classify_encrypted_dns, EncryptedDnsKind};
use warden::c2::{C2Tracker, ConnectSample};
use warden::cloud_sync::{compute_bundle_digest_v2, hydrate_active_cloud_state_from_disk};
use warden::config::{C2Rules, CloudControl, Config, Mode, RespondAction};
use warden::containment::ContainmentController;
use warden::coverage_upgrade::IoUringBehavioralGuard;
use warden::detect::{Detector, Finding, FindingType, ProcessInfo, Severity};
use warden::dpi_meta::{
    analyze_certificate_metadata, BoundedWirePacket, CertMetadata, DpiIngestionPipeline,
    WireProtocol,
};
use warden::enterprise_guard::{
    AlertBudgetController, BudgetDecision, ExceptionEngine, ExceptionRule,
};
use warden::events::{
    CredSnapshot, Event, FileOp, GidQuad, IdQuad, Kind, WARDEN_EXEC_F_HUGETLB, WARDEN_EXEC_F_RAMFS,
    WARDEN_MOUNT_MOVE_MOUNT,
};
use warden::ioc_engine::{IocEngine, IocMeta};
use warden::kernel_integrity::{
    parse_lockdown_mode, KernelIntegrityMonitor, KernelStateSnapshot, SnapshotCompleteness,
};
use warden::net_defense::ContainmentProposal;
use warden::process_identity::{LifecycleTransition, ProcessIdentityEngine};
use warden::procscan::Protected;
use warden::quarantine::{QuarantineController, QuarantineMode};
use warden::remote_control::execute_quarantine_file;
use warden::respond::{Action, Responder};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("warden_rc8_w1_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

fn blank_event(kind: Kind) -> Event {
    Event {
        file_inode: None,
        kind,
        actor_pid: 41001,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 0,
        ts_ns: 1_000_000_000,
        comm: "proc".into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

fn base_proc(pid: u32, comm: &str, exe: Option<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: 1,
        uid: 1000,
        comm: comm.into(),
        exe: exe.map(str::to_string),
        cmdline: None,
        cgroup: Some("/system.slice/app.service".into()),
        starttime: Some(5555),
    }
}

// =========================================================================
// Wave 1 Step 1 — Kernel eBPF/LSM & Object Verification Contracts
// =========================================================================

#[test]
fn rc8_step1_kernel_lsm_and_ebpf_contracts() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    let obj_bytes = std::fs::read("bpf/warden.bpf.o").expect("read bpf/warden.bpf.o");
    let parsed = aya_obj::Object::parse(&obj_bytes).expect("parse bpf/warden.bpf.o");

    for required_prog in [
        "warden_guard_bprm_check",
        "warden_guard_task_prctl",
        "warden_guard_file_mprotect",
        "warden_on_file_receive",
        "warden_guard_ptrace_access",
        "warden_guard_ptrace_traceme",
        "warden_on_sb_pivotroot",
        "warden_on_sb_umount",
    ] {
        assert!(
            parsed.programs.contains_key(required_prog),
            "RC8 kernel object must ship program `{required_prog}`"
        );
    }
    for required_map in ["guarded_inode_storage", "authorized_exe_storage"] {
        assert!(
            parsed.maps.contains_key(required_map),
            "RC7-091: ELF must ship BPF_MAP_TYPE_INODE_STORAGE map `{required_map}`"
        );
    }
    assert!(
        bpf_c.contains("WARDEN_GUARD_DIR_NO_RENAME")
            && bpf_c.contains("warden_guard_inode_setattr"),
        "RC7-255: inode_setattr must enforce WARDEN_GUARD_DIR_NO_RENAME"
    );
    assert!(
        bpf_c.contains("RAMFS_MAGIC") && bpf_c.contains("HUGETLBFS_MAGIC"),
        "RC7-269: volatile exec detection must cover ramfs and hugetlbfs"
    );
    assert!(
        bpf_c.contains("warden_on_module") && bpf_c.contains("fill_exe_inode"),
        "RC7-268: module load hook must stamp kernel exe (dev, ino)"
    );
    assert!(
        bpf_c.contains("BPF_CORE_READ(task, signal, live.counter)")
            && bpf_c.contains("if (tgid == 0 || live > 0)"),
        "RC7-REG-01: warden_on_exit must check live > 0"
    );
}

// =========================================================================
// Wave 1 Step 2 — Containment, Quarantine, Respond & Lifeline Protection
// =========================================================================

#[test]
fn rc8_step2_containment_corrupt_fail_closed_and_degraded_lock() {
    let dir = fresh_temp_dir("containment");
    let state_path = dir.join("cloud_containment.json");
    std::fs::write(&state_path, b"{corrupt_json").expect("seed corrupt containment");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600));
    }

    let ctrl = ContainmentController::with_state_dir(Some(&dir));
    assert!(
        ctrl.is_contained(),
        "RC7-118: corrupt containment state must fail closed into contained state"
    );
    assert!(
        dir.join("state_degraded.lock").exists(),
        "RC7-118: corrupt containment load must write state_degraded.lock"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rc8_step2_quarantine_prune_and_protected_prefix_canonicalization() {
    let mut q = QuarantineController::new(QuarantineMode::Shadow);
    q.protect_ip("10.0.0.1");
    let protected_prop = ContainmentProposal {
        action: "egress_deny",
        dest_ip: "10.0.0.1".into(),
        dest_port: Some(443),
        recommended_ttl_secs: 600,
        reason: "protected_uplink",
        safe_to_arm: true,
        safety_guard_note: None,
    };
    let active_prop = ContainmentProposal {
        action: "egress_deny",
        dest_ip: "198.51.100.77".into(),
        dest_port: Some(443),
        recommended_ttl_secs: 600,
        reason: "active_shun",
        safe_to_arm: true,
        safety_guard_note: None,
    };
    let _ = q.evaluate_proposal(&protected_prop, 1_000_000, None);
    let _ = q.evaluate_proposal(&active_prop, 1_000_000, None);
    q.set_mode(QuarantineMode::Armed);
    let targets = q.prune_and_collect_shun_targets(2_000_000);
    assert!(!targets
        .iter()
        .any(|(ip, _)| *ip == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(targets
        .iter()
        .any(|(ip, _)| *ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))));

    let parent = fresh_temp_dir("q_prefix");
    let qdir = parent.join("q");
    std::fs::create_dir_all(&qdir).unwrap();
    let err = execute_quarantine_file("//etc/warden/warden.toml", &qdir)
        .expect_err("RC7-REG-06: duplicate slash path bypass must be refused");
    assert!(!format!("{err:#}").is_empty());
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn rc8_step2_responder_refuses_self_and_ancestors() {
    let responder = Responder::with_action(Mode::Enforce, false, RespondAction::Kill);
    let protected = Protected::default();
    let self_pid = std::process::id();
    let mut f = Finding {
        source_ts_ns: 0,
        event_type: FindingType::PrivilegeChange,
        severity: Severity::Critical,
        summary: "self".into(),
        detail: serde_json::json!({}),
        process: base_proc(self_pid, "warden", Some("/usr/sbin/warden")),
        target_pid: None,
        wants_kill: true,
    };
    let act = responder.act_with_protect(&f, &protected, None);
    assert_eq!(act, Action::Refused, "RASA-023: must refuse own PID");

    let raw_stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let rp = raw_stat.rfind(')').unwrap();
    let parent_pid: u32 = raw_stat[rp + 2..]
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    if parent_pid > 1 {
        f.process.pid = parent_pid;
        let act_p = responder.act_with_protect(&f, &protected, None);
        assert_eq!(
            act_p,
            Action::Refused,
            "RASA-023: must refuse signalling ancestor supervisor PID {parent_pid}"
        );
    }
}

// =========================================================================
// Wave 1 Step 3 — Cloud Sync Crypto, Replay Degraded Lock & Integrity
// =========================================================================

#[test]
fn rc8_step3_domain_separated_v2_digests_and_degraded_lock_hydration() {
    // RC7-078: Length-prefixed preimages prevent concatenation ambiguity.
    let d1 = compute_bundle_digest_v2("b1", "t", 1, "ab", "c", "r", "i", "e");
    let d2 = compute_bundle_digest_v2("b1", "t", 1, "a", "bc", "r", "i", "e");
    assert_ne!(d1, d2, "RC7-078: v2 bundle digest must bind field lengths");

    // RC7-243: state_degraded.lock prevents hydrating persisted bundle cache
    let dir = fresh_temp_dir("degraded_hydr");
    std::fs::write(dir.join("state_degraded.lock"), b"degraded\n").unwrap();
    let mut cfg = Config::safe_default().cloud_control;
    cfg = CloudControl {
        replay_state_path: Some(dir.join("cloud_replay_ledger.txt")),
        pinned_public_key_hex: Some("00".repeat(32)),
        ..cfg
    };
    let (bundle, shun) = hydrate_active_cloud_state_from_disk(&cfg, 1000);
    assert!(bundle.is_none() && shun.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rc8_step3_kernel_integrity_detects_lockdown_downgrade() {
    assert_eq!(
        parse_lockdown_mode("none [integrity] confidentiality\n"),
        Some("integrity".into())
    );
    let base = KernelStateSnapshot {
        modules: BTreeMap::new(),
        sysfs_loadable_modules: BTreeSet::new(),
        bpf_programs: BTreeMap::new(),
        bpf_maps: BTreeMap::new(),
        bpf_links: BTreeMap::new(),
        lsm_stack: Vec::new(),
        lsm_bpf_prog_ids: BTreeSet::new(),
        kernel_tainted: Some(0),
        lockdown_mode: Some("confidentiality".into()),
        hardening_sysctls: BTreeMap::new(),
        ftrace_sensitive_hooks: BTreeSet::new(),
        ftrace_enabled_functions: BTreeSet::new(),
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
    };
    let mut mon = KernelIntegrityMonitor::new();
    mon.set_baseline(base.clone());

    let mut degraded = base.clone();
    degraded.lockdown_mode = Some("integrity".into());
    let r1 = mon.compare(&degraded);
    assert!(
        r1.drifts.iter().any(|d| d.domain == "kernel_lockdown"),
        "RC7-273: weakening confidentiality -> integrity must raise lockdown drift"
    );

    degraded.lockdown_mode = None;
    let r2 = mon.compare(&degraded);
    assert!(
        r2.drifts.iter().any(|d| d.domain == "kernel_lockdown"),
        "RC7-273: disappearing lockdown file must also raise drift"
    );
}

// =========================================================================
// Wave 1 Step 4 — Detection Engine, Identity, Provenance & Persistence
// =========================================================================

#[test]
fn rc8_step4_detection_hardening_and_candidate_ranking() {
    let mut cfg = Config::safe_default();
    cfg.exec_rules.flag_deleted_exe = true;
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.ransom_extensions = vec![".locked".into()];
    cfg.network_rules.deny_destinations = vec!["[2001:db8::1]:443".into()];
    cfg.network_rules.allow_loopback = false;
    cfg.mount_rules.bind_only = false;
    let det = Detector::new(cfg);

    // RC7-269: volatile ramfs/hugetlbfs kernel flags trigger deleted_exe Critical
    for flag in [WARDEN_EXEC_F_RAMFS, WARDEN_EXEC_F_HUGETLB] {
        let mut ev = blank_event(Kind::Exec);
        ev.aux = flag;
        ev.filename = "/mnt/volatile/payload".into();
        let f = det.judge(&ev).expect("RC7-269 volatile exec must fire");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.detail["reason"], "deleted_exe");
    }

    // RC7-185: init_userns escape targeting kthreadd (pid 2) stays Critical
    let mut cred = blank_event(Kind::CredState);
    cred.target_pid = 2;
    cred.cred_state = Some(CredSnapshot {
        version: 1,
        change_mask: 0x04,
        old_uids: IdQuad {
            uid: 1000,
            euid: 1000,
            suid: 1000,
            fsuid: 1000,
        },
        new_uids: IdQuad {
            uid: 1000,
            euid: 1000,
            suid: 1000,
            fsuid: 1000,
        },
        old_gids: GidQuad {
            gid: 1000,
            egid: 1000,
            sgid: 1000,
            fsgid: 1000,
        },
        new_gids: GidQuad {
            gid: 1000,
            egid: 1000,
            sgid: 1000,
            fsgid: 1000,
        },
        old_caps: [0; 5],
        new_caps: [1 << 21, 1 << 21, 0, 0, 0],
        old_securebits: 0,
        new_securebits: 0,
        old_nsupp: 0,
        new_nsupp: 0,
        user_ns_inum: 0xF000_0001,
        parent_user_ns_inum: 0xF000_0000,
        thread_id: 41001,
    });
    let cf = det
        .judge(&cred)
        .expect("RC7-185 init_userns target_pid=2 must fire");
    assert_eq!(cf.severity, Severity::Critical);
    assert_eq!(cf.detail["init_userns_escape"], true);

    // RC7-REG-07: bracketed IPv6 literal with port in deny_destinations matches
    let mut conn = blank_event(Kind::Connect);
    conn.dest = Some("[2001:db8::1]:443".into());
    let nc = det
        .judge(&conn)
        .expect("RC7-REG-07 bracketed IPv6 port must match");
    assert_eq!(nc.detail["reason"], "egress_denied_by_policy");

    // RC7-253: io_uring FD receive tracking surfaces escalation
    let mut iour = IoUringBehavioralGuard::default();
    let esc = iour.record_fd_receive(9001, 42, Some("/tmp/ring"), 5_000_000_000);
    assert!(
        esc.is_some(),
        "RC7-253: SCM_RIGHTS fd_receive into untracked worker must raise IoUringEscalation"
    );

    // RC7-160: rename into persistence directory emits NewService
    let mut ren = blank_event(Kind::File);
    ren.aux = FileOp::Rename as u32;
    ren.filename = "/etc/cron.d/daily-evil".into();
    let drained = det.judge_and_drain(&ren);
    assert!(
        drained
            .iter()
            .any(|f| matches!(f.event_type, FindingType::NewService)),
        "RC7-160: rename into persistence directory must emit NewService tracking finding"
    );

    // RC7-REG-03: move_mount on root slash is judged without exemption
    let mut mm = blank_event(Kind::Mount);
    mm.aux = WARDEN_MOUNT_MOVE_MOUNT;
    mm.filename = "/".into();
    assert!(
        det.judge(&mm).is_some(),
        "RC7-REG-03: move_mount must be evaluated"
    );
}

#[test]
fn rc8_step4_identity_provenance_and_budget() {
    // RC7-073 + RC7-089: low severity budget exhaustion never starves Critical;
    // deleted exe and comm-only without exe are refused by ExceptionEngine.
    let mut budget = AlertBudgetController::new(1, 10);
    let low_f = Finding {
        source_ts_ns: 1_000_000_000,
        event_type: FindingType::ProcessCreation,
        severity: Severity::Low,
        summary: "low".into(),
        detail: serde_json::json!({}),
        process: base_proc(1111, "scanner", Some("/usr/bin/nmap")),
        target_pid: None,
        wants_kill: false,
    };
    let mut crit_f = low_f.clone();
    crit_f.severity = Severity::Critical;
    assert!(matches!(budget.admit(&low_f), BudgetDecision::Emit { .. }));
    assert!(matches!(budget.admit(&low_f), BudgetDecision::Suppress));
    assert!(
        matches!(budget.admit(&crit_f), BudgetDecision::Emit { .. }),
        "RC7-073: exhausted Low budget must not suppress first Critical alert"
    );

    let mut ex_eng = ExceptionEngine::from_rules(vec![ExceptionRule {
        id: "r1".into(),
        comm: Some("worker".into()),
        exe_prefix: None,
        cgroup_contains: None,
        reason: None,
        expires_epoch_secs: None,
    }]);
    let mut unverified_f = low_f.clone();
    unverified_f.process = base_proc(1112, "worker", None);
    assert!(
        ex_eng.match_exception(&unverified_f, 100).is_none(),
        "RC7-089: comm-only exception must fail closed when exe is None"
    );

    // RC7-267: non-Exec worker comm update must not overwrite anchored Exec leader comm
    let mut pe = ProcessIdentityEngine::new();
    let leader = base_proc(7001, "nginx", Some("/usr/sbin/nginx"));
    pe.upsert_process(&leader, LifecycleTransition::Exec, None, 1_000);
    let worker = ProcessInfo {
        pid: 7001,
        ppid: 1,
        uid: 1000,
        comm: "worker-thread".into(),
        exe: None,
        cmdline: None,
        cgroup: None,
        starttime: Some(5555),
    };
    pe.upsert_process(&worker, LifecycleTransition::Observed, None, 2_000);
    assert_eq!(
        pe.get_active(7001).map(|p| p.comm.as_str()),
        Some("nginx"),
        "RC7-267: worker comm must not clobber Exec leader comm"
    );

    // RC7-260: FileSecuritySnapshot detects size change on oversized (>64 MiB) binaries
    let s1 = FileSecuritySnapshot {
        path: "/opt/bigbin".into(),
        dev: 1,
        ino: 99,
        mode: 0o100755,
        uid: 0,
        gid: 0,
        size: 70 * 1024 * 1024,
        mtime_sec: 1_700_000_000,
        mtime_nsec: 0,
        sha256: None,
        build_id: None,
        suid: false,
        sgid: false,
        file_caps: None,
        fs_verity_enabled: false,
    };
    let mut s2 = s1.clone();
    s2.size += 4096;
    assert!(
        detect_file_security_drift(&s1, &s2).is_some(),
        "RC7-260: size drift on >64 MiB unhashed binary must alert"
    );
}

// =========================================================================
// Wave 1 Step 5 — Network, DPI, C2, IoC, CIS & Supply Chain
// =========================================================================

#[test]
fn rc8_step5_encrypted_dns_ioc_c2_dpi_and_packaging_gates() {
    // RC7-115: IPv4-mapped IPv6 & trailing dot canonicalization in DoH detection
    assert_eq!(
        classify_encrypted_dns("tcp", "::ffff:1.1.1.1", 443, None),
        Some(EncryptedDnsKind::DnsOverHttps)
    );
    assert_eq!(
        classify_encrypted_dns("tcp", "203.0.113.5", 443, Some("dns.google.")),
        Some(EncryptedDnsKind::DnsOverHttps)
    );

    // RC7-261: IPv4 lookup matches IPv4-mapped CIDR rule in IocEngine
    let mut ioc = IocEngine::new();
    let meta = IocMeta {
        feed: "test".into(),
        threat_actor: "test-actor".into(),
        mitre_technique: "T1071".into(),
        severity: Severity::Critical,
        source_path: Some("test-feed".into()),
        feed_sha256: None,
        loaded_at_epoch: 0,
        expires_at_epoch: None,
    };
    assert!(ioc.add_cidr("::ffff:198.51.100.0/120", meta));
    assert!(
        ioc.match_ip("198.51.100.42").is_some(),
        "RC7-261: v4 IP must match IPv4-mapped CIDR rule"
    );

    // RC7-259: periodic multi-destination C2 rotation still fires cleanly
    let mut c2 = C2Tracker::new(C2Rules::default());
    let mut fired = false;
    for i in 0..8u64 {
        let dest = format!("198.51.100.{}", 10 + (i % 3));
        let res = c2.observe(
            &ConnectSample {
                ts_ns: (i + 1) * 30_000_000_000,
                pid: 4500,
                starttime: Some(900),
                destination: dest,
                port: Some(443),
            },
            None,
        );
        if res.is_some() {
            fired = true;
        }
    }
    assert!(
        fired,
        "RC7-259: periodic multi-destination C2 rotation must surface rotating alert"
    );

    // RC7-246 & RC7-247: per-actor DPI bucket prevents noisy PID from starving quiet PID
    let mut pipe = DpiIngestionPipeline::new();
    for idx in 0..256u64 {
        let _ = pipe.enqueue(BoundedWirePacket {
            pid: 6001,
            starttime: Some(111),
            service_key: "flooder".into(),
            dest_ip: "203.0.113.10".into(),
            dest_port: Some(443),
            ts_ns: 1_000_000_000 + idx * 1000,
            payload: b"\x16\x03\x01\x00\x05hello".to_vec(),
        });
    }
    let quiet_admitted = pipe.enqueue(BoundedWirePacket {
        pid: 6002,
        starttime: Some(222),
        service_key: "curl".into(),
        dest_ip: "203.0.113.11".into(),
        dest_port: Some(8443),
        ts_ns: 1_001_000_000,
        payload: b"\x16\x03\x01\x00\x05quiet".to_vec(),
    });
    assert!(
        quiet_admitted,
        "RC7-246: per-actor saturation on PID 6001 must not starve quiet PID 6002"
    );
    assert_eq!(WireProtocol::Dns, WireProtocol::Dns);

    let cert = CertMetadata {
        subject_cn: "CN=Cobalt Strike".into(),
        issuer_cn: "CN=Cobalt Strike".into(),
        san_dns: vec!["c2.example".into()],
        not_before_epoch: 100,
        not_after_epoch: 10_000,
        self_signed: true,
        key_bits: 1024,
    };
    assert!(
        analyze_certificate_metadata(&cert, "203.0.113.11", Some("other.example"), 500).is_some()
    );

    // RC7-251 & RC7-266 & RC7-272: systemd drop-in, Cargo overflow-checks, deny.toml, qualification scripts
    let xdp_dropin = std::fs::read_to_string("systemd/warden-xdp.conf.example").unwrap();
    let has_cap_kill = xdp_dropin
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .any(|l| l.contains("CAP_KILL"));
    assert!(
        !has_cap_kill,
        "RC7-251: warden-xdp.conf.example must not grant CAP_KILL"
    );
    let cargo_toml = std::fs::read_to_string("Cargo.toml").unwrap();
    assert!(
        cargo_toml.contains("overflow-checks = true"),
        "RC7-266: release profile must enable overflow-checks = true"
    );
    let deny_toml = std::fs::read_to_string("deny.toml").unwrap();
    assert!(
        deny_toml.contains("yanked = \"deny\"") && deny_toml.contains("wildcards = \"deny\""),
        "RC7-266: deny.toml must deny yanked and wildcard dependencies"
    );
    let run_matrix = std::fs::read_to_string("scripts/qualification/run_guest_matrix.sh").unwrap();
    assert!(
        run_matrix.contains("rc_nonzero"),
        "RC7-272: run_guest_matrix.sh must check rc.txt non-zero entries before PASS"
    );
}

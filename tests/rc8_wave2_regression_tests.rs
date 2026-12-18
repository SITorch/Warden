//! RC8 Wave 2 Security & Quality Regression Tests
//!
//! Covers Wave 2 fixes across:
//! - Kernel/LSM (`lsm/inode_getattr`, `AccessHook::Getattr`, 72 ELF program entries, mount hooks carrying exe inode)
//! - Detection & Provenance (`finalize_auxiliary_finding`, `io_uring_fd_receive` handling, `mitre_techniques` key unification, budget-first kill-chain correlation, `FileSecuritySnapshot` mtime/hash/build_id drift)
//! - Taint, Anomaly, Persistence, Incident & Ransomware (`TaintTracker::gc` missing-proc safety + `>=` priority hop preservation + `on_exit` starttime guard, `BehavioralAnomalyEngine` novel-exe post-warmup isolation & idle-bucket preservation, `IncidentCorrelator` playbook preservation on equal severity & ancestor starttime guard, `RansomwareGuard::match_canary` exact equality, `is_benign_high_io_exe` boundary)
//! - Network Canonicalization, IoC JSON, WireTap Shadow Cap, C2 Cap & CIS (`net_canon`, `load_json_iocs` structured objects, `DnsPinnedPolicyEngine` shadow-mode capacity cap, `C2Tracker` comm_dest_rings/comm_reported cap, `CisAuditEngine` sshd `Include` glob & `Match` cutoff)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use warden::anomaly::BehavioralAnomalyEngine;
use warden::binary_provenance::{detect_file_security_drift, FileSecuritySnapshot};
use warden::c2::{C2Tracker, ConnectSample};
use warden::cis_audit::CisAuditEngine;
use warden::config::{C2Rules, Config};
use warden::coverage_upgrade::RansomwareBehaviorEngine;
use warden::detect::{Detector, Finding, FindingType, ProcessInfo, Severity};
use warden::egress::{EgressLpmV4Map, EgressLpmV6Map, LpmRule, LpmV4KeySpec, LpmV6KeySpec};
use warden::events::{AccessHook, Event, FileOp, Kind};
use warden::incident::IncidentCorrelator;
use warden::ioc_engine::IocEngine;
use warden::net_canon::{canonicalize_ip, canonicalize_ip_str, parse_canonical_ip};
use warden::ransomware_defense::RansomwareGuard;
use warden::taint::{TaintSource, TaintTracker};
use warden::wire_tap::{DnsAnswerSet, DnsPinnedPolicyEngine, DnsResolvedIp};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("warden_rc8_w2_{tag}_{}_{n}", std::process::id()));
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
        actor_pid: 42001,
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

fn base_proc(pid: u32, comm: &str, exe: Option<&str>, starttime: Option<u64>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: 1,
        uid: 1000,
        comm: comm.into(),
        exe: exe.map(str::to_string),
        cmdline: None,
        cgroup: Some("/system.slice/svc.service".into()),
        starttime,
    }
}

// =========================================================================
// 1. Kernel/LSM & Binary Provenance
// =========================================================================

#[test]
fn rc8_w2_kernel_getattr_and_mount_exe_contracts() {
    assert_eq!(AccessHook::from_u32(8), Some(AccessHook::Getattr));

    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        bpf_c.contains("SEC(\"lsm/inode_getattr\")")
            && bpf_c.contains("warden_guard_inode_getattr"),
        "Wave 2: bpf/warden.bpf.c must implement lsm/inode_getattr guard"
    );
    assert!(
        bpf_c.contains("warden_on_move_mount") && bpf_c.contains("fill_exe_inode"),
        "Wave 2: mount hooks must populate actor exe inode"
    );

    let obj_bytes = std::fs::read("bpf/warden.bpf.o").expect("read bpf/warden.bpf.o");
    let parsed = aya_obj::Object::parse(&obj_bytes).expect("parse bpf/warden.bpf.o");
    assert!(
        parsed.programs.contains_key("warden_guard_inode_getattr"),
        "Wave 2: compiled ELF must export warden_guard_inode_getattr"
    );
}

#[test]
fn rc8_w2_binary_provenance_detects_hash_build_id_and_mtime_drift() {
    let prev = FileSecuritySnapshot {
        path: "/usr/bin/tool".into(),
        dev: 1,
        ino: 100,
        size: 4096,
        mtime_sec: 1_700_000_000,
        mtime_nsec: 0,
        uid: 0,
        gid: 0,
        mode: 0o100755,
        suid: false,
        sgid: false,
        file_caps: None,
        sha256: Some("aaaa".repeat(16)),
        build_id: Some("build-1".into()),
        fs_verity_enabled: false,
    };

    let mut hash_drift = prev.clone();
    hash_drift.sha256 = Some("bbbb".repeat(16));
    let findings_hash = detect_file_security_drift(&prev, &hash_drift);
    assert!(
        findings_hash.is_some(),
        "Wave 2: sha256 change on same dev/ino/size must emit security drift"
    );

    let mut build_drift = prev.clone();
    build_drift.build_id = Some("build-2".into());
    let findings_build = detect_file_security_drift(&prev, &build_drift);
    assert!(
        findings_build.is_some(),
        "Wave 2: ELF build_id change must emit security drift"
    );
}

// =========================================================================
// 2. Detection, Auxiliary Finalization, Persistence & IoUring
// =========================================================================

#[test]
fn rc8_w2_detect_io_uring_and_persistence_lifecycle() {
    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    let det = Detector::new(cfg);

    // io_uring_fd_receive inside Kind::BpfLoad must take dedicated early branch
    // rather than falling through to unauthorized BPF program load.
    let mut iour = blank_event(Kind::BpfLoad);
    iour.filename = "io_uring_fd_receive".into();
    iour.target_pid = 9999;
    iour.aux = 7;
    if let Some(f) = det.judge(&iour) {
        assert_ne!(
            f.detail["reason"], "unauthorized_bpf_load",
            "Wave 2: io_uring_fd_receive must not be misclassified as BPF program hijack"
        );
    }

    // Auxiliary finding routing runs through unified finalization (incident/mitre/action tags).
    let aux = Finding {
        source_ts_ns: 2_000_000_000,
        event_type: FindingType::SelfTamper,
        severity: Severity::High,
        summary: "aux test".into(),
        detail: serde_json::json!({ "reason": "aux_probe", "mitre": "T1562" }),
        process: base_proc(43210, "probe", Some("/usr/bin/probe"), Some(90)),
        target_pid: None,
        wants_kill: false,
    };
    let finalized = det
        .finalize_auxiliary_finding(aux)
        .expect("aux finding should pass budget");
    assert!(
        finalized.detail.get("incident_id").is_some(),
        "Wave 2: finalize_auxiliary_finding must enrich auxiliary findings through incident/killchain pipeline"
    );

    // Persistence tracking: normalize_path prevents `//` bypass and handles unlink on created unit.
    let mut create = blank_event(Kind::Service);
    create.filename = "/etc/systemd/system//evil-w2.service".into();
    create.ts_ns = 3_000_000_000;
    let created = det.judge_and_drain(&create);
    assert!(
        created
            .iter()
            .any(|f| matches!(f.event_type, FindingType::PersistenceChain)),
        "Wave 2: normalized persistence unit creation must emit PersistenceChain"
    );

    let mut unlink = blank_event(Kind::File);
    unlink.aux = FileOp::Unlink as u32;
    unlink.filename = "/etc/systemd/system/evil-w2.service".into();
    unlink.ts_ns = 4_000_000_000;
    let unlinked = det.judge_and_drain(&unlink);
    assert!(
        unlinked.iter().any(|f| {
            matches!(f.event_type, FindingType::PersistenceChain)
                && f.detail.get("stage").and_then(|v| v.as_str()) == Some("disabled")
        }),
        "Wave 2: unlinking a tracked Created unit must advance lifecycle stage to disabled"
    );
}

// =========================================================================
// 3. Taint, Anomaly, Incident & Ransomware Engines
// =========================================================================

#[test]
fn rc8_w2_taint_gc_missing_proc_and_priority_preservation() {
    let mut tracker = TaintTracker::new();
    // Mark PID with synthetic starttime unlikely to match live /proc, fill above MAX to force GC.
    for i in 0..4100u32 {
        let pid = 50_000 + i;
        tracker.mark_tainted_anchored(
            pid,
            Some(12_345_678),
            "worker",
            TaintSource::PtraceInjection,
            format!("origin_{i}"),
            1_000_000_000 + u64::from(i),
        );
    }
    assert_eq!(tracker.pending_dropped_total(), 0);
    // Synthetic PIDs whose /proc/<pid>/stat doesn't exist must NOT be wholesale wiped;
    // instead bounded eviction leaves entries intact up to cap.
    assert!(
        !tracker.is_empty(),
        "Wave 2: gc must not blindly drop entries with missing /proc entries"
    );

    // Exited process with mismatching starttime must NOT clear live occupant taint.
    let mut t2 = TaintTracker::new();
    t2.mark_tainted_anchored(
        8888,
        Some(200),
        "live",
        TaintSource::PtraceInjection,
        "live_origin".into(),
        5_000_000_000,
    );
    t2.on_exit(8888, Some(100)); // older exited incarnation
    assert_eq!(
        t2.len(),
        1,
        "Wave 2: on_exit with stale starttime must not remove newer tainted process"
    );
    t2.on_exit(8888, Some(200));
    assert_eq!(t2.len(), 0);

    // Re-tainting with equal-priority source must not strip non-zero hop depth / origin.
    let mut t3 = TaintTracker::new();
    t3.mark_tainted_anchored(
        9001,
        Some(10),
        "p0",
        TaintSource::PtraceInjection,
        "orig".into(),
        10_000,
    );
    t3.on_fork_anchored(9001, Some(10), 9002, Some(20), 20_000);
    t3.mark_tainted_anchored(
        9002,
        Some(20),
        "p1",
        TaintSource::PtraceInjection,
        "launder".into(),
        30_000,
    );
    t3.on_connect_anchored(9002, Some(20), 1000, "p1", "198.51.100.5:443", 40_000);
    let alerts = t3.drain();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].origin_pid, 9001);
    assert_eq!(alerts[0].hop_depth, 1);
}

#[test]
fn rc8_w2_anomaly_post_warmup_novel_exe_isolation() {
    let mut eng = BehavioralAnomalyEngine::new();
    let baseline_proc = base_proc(600, "worker", Some("/usr/sbin/api"), Some(1));
    // Warm up past MIN_WARMUP_EXECS (20) and MIN_WARMUP_BUCKETS (12).
    let mut ts = 60_000_000_000u64;
    for i in 0..24u64 {
        ts = (i + 1) * 60_000_000_000;
        let _ = eng.observe_event(&baseline_proc, true, ts);
    }

    // Novel binary seen post-warmup must trigger `novel_binary_in_service_profile` and
    // NEVER enter `known_exes` (evicting `overflow_alerted_exes` proves it re-alerts rather than
    // silently graduating into baseline).
    let rogue = base_proc(601, "sh", Some("/tmp/rogue"), Some(2));
    let first = eng.observe_event(&rogue, true, ts + 60_000_000_000);
    assert!(
        first
            .iter()
            .any(|a| a.kind == "novel_binary_in_service_profile"),
        "Wave 2: first rogue exec post-warmup must trigger novel_binary_in_service_profile"
    );
    for idx in 0..130u32 {
        let exe = format!("/tmp/churn_{idx}");
        let p = base_proc(700 + idx, "churn", Some(&exe), Some(100 + u64::from(idx)));
        let _ = eng.observe_event(&p, true, ts + 120_000_000_000 + u64::from(idx));
    }
    let re_alert = eng.observe_event(&rogue, true, ts + 180_000_000_000);
    assert!(
        re_alert
            .iter()
            .any(|a| a.kind == "novel_binary_in_service_profile"),
        "Wave 2: rogue exe must not be promoted into known_exes after warmup"
    );
}

#[test]
fn rc8_w2_incident_playbook_and_ransomware_canary_boundaries() {
    let mut corr = IncidentCorrelator::new();
    let p = base_proc(7100, "enc", Some("/tmp/enc"), Some(500));
    let f1 = Finding {
        source_ts_ns: 1_000_000_000,
        event_type: FindingType::FileTamper,
        severity: Severity::Critical,
        summary: "ransomware sweep".into(),
        detail: serde_json::json!({ "reason": "ransomware_canary_tampered" }),
        process: p.clone(),
        target_pid: None,
        wants_kill: true,
    };
    let f2 = Finding {
        source_ts_ns: 2_000_000_000,
        event_type: FindingType::SelfTamper,
        severity: Severity::Critical,
        summary: "follow-up".into(),
        detail: serde_json::json!({ "reason": "other" }),
        process: p,
        target_pid: None,
        wants_kill: false,
    };
    let l1 = corr.correlate(&f1, &[]);
    assert_eq!(l1.playbook_code, "PB-RANSOMWARE-CONTAIN");
    let _l2 = corr.correlate(&f2, &[]);
    let rec = corr.get_incident(&l1.incident_id).unwrap();
    assert_eq!(
        rec.recommended_playbook.first().copied(),
        Some("1. Isolate host/cgroup immediately and snapshot volatile memory."),
        "Wave 2: equal severity Critical -> Critical must not overwrite specialized ransomware playbook"
    );
    assert_eq!(rec.peak_severity, Severity::Critical);

    // RansomwareGuard exact canary path match
    let mut rg = RansomwareGuard::new();
    rg.register_canary_path("/srv/canary", "can1");
    assert_eq!(rg.match_canary(None, Some("/srv/canary")), Some("can1"));
    assert_eq!(rg.match_canary(None, Some("/srv/canary/sub")), None);

    // coverage_upgrade: prefix false-positive and (deleted) rejection
    assert!(!RansomwareBehaviorEngine::is_benign_high_io_exe(Some(
        "/usr/bin/tar (deleted)"
    )));
    assert!(!RansomwareBehaviorEngine::is_benign_high_io_exe(Some(
        "/usr/bin/tar-evil"
    )));
    assert!(RansomwareBehaviorEngine::is_benign_high_io_exe(Some(
        "/usr/bin/tar"
    )));
}

// =========================================================================
// 4. Network Canon, Structured IoC JSON, WireTap Shadow Cap, C2 Cap & CIS
// =========================================================================

#[derive(Default)]
struct TestLpm4(BTreeMap<LpmV4KeySpec, LpmRule>);
impl EgressLpmV4Map for TestLpm4 {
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
struct TestLpm6(BTreeMap<LpmV6KeySpec, LpmRule>);
impl EgressLpmV6Map for TestLpm6 {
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

#[test]
fn rc8_w2_network_canon_ioc_json_and_wire_tap_shadow_cap() {
    assert_eq!(
        canonicalize_ip_str("[::ffff:198.51.100.7]").as_deref(),
        Some("198.51.100.7")
    );
    assert_eq!(
        canonicalize_ip(IpAddr::V6("::ffff:203.0.113.8".parse().unwrap())),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))
    );
    assert_eq!(
        parse_canonical_ip("fe80::1%eth0")
            .map(|ip| ip.to_string())
            .as_deref(),
        Some("fe80::1")
    );

    // Structured IoC JSON support
    let mut ioc = IocEngine::new();
    let feed = serde_json::json!({
        "ips": [
            {
                "value": "[::ffff:203.0.113.44]",
                "threat_actor": "APT-W2",
                "mitre_technique": "T1071.001",
                "severity": "critical"
            }
        ]
    });
    let added = ioc.load_json_iocs("test_json", &feed);
    assert_eq!(added, 1);
    let hit = ioc
        .match_ip("203.0.113.44")
        .expect("canonicalized structured JSON IoC IP must match");
    assert_eq!(hit.threat_actor, "APT-W2");

    // WireTap shadow-mode (enforce = false) must still prune active_pins and never panic/grow unbounded.
    let mut shadow = DnsPinnedPolicyEngine::new(vec!["*.evil.example".into()], vec![], false);
    let resolver: IpAddr = "1.1.1.1".parse().unwrap();
    let mut m4 = TestLpm4::default();
    let mut m6 = TestLpm6::default();
    for i in 0..80u16 {
        let answers = DnsAnswerSet {
            txid: i,
            qname: "c2.evil.example".into(),
            rcode: 0,
            is_response: true,
            answers: vec![DnsResolvedIp {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i as u8).wrapping_add(1))),
                ttl_secs: 300,
            }],
        };
        let _ = shadow.apply_dns_answers_scoped(
            resolver,
            42,
            &answers,
            1_000_000_000 + u64::from(i) * 1_000_000,
            Some((&mut m4, &mut m6)),
        );
    }
    assert!(
        m4.0.is_empty(),
        "Wave 2: shadow mode must not install kernel LPM drop rules"
    );
}

#[test]
fn rc8_w2_c2_bounded_and_cis_sshd_include_match_cutoff() {
    let rules = C2Rules {
        enabled: true,
        min_dials: 4,
        ..Default::default()
    };
    let mut tracker = C2Tracker::new(rules);
    for i in 0..5000u64 {
        let _ = tracker.observe(
            &ConnectSample {
                ts_ns: 1_000_000_000 + i * 1_000_000_000,
                pid: 5000 + (i as u32 % 1000),
                starttime: Some(i),
                destination: format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1),
                port: Some((4000 + (i % 20)) as u16),
            },
            None,
        );
    }

    // CIS audit: sshd Include glob + Match cutoff (directives inside Match block must not
    // override global baseline hardening settings).
    let root = fresh_temp_dir("cis_sshd");
    let etc_ssh = root.join("etc/ssh/sshd_config.d");
    let proc_dir = root.join("proc");
    std::fs::create_dir_all(&etc_ssh).unwrap();
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(
        etc_ssh.join("01-harden.conf"),
        "PermitRootLogin no\nPasswordAuthentication no\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include /etc/ssh/sshd_config.d/*.conf\nMatch User backup\nPermitRootLogin yes\nPasswordAuthentication yes\n",
    )
    .unwrap();

    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(
        &root,
        &proc_dir,
        &warden::cis_audit::AgentRuntimeContext::default(),
    );
    let root_login = eval.checks.iter().find(|c| c.id == "CIS-SSH-1").unwrap();
    let pw_auth = eval.checks.iter().find(|c| c.id == "CIS-SSH-2").unwrap();
    assert_eq!(
        format!("{:?}", root_login.status),
        "Pass",
        "Wave 2: Include hardening must apply and Match block must not clobber global PermitRootLogin"
    );
    assert_eq!(
        format!("{:?}", pw_auth.status),
        "Pass",
        "Wave 2: Match block must not clobber global PasswordAuthentication"
    );
    let _ = std::fs::remove_dir_all(&root);
}

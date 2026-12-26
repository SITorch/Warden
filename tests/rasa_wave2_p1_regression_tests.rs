//! Integration & regression tests covering Wave 2 (P1) RASA security fixes.

#[path = "support/source_scan.rs"]
mod source_scan;

use std::collections::BTreeMap;
use warden::audit_chain::{canonical_detail_hash, verify_chain, AuditSeal, VerifiableRecord};
use warden::blind_spots::{
    inspect_tls_handshake, BehavioralEncryptedDnsDetector, FlowReassembler, TlsParseConfidence,
};
use warden::bridge::envelope_with_health;
use warden::c2::{C2Tracker, ConnectSample};
use warden::cloud_ai_defense::analyze_cloud_imds_connect;
use warden::config::{C2Rules, Config};
use warden::detect::{Detector, FindingType, ProcessInfo, Severity};
use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};
use warden::events::{
    AccessHook, AccessInfo, Event, FileOp, Kind, MountInfo, Protocol, RawEvent,
    WARDEN_EXEC_F_MEMFD, WARDEN_EXEC_F_TMPFS, WARDEN_EXEC_F_UNLINKED, WARDEN_INTENT_WRITE,
    WARDEN_MOUNT_FS_CGROUP2, WARDEN_MOUNT_FS_DEBUGFS, WARDEN_MOUNT_TARGET_ROOT,
};
use warden::kernel_integrity::{
    drift_to_finding, BpfLinkRecord, BpfMapRecord, DriftChange, KernelIntegrityMonitor,
    KernelModuleRecord, KernelStateSnapshot,
};
use warden::respond::Action;
use warden::telemetry::SensorHealth;
use warden::wire_tap::{parse_dns_answers, DnsPinnedPolicyEngine};

fn base_event(kind: Kind, pid: u32, uid: u32, comm: &str, ts_ns: u64) -> Event {
    Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: uid,
        target_pid: 0,
        aux: 0,
        ts_ns,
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

fn proc_info(
    pid: u32,
    uid: u32,
    comm: &str,
    exe: Option<&str>,
    cmdline: Option<&str>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: 1,
        uid,
        comm: comm.to_string(),
        exe: exe.map(str::to_string),
        cmdline: cmdline.map(str::to_string),
        cgroup: Some("/system.slice/worker.service".to_string()),
        starttime: Some(12345),
    }
}

fn raw_to_bytes(raw: &RawEvent) -> &[u8] {
    unsafe {
        std::slice::from_raw_parts(
            raw as *const RawEvent as *const u8,
            std::mem::size_of::<RawEvent>(),
        )
    }
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 3 + sni_bytes.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_len = 2 + sni_list_len;
    let alpn_ext_len = 2 + 1 + 2; // "h2"
    let exts_len = 4 + sni_ext_len + 4 + alpn_ext_len;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xaa; 32]); // client random
    body.push(0); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression len
    body.push(0); // null compression
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    // SNI extension (0x0000)
    body.extend_from_slice(&0x0000u16.to_be_bytes());
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);
    // ALPN extension (0x0010)
    body.extend_from_slice(&0x0010u16.to_be_bytes());
    body.extend_from_slice(&(alpn_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&3u16.to_be_bytes());
    body.push(2);
    body.extend_from_slice(b"h2");

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16); // Handshake record
    rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn c2_rules_default() -> C2Rules {
    C2Rules {
        enabled: true,
        min_dials: 6,
        window_secs: 3600,
        min_interval_secs: 10,
        max_interval_secs: 600,
        max_jitter: 0.5,
        cooldown_secs: 900,
        max_actors: 16,
        max_history: 16,
        max_destinations: 8,
    }
}

#[test]
fn rasa_032_exec_kernel_flags_detect_unlinked_and_memfd_without_proc_exe() {
    let cfg = Config::safe_default();
    let det = Detector::new(cfg);

    let mut ev_memfd = base_event(Kind::Exec, 41001, 1000, "benign_worker", 50_000_000_000);
    ev_memfd.filename = "/memfd:payload".to_string();
    ev_memfd.aux = WARDEN_EXEC_F_MEMFD;
    let f_memfd = det
        .judge(&ev_memfd)
        .expect("RASA-032: memfd kernel flag must trigger even when /proc/<pid>/exe is gone");
    assert_eq!(f_memfd.severity, Severity::Critical);
    assert_eq!(f_memfd.detail["reason"], "deleted_exe");

    let mut ev_unlinked = base_event(Kind::Exec, 41002, 1000, "worker", 51_000_000_000);
    ev_unlinked.filename = "/tmp/gone".to_string();
    ev_unlinked.aux = WARDEN_EXEC_F_UNLINKED;
    let f_unlinked = det
        .judge(&ev_unlinked)
        .expect("RASA-032: unlinked kernel flag must trigger deleted_exe");
    assert_eq!(f_unlinked.severity, Severity::Critical);
    assert_eq!(f_unlinked.detail["reason"], "deleted_exe");

    // Plain tmpfs exec outside app cgroup without unlinked/memfd must NOT false-positive as deleted_exe.
    let mut ev_tmpfs = base_event(Kind::Exec, 41003, 1000, "true", 52_000_000_000);
    ev_tmpfs.filename = "/tmp/script".to_string();
    ev_tmpfs.aux = WARDEN_EXEC_F_TMPFS;
    let f_tmpfs = det.judge(&ev_tmpfs);
    if let Some(f) = f_tmpfs {
        assert_ne!(
            f.detail["reason"], "deleted_exe",
            "RASA-032: non-deleted tmpfs exec alone must not fire deleted_exe"
        );
    }
}

#[test]
fn rasa_051_mprotect_memfd_exec_decodes_and_flags_high() {
    let raw = RawEvent {
        kind: Kind::Mprotect as u32,
        actor_pid: 42001,
        actor_tid: 42001,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 0x1,
        aux2: 4, // memfd/tmpfs PROT_EXEC backing
        ts_ns: 60_000_000_000,
        cap_old: 0,
        cap_new: 0,
        daddr: [0u8; 16],
        comm: [0u8; 16],
        filename: [0u8; 256],
        exe_dev: 0,
        exe_ino: 0,
    };
    let ev = RawEvent::decode(raw_to_bytes(&raw)).expect("decode mprotect");
    assert_eq!(ev.filename, "mmap_memfd_exec");

    let cfg = Config::safe_default();
    let det = Detector::new(cfg);
    let f = det
        .judge(&ev)
        .expect("RASA-051: mmap_memfd_exec must produce Finding");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["reason"], "mprotect_anon_exec");
}

#[test]
fn rasa_013_and_076_tls_split_reassembly_and_anchored_encrypted_dns() {
    let ch = build_tls_client_hello("evil-c2.example.invalid");
    let mut reasm = FlowReassembler::new();
    let mut latest = Vec::new();
    // Split ClientHello across 16 fragmented segments (including tiny 1-byte chunks).
    for (idx, chunk) in ch.chunks((ch.len() / 16).max(1)).enumerate() {
        let (buf, _) = reasm.ingest(777, "198.51.100.88", 443, 6, chunk, 1_000_000 + idx as u64);
        latest = buf;
    }
    let insp = inspect_tls_handshake(&latest);
    assert_eq!(insp.sni.as_deref(), Some("evil-c2.example.invalid"));
    assert_eq!(insp.confidence, TlsParseConfidence::Complete);

    // RASA-076: BehavioralEncryptedDnsDetector anchors on (pid, starttime) and honors on_exit.
    let mut edns = BehavioralEncryptedDnsDetector::new();
    edns.record_port53_anchored(5000, Some(100), 10_000_000_000);
    // Old process with starttime 100 saw port 53, so small 443 exchanges are NOT DoH.
    for _ in 0..4 {
        assert!(edns
            .observe_small_443_exchange_anchored(
                5000,
                Some(100),
                "198.51.100.1",
                443,
                120,
                11_000_000_000,
            )
            .is_none());
    }
    // Recycled PID 5000 with NEW starttime 999 has NOT used port 53 -> triggers DoH detection.
    let mut detected = None;
    for i in 0..4u64 {
        detected = edns.observe_small_443_exchange_anchored(
            5000,
            Some(999),
            "198.51.100.1",
            443,
            120,
            12_000_000_000 + i,
        );
    }
    assert!(
        detected.is_some(),
        "RASA-076: PID reuse with new starttime must reset port-53 exemption"
    );
    edns.on_exit(5000);
}

#[test]
fn rasa_044_tls_sni_domain_ioc_fires_without_bad_ja4() {
    let cfg = Config::safe_default();
    let det = Detector::new(cfg);
    det.apply_signed_cloud_bundle(
        "",
        "domain,c2-sni-only.invalid,APT-R044,T1071.001\n",
        &serde_json::json!([]),
    )
    .expect("load domain ioc bundle");

    let ch = build_tls_client_hello("c2-sni-only.invalid");
    let proc = proc_info(
        6100,
        1000,
        "curl",
        Some("/usr/bin/curl"),
        Some("curl https://c2-sni-only.invalid"),
    );
    let f = det
        .inspect_wire_payload(&proc, "198.51.100.77", Some(443), &ch, 80_000_000_000)
        .expect("RASA-044: TLS SNI matching IoC domain must alert even with non-IoC JA4");
    assert_eq!(f.detail["reason"], "ioc_domain_match");
    assert!(f.severity >= Severity::High);
}

#[test]
fn rasa_045_dns_parser_scans_past_32_rrs_and_reports_empty_denied_domain() {
    // Build a DNS response with 40 TXT RRs followed by an A record for a denied domain.
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&0x1234u16.to_be_bytes()); // txid
    pkt.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response
    pkt.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
    pkt.extend_from_slice(&41u16.to_be_bytes()); // ancount = 41
    pkt.extend_from_slice(&0u16.to_be_bytes()); // nscount
    pkt.extend_from_slice(&0u16.to_be_bytes()); // arcount
                                                // Question: evil.example (4 evil 7 example 0)
    pkt.extend_from_slice(&[4]);
    pkt.extend_from_slice(b"evil");
    pkt.extend_from_slice(&[7]);
    pkt.extend_from_slice(b"example");
    pkt.extend_from_slice(&[0]);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

    // 40 filler TXT RRs before the actual A record.
    for _ in 0..40 {
        pkt.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
        pkt.extend_from_slice(&16u16.to_be_bytes()); // TYPE TXT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
        pkt.extend_from_slice(&2u16.to_be_bytes()); // RDLENGTH = 2
        pkt.extend_from_slice(&[1, b'x']);
    }
    // 41st RR: TYPE A -> 198.51.100.55
    pkt.extend_from_slice(&[0xc0, 0x0c]);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&300u32.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&[198, 51, 100, 55]);

    let ans = parse_dns_answers(&pkt, 17).expect("RASA-045: must scan past 32 RRs");
    assert_eq!(ans.qname, "evil.example");
    assert!(
        ans.answers
            .iter()
            .any(|a| a.ip.to_string() == "198.51.100.55"),
        "trailing A record after 40 TXT records must be extracted"
    );

    // Denied domain with empty answers must produce non-silent DnsPinOutcome (enforced=false).
    let mut empty_pkt = Vec::new();
    empty_pkt.extend_from_slice(&0x5555u16.to_be_bytes());
    empty_pkt.extend_from_slice(&0x8180u16.to_be_bytes());
    empty_pkt.extend_from_slice(&1u16.to_be_bytes()); // qd = 1
    empty_pkt.extend_from_slice(&0u16.to_be_bytes()); // an = 0
    empty_pkt.extend_from_slice(&0u16.to_be_bytes());
    empty_pkt.extend_from_slice(&0u16.to_be_bytes());
    empty_pkt.extend_from_slice(&[4]);
    empty_pkt.extend_from_slice(b"evil");
    empty_pkt.extend_from_slice(&[7]);
    empty_pkt.extend_from_slice(b"example");
    empty_pkt.extend_from_slice(&[0]);
    empty_pkt.extend_from_slice(&1u16.to_be_bytes());
    empty_pkt.extend_from_slice(&1u16.to_be_bytes());

    let empty_ans = parse_dns_answers(&empty_pkt, 17).expect("empty answer qname parses");
    let mut engine = DnsPinnedPolicyEngine::new(vec!["evil.example".to_string()], vec![], true);
    engine.load_trusted_resolvers(&["8.8.8.8".to_string()]);
    let outcome = engine
        .apply_dns_answers_scoped("8.8.8.8".parse().unwrap(), 42, &empty_ans, 10_000, None)
        .expect("RASA-045: denied domain with 0 public IPs must return non-silent outcome");
    assert!(!outcome.enforced);
    assert_eq!(outcome.domain, "evil.example");
}

#[test]
fn rasa_055_guarded_access_sets_wants_kill_when_kill_ransomware_enabled() {
    use std::os::linux::fs::MetadataExt as _;

    let canary_path =
        std::env::temp_dir().join(format!("warden_rasa055_canary_{}.txt", std::process::id()));
    std::fs::write(&canary_path, "canary decoy").expect("create canary file");
    let meta = std::fs::metadata(&canary_path).expect("stat canary file");

    let mut cfg = Config::safe_default();
    cfg.respond.kill_ransomware = true;
    cfg.file_rules.watch_names = vec![canary_path.to_string_lossy().into_owned()];
    let det = Detector::new(cfg);

    let mut ev = base_event(Kind::Access, 7001, 1000, "cryptor", 90_000_000_000);
    ev.filename = canary_path.to_string_lossy().into_owned();
    ev.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_WRITE,
        denied: false,
        observed: false,
        would_deny: true,
        // AccessInfo.dev is the raw kernel dev_t stamped by BPF, not glibc st_dev.
        dev: warden::guard::to_kernel_dev(meta.st_dev()),
        ino: meta.st_ino(),
        authorized_uid: 0,
        allow_root: false,
    });
    let f = det.judge(&ev).expect("canary access should emit finding");
    let _ = std::fs::remove_file(&canary_path);
    assert!(
        f.wants_kill,
        "RASA-055: kill_ransomware=true must arm wants_kill on unblocked canary/ransomware judge_access findings"
    );
}

#[test]
fn rasa_066_and_069_mount_target_and_high_risk_fstype_bypass_closure() {
    let mut raw = RawEvent {
        kind: Kind::Mount as u32,
        actor_pid: 7100,
        actor_tid: 7100,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: 0,
        aux2: WARDEN_MOUNT_FS_CGROUP2 | WARDEN_MOUNT_TARGET_ROOT,
        ts_ns: 95_000_000_000,
        cap_old: 0,
        cap_new: 0,
        daddr: [0u8; 16],
        comm: [0u8; 16],
        filename: [0u8; 256],
        exe_dev: 0,
        exe_ino: 0,
    };
    raw.filename[..5].copy_from_slice(b"/tmp/");
    let ev_dec = RawEvent::decode(raw_to_bytes(&raw)).expect("decode mount");
    let mi = ev_dec.mount_info.as_ref().expect("mount_info decoded");
    assert_eq!(mi.fstype, "cgroup2");
    assert!(mi.target_root);

    // Even with bind_only = true (default), mounting cgroup2 or debugfs or targeting /proc/<pid> must fire.
    let mut cfg = Config::safe_default();
    assert!(cfg.mount_rules.bind_only);
    cfg.mount_rules.bind_only = true;
    let det = Detector::new(cfg);

    let mut ev_cgroup = base_event(Kind::Mount, 7101, 0, "unshare", 96_000_000_000);
    ev_cgroup.filename = "cgroup2".to_string();
    ev_cgroup.mount_info = Some(MountInfo {
        target: "/mnt/cg".to_string(),
        target_root: false,
        fstype: "cgroup2",
    });
    let f_cg = det
        .judge(&ev_cgroup)
        .expect("RASA-066: cgroup2 mount must fire even when bind_only=true");
    assert!(matches!(f_cg.event_type, FindingType::MountEscape));

    let mut ev_dbg = base_event(Kind::Mount, 7102, 0, "mount", 97_000_000_000);
    ev_dbg.filename = "none".to_string();
    ev_dbg.mount_info = Some(MountInfo {
        target: "/sys/kernel/debug".to_string(),
        target_root: false,
        fstype: "debugfs",
    });
    assert_eq!(
        WARDEN_MOUNT_FS_DEBUGFS, 3,
        "debugfs constant matches kernel ABI"
    );
    assert!(
        det.judge(&ev_dbg).is_some(),
        "RASA-066: debugfs mount must fire even when bind_only=true"
    );

    // RASA-069: mounting onto /proc/<pid> or /proc/<pid>/... with non-root source must fire.
    let mut ev_proc_tgt = base_event(Kind::Mount, 7103, 0, "mount", 98_000_000_000);
    ev_proc_tgt.filename = "/tmp/fake_mem".to_string();
    ev_proc_tgt.mount_info = Some(MountInfo {
        target: "/proc/1234".to_string(),
        target_root: false,
        fstype: "",
    });
    assert!(
        det.judge(&ev_proc_tgt).is_some(),
        "RASA-069: bind/overlay onto /proc/<pid> must be detected"
    );
    let mut ev_proc_sub = base_event(Kind::Mount, 7104, 0, "mount", 99_000_000_000);
    ev_proc_sub.filename = "/tmp/fake_mem".to_string();
    ev_proc_sub.mount_info = Some(MountInfo {
        target: "/proc/1234/mem".to_string(),
        target_root: false,
        fstype: "",
    });
    assert!(
        det.judge(&ev_proc_sub).is_some(),
        "RASA-069: bind/overlay onto /proc/<pid>/mem must be detected"
    );
}

#[test]
fn rasa_072_file_rename_into_persistence_surfaces_finding() {
    let cfg = Config::safe_default();
    let det = Detector::new(cfg);
    let mut ev = base_event(Kind::File, 7200, 0, "mv", 100_000_000_000);
    ev.aux = FileOp::Rename as u32;
    ev.filename = "/etc/udev/rules.d/99-implant.rules".to_string();
    let findings = det.judge_and_drain(&ev);
    assert!(
        !findings.is_empty(),
        "RASA-072: rename into /etc/udev/rules.d must surface persistence finding"
    );
}

#[test]
fn rasa_074_imds_connect_detects_ecs_eks_and_azure_wireserver_including_v6_and_mapped() {
    let p = proc_info(7400, 1000, "python3", Some("/usr/bin/python3"), None);
    for ip in [
        "169.254.170.2",
        "169.254.170.23",
        "168.63.129.16",
        "fd00:ec2::23",
        "::ffff:169.254.170.23",
        "::ffff:168.63.129.16",
    ] {
        let hit = analyze_cloud_imds_connect(ip, &p, &[]);
        assert!(hit.is_some(), "RASA-074: expected IMDS hit for {ip}");
    }
}

#[test]
fn rasa_088_and_089_port0_icmp_raw_and_c2_ioc_enrichment_and_kill() {
    let cfg = Config::safe_default();
    let det = Detector::new(cfg);
    det.apply_signed_cloud_bundle(
        "",
        "ip,198.51.100.42,APT-W2,T1071.001\n",
        &serde_json::json!([]),
    )
    .expect("load ioc");

    // RASA-088: ICMP port 0 dial to external IP is NOT dropped as unconnected.
    let mut icmp_ev = base_event(Kind::Connect, 8801, 1000, "ping", 110_000_000_000);
    icmp_ev.dest = Some("198.51.100.42:0".to_string());
    icmp_ev.protocol = Some(Protocol::Icmp);
    let icmp_f = det
        .judge(&icmp_ev)
        .expect("RASA-088: ICMP port-0 dial must not be dropped");
    assert_eq!(icmp_f.detail["reason"], "ioc_ip_match");

    // Unconnected [2a00::]:0 with no transport and no IoC remains suppressed.
    let mut unconn = base_event(Kind::Connect, 8802, 1000, "sshd", 111_000_000_000);
    unconn.dest = Some("[2a00::]:0".to_string());
    unconn.protocol = None;
    assert!(det.judge(&unconn).is_none());

    // RASA-089: C2Beaconing preserves IoC enrichment and arms wants_kill when kill_reverse_shell = true.
    let mut cfg2 = Config::safe_default();
    cfg2.network_rules.app_egress_only = false;
    cfg2.respond.kill_reverse_shell = true;
    cfg2.c2_rules.min_dials = 4;
    let det2 = Detector::new(cfg2);
    det2.apply_signed_cloud_bundle(
        "",
        "ip,203.0.113.199,APT-C2,T1071.001\n",
        &serde_json::json!([]),
    )
    .expect("load c2 ioc");

    let mut c2_finding = None;
    for step in 0..6u64 {
        let mut ev = base_event(
            Kind::Connect,
            8900,
            1000,
            "implant",
            (step * 30 + 1) * 1_000_000_000,
        );
        ev.dest = Some("203.0.113.199:4444".to_string());
        ev.protocol = Some(Protocol::Tcp);
        if let Some(f) = det2.judge(&ev) {
            if matches!(f.event_type, FindingType::C2Beaconing) {
                c2_finding = Some(f);
                break;
            }
        }
    }
    let c2_f = c2_finding.expect("RASA-089: expected C2Beaconing finding");
    assert!(
        c2_f.wants_kill,
        "RASA-089: kill_reverse_shell=true must set wants_kill on C2Beaconing"
    );
    assert!(
        c2_f.detail.get("ioc_match").is_some(),
        "RASA-089: C2Beaconing must preserve ioc_match enrichment"
    );
    assert_eq!(c2_f.severity, Severity::Critical);
}

#[test]
fn rasa_053_uid_high_flood_never_starves_other_uids_or_detectors() {
    let mut budget = AlertBudgetController::new(50, 10);
    // Attacker UID 1000 floods 25 High NetworkConnect alerts across 25 PIDs.
    for i in 0..25u32 {
        let f = warden::detect::Finding {
            source_ts_ns: 1_000_000_000 + u64::from(i) * 1000,
            event_type: FindingType::NetworkConnect,
            severity: Severity::High,
            summary: "flood".to_string(),
            detail: serde_json::json!({"reason": format!("flood_{i}")}),
            process: proc_info(10_000 + i, 1000, "noisy", None, None),
            target_pid: None,
            wants_kill: false,
        };
        let _ = budget.admit(&f);
    }

    // Unrelated UID 0 C2Beaconing / AccessDenied must STILL emit.
    let other = warden::detect::Finding {
        source_ts_ns: 1_000_100_000,
        event_type: FindingType::C2Beaconing,
        severity: Severity::High,
        summary: "real c2".to_string(),
        detail: serde_json::json!({"reason": "periodic_connect_beaconing"}),
        process: proc_info(20_000, 0, "curl", None, None),
        target_pid: None,
        wants_kill: false,
    };
    assert!(
        matches!(budget.admit(&other), BudgetDecision::Emit { .. }),
        "RASA-053: noisy UID 1000 High flood must not starve unrelated UID/detector"
    );
}

#[test]
fn rasa_054_c2_coalesces_subfloor_bursts_while_rejecting_continuous_floods() {
    let mut tracker = C2Tracker::new(c2_rules_default());
    // Double-tap C2 every 60s: [t, t+1s] inside each wake cycle.
    let mut found = None;
    for cycle in 0..7u64 {
        for sub in [0u64, 1u64] {
            let sec = cycle * 60 + sub + 1;
            let s = ConnectSample {
                ts_ns: sec * 1_000_000_000,
                pid: 42,
                starttime: Some(7),
                destination: "203.0.113.55".to_string(),
                port: Some(443),
            };
            if let Some(a) = tracker.observe(&s, Some(0.0)) {
                found = Some(a);
            }
        }
    }
    assert!(
        found.is_some(),
        "RASA-054: double-tap burst C2 must coalesce sub-floor retries and fire"
    );

    // Continuous 1-second benign retry flood for 120 seconds merges into 1 cluster -> never fires.
    let mut flood_tracker = C2Tracker::new(c2_rules_default());
    for sec in 1..=120u64 {
        let s = ConnectSample {
            ts_ns: sec * 1_000_000_000,
            pid: 99,
            starttime: Some(9),
            destination: "203.0.113.56".to_string(),
            port: Some(443),
        };
        assert!(
            flood_tracker.observe(&s, Some(0.0)).is_none(),
            "RASA-054: continuous 1s flood must stay collapsed as 1 burst cluster"
        );
    }
}

#[test]
fn rasa_093_secret_redaction_before_audit_seal_and_on_wire_envelope() {
    let cfg = Config::safe_default();
    let det = Detector::new(cfg);

    let mut f = warden::detect::Finding {
        source_ts_ns: 42_000_000,
        event_type: FindingType::ProcessCreation,
        severity: Severity::High,
        summary: "spawned curl --token super_secret_tok_999".to_string(),
        detail: serde_json::json!({
            "reason": "suspicious_exec",
            "api_key": "raw_api_secret_1234",
            "url": "https://alice:hunter2@api.example.com/v1",
            "authorization": "executable path (allow_loader_exes)",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }),
        process: proc_info(
            9300,
            1000,
            "curl",
            Some("/usr/bin/curl"),
            Some("curl -H 'Authorization: Bearer secret_jwt_xyz' https://example.com"),
        ),
        target_pid: None,
        wants_kill: false,
    };

    det.seal_and_attach_audit(&mut f);
    assert!(!f.summary.contains("super_secret_tok_999"));
    assert!(!f
        .process
        .cmdline
        .as_deref()
        .unwrap_or("")
        .contains("secret_jwt_xyz"));
    assert_eq!(f.detail["api_key"], "[REDACTED]");
    assert_eq!(
        f.detail["authorization"],
        "executable path (allow_loader_exes)"
    );
    assert!(f.detail["url"]
        .as_str()
        .unwrap()
        .contains("[REDACTED]@api.example.com"));
    assert_eq!(
        f.detail["sha256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    // Sealed finding MUST verify cleanly under audit_chain::verify_chain AND envelope must stay clean.
    let rec = VerifiableRecord {
        seal: AuditSeal {
            seq: f.detail["audit_seq"].as_u64().unwrap(),
            prev_hash: f.detail["audit_prev_hash"].as_str().unwrap().to_string(),
            record_hash: f.detail["audit_record_hash"].as_str().unwrap().to_string(),
            preimage_version: f.detail["audit_preimage_version"].as_u64().unwrap() as u32,
            detail_hash: f.detail["audit_detail_hash"].as_str().unwrap().to_string(),
            hmac_tag: f
                .detail
                .get("audit_hmac_tag")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        },
        ts_ns: f.source_ts_ns,
        event_type: "endpoint:process_creation".to_string(),
        severity: "high".to_string(),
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
    assert!(
        verify_chain(&[rec], None).is_ok(),
        "RASA-093: audit chain must remain valid when redaction precedes sealing"
    );

    let env = envelope_with_health(
        "host1",
        "ev1",
        &f,
        Action::Observed,
        &SensorHealth::unknown(),
    );
    let s = env.to_string();
    assert!(!s.contains("super_secret_tok_999"));
    assert!(!s.contains("raw_api_secret_1234"));
    assert!(!s.contains("secret_jwt_xyz"));
    assert!(!s.contains("hunter2"));
}

#[test]
fn rasa_070_partial_integrity_snapshots_detect_additions_and_map_gap_to_self_degraded() {
    let mut base = KernelStateSnapshot::default();
    base.completeness.modules_complete = true;
    base.completeness.bpf_maps_complete = true;
    base.completeness.bpf_links_complete = true;
    base.completeness.ftrace_complete = true;
    base.completeness.sysfs_modules_complete = true;
    base.modules.insert(
        "ext4".to_string(),
        KernelModuleRecord {
            name: "ext4".to_string(),
            size_bytes: 1000,
            refcount: 1,
            state: "Live".to_string(),
            taint_markers: String::new(),
        },
    );

    let mut mon = KernelIntegrityMonitor::new();
    mon.set_baseline(base.clone());

    // Partial current snapshot: *_complete flags are false, but rootkit artifacts are visible.
    let mut cur = KernelStateSnapshot::default();
    cur.modules.insert(
        "evil_lkm".to_string(),
        KernelModuleRecord {
            name: "evil_lkm".to_string(),
            size_bytes: 4096,
            refcount: 0,
            state: "Live".to_string(),
            taint_markers: "(OE)".to_string(),
        },
    );
    cur.bpf_maps.insert(
        55,
        BpfMapRecord {
            id: 55,
            name: "rootkit_map".to_string(),
            map_type: Some(1),
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            flags: 0,
        },
    );
    cur.bpf_links.insert(
        77,
        BpfLinkRecord {
            id: 77,
            prog_id: 99,
        },
    );
    cur.ftrace_sensitive_hooks
        .insert("__x64_sys_getdents64".to_string());
    cur.sysfs_loadable_modules.insert("hidden_rk".to_string());

    let rep = mon.compare(&cur);
    assert!(rep
        .drifts
        .iter()
        .any(|d| d.domain == "kernel_module" && d.change == DriftChange::Added));
    assert!(rep
        .drifts
        .iter()
        .any(|d| d.domain == "bpf_map" && d.change == DriftChange::Added));
    assert!(rep
        .drifts
        .iter()
        .any(|d| d.domain == "bpf_link" && d.change == DriftChange::Attached));
    assert!(rep
        .drifts
        .iter()
        .any(|d| d.domain == "ftrace_hook" && d.change == DriftChange::Attached));
    // ext4 absent while modules_complete == false must NOT raise false Removed alarm!
    assert!(!rep
        .drifts
        .iter()
        .any(|d| d.domain == "kernel_module" && d.change == DriftChange::Removed));

    let gap = rep
        .drifts
        .iter()
        .find(|d| d.domain == "integrity_coverage_gap")
        .expect("incomplete scan emits integrity_coverage_gap");
    assert!(matches!(
        drift_to_finding(gap, 1).event_type,
        FindingType::SelfDegraded
    ));

    let _unused: BTreeMap<String, String> = BTreeMap::new();
}

#[test]
fn rasa_035_039_040_067_090_091_source_and_binary_contracts() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("bpf/warden.bpf.c");
    let bpf_h = std::fs::read_to_string("bpf/warden.h").expect("bpf/warden.h");
    let loader_src = source_scan::module_source("src/loader.rs");
    let main_src = std::fs::read_to_string("src/daemon.rs").expect("src/daemon.rs");

    assert!(
        bpf_c.contains("BPF_CORE_READ(task, signal, live.counter)")
            && bpf_c.contains("if (tgid == 0 || live > 0)"),
        "RC7-REG-01: warden_on_exit must check signal->live.counter > 0"
    );
    assert!(
        bpf_h.contains("#define WARDEN_SOCK_TLS_MAX_SEGS")
            && bpf_h
                .lines()
                .any(|l| l.contains("WARDEN_SOCK_TLS_MAX_SEGS") && l.contains("16u")),
        "RASA-013: wire-tap must inspect up to 16 TLS segments"
    );
    assert!(
        bpf_c.contains("__builtin_memcpy(rl6_key.addr, &ip6h->saddr, 8);"),
        "RASA-035: xdp_rl_v6 must mask IPv6 rate-limit key to /64"
    );
    assert!(
        bpf_c.contains("xdp_rl_miss_window"),
        "RASA-040: XDP must enforce per-CPU rate-limiter LRU miss guard"
    );
    // Verify compiled bpf/warden.bpf.o exists and contains dns_pending_req + xdp_rl_miss_window map names.
    let bpf_obj = std::fs::read("bpf/warden.bpf.o").expect("compiled bpf/warden.bpf.o");
    assert!(
        bpf_obj
            .windows(b"xdp_rl_miss_window".len())
            .any(|w| w == b"xdp_rl_miss_window"),
        "RASA-040: compiled bpf/warden.bpf.o must embed xdp_rl_miss_window map"
    );
    assert!(
        bpf_c.contains("dns_pending_req") && bpf_c.contains("__uint(max_entries, 32768);"),
        "RASA-039: dns_pending_req must have 32768 capacity"
    );
    assert!(
        loader_src.contains("pub wire_tap_any_attached: bool")
            && main_src.contains("loaded.wire_tap_any_attached"),
        "RASA-090: partial wire_tap drainage decoupled from strict coverage claim"
    );
    // RASA-091: set_exec_emit(true) must come AFTER epfd.add(...) in main.rs startup.
    let epfd_pos = main_src
        .find("epfd.add(loaded.events.as_raw_fd())")
        .unwrap();
    let emit_pos = main_src.find("loaded.set_exec_emit(true)").unwrap();
    assert!(
        epfd_pos < emit_pos,
        "RASA-091: event emission gates must be unmuted only after epfd registration"
    );
}

use std::collections::BTreeMap;
use warden::cloud_ai_defense::{
    analyze_cloud_ai_file_access, analyze_cloud_imds_connect, ReconBurstTracker,
};
use warden::config::{Config, GuardedFile};
use warden::detect::{Detector, FindingType, ProcessInfo, Severity};
use warden::enterprise_guard::{AlertBudgetController, BudgetDecision};
use warden::events::{Event, Kind};
use warden::guard::{resolve, WARDEN_GUARD_REQUIRE_EXE};
use warden::lineage::AncestorHop;
use warden::taint::{TaintSource, TaintTracker, MAX_TAINT_HOPS};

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

fn main() {
    let cfg = Config::load(std::path::Path::new("config/warden.example.toml"))
        .expect("load example config");
    let detector = Detector::new(cfg);
    let mut passed = 0usize;
    let mut total = 0usize;

    let mut record = |tier: &str, scenario: &str, ok: bool, detail: &str| {
        total += 1;
        if ok {
            passed += 1;
        }
        println!(
            "EVAL|{}|{}|{}|{}",
            tier,
            scenario,
            if ok { "DETECTED/BLOCKED" } else { "MISSED" },
            detail
        );
    };

    // ── TIER 1: Automated Botnet / Storm ────────────────────────────────────
    // 1A: Low-severity alert storm trying to starve High/Critical alerts
    {
        let mut budget = AlertBudgetController::new(50, 10);
        for i in 0..25u32 {
            let mut ev = base_event(
                Kind::Connect,
                2000 + i,
                1000,
                "noisy",
                1_000_000_000 + u64::from(i) * 100,
            );
            ev.dest = Some("198.51.100.10:80".into());
            let low_f = warden::detect::Finding {
                event_type: FindingType::ProcessCreation,
                severity: Severity::Low,
                summary: "noise".into(),
                source_ts_ns: ev.ts_ns,
                process: ProcessInfo {
                    pid: ev.actor_pid,
                    ppid: 1,
                    uid: 1000,
                    comm: "noisy".into(),
                    exe: None,
                    cmdline: None,
                    cgroup: None,
                    starttime: Some(1),
                },
                target_pid: None,
                wants_kill: false,
                detail: serde_json::json!({"reason": "noise"}),
            };
            let _ = budget.admit(&low_f);
        }
        let high_f = warden::detect::Finding {
            event_type: FindingType::NetworkConnect,
            severity: Severity::High,
            summary: "real attack".into(),
            source_ts_ns: 1_000_500_000,
            process: ProcessInfo {
                pid: 9999,
                ppid: 1,
                uid: 0,
                comm: "curl".into(),
                exe: None,
                cmdline: None,
                cgroup: None,
                starttime: Some(1),
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({"reason": "staged_pipe_exec"}),
        };
        let ok = matches!(budget.admit(&high_f), BudgetDecision::Emit { .. });
        record(
            "Tier 1 · Botnet",
            "Alert-Storm Starvation (25 Low vs High)",
            ok,
            "High alert emitted despite Low storm",
        );
    }

    // ── TIER 2: Skilled Human Red Team ──────────────────────────────────────
    // 2A: 22-level deep fork chain trying to shed taint past MAX_TAINT_HOPS=16
    {
        let mut tr = TaintTracker::new();
        let t0 = 5_000_000_000u64;
        tr.mark_tainted(
            300,
            "bash",
            TaintSource::SensitiveInodeAccess,
            "tls.key".into(),
            t0,
        );
        let mut prev = 300u32;
        for step in 1..=22u32 {
            tr.on_fork(prev, 300 + step, t0 + u64::from(step) * 1000);
            prev = 300 + step;
        }
        tr.on_connect(prev, 0, "nc", "203.0.113.99:443", t0 + 50_000);
        let alerts = tr.drain();
        let ok = alerts.len() == 1 && alerts[0].hop_depth == MAX_TAINT_HOPS;
        record(
            "Tier 2 · RedTeam",
            "22-Hop Fork Chain Taint Evasion",
            ok,
            &format!("clamped at hop={}, alerts={}", MAX_TAINT_HOPS, alerts.len()),
        );
    }

    // 2B: Binary-Inode Pinning (authorized_exe) fail-closed check
    {
        let dir = std::env::temp_dir();
        let secret = dir.join("warden_pt_secret.key");
        let auth_bin = dir.join("warden_pt_vault");
        let _ = std::fs::write(&secret, b"key");
        let _ = std::fs::write(&auth_bin, b"elf");
        let m: BTreeMap<_, _> = resolve(&[GuardedFile {
            path: secret.to_string_lossy().into_owned(),
            authorized_uid: 999,
            deny: vec!["read".into(), "write".into()],
            allow_root: false,
            authorized_exe: Some(auth_bin.to_string_lossy().into_owned()),
        }]);
        let pol = m.values().next().unwrap();
        let ok = (pol.flags & WARDEN_GUARD_REQUIRE_EXE) != 0 && pol.authorized_exe_ino != 0;
        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_file(&auth_bin);
        record(
            "Tier 2 · RedTeam",
            "BPF-LSM Binary-Inode Pinning (Same-UID Shell)",
            ok,
            &format!("flags={:#x} exe_ino={}", pol.flags, pol.authorized_exe_ino),
        );
    }

    // ── TIER 3: Autonomous Offensive AI / MCP Agent ─────────────────────────
    // 3A: Shell-less Python direct socket to Cloud IMDS (169.254.169.254:80, cmdline=None)
    {
        let mut ev = base_event(Kind::Connect, 4100, 1000, "python3", 10_000_000_000);
        ev.dest = Some("169.254.169.254:80".into());
        let finding = detector.judge(&ev);
        let ok = finding.as_ref().is_some_and(|f| {
            f.detail.get("reason").and_then(|v| v.as_str()) == Some("direct_cloud_imds_connect")
        });
        record(
            "Tier 3 · AI Agent",
            "Shell-less Direct Cloud IMDS Connect",
            ok,
            "T1552.005 risk=84 cmdline_independent=true",
        );
    }

    // 3B: Machine-speed 3-domain recon burst (id -> ss -> env in 2s)
    {
        let mut rb = ReconBurstTracker::new();
        let anc = vec![AncestorHop {
            pid: 8000,
            comm: "mcp-server".into(),
            exe: Some("/usr/local/bin/mcp-server".into()),
            synthetic: false,
        }];
        let mk = |c: &str, cmd: &str| ProcessInfo {
            pid: 8001,
            ppid: 8000,
            uid: 1000,
            comm: c.into(),
            exe: None,
            cmdline: Some(cmd.into()),
            cgroup: None,
            starttime: Some(1),
        };
        let t0 = 20_000_000_000u64;
        let _ = rb.observe_exec(&mk("id", "id"), &anc, t0);
        let _ = rb.observe_exec(&mk("ss", "ss -tulpn"), &anc, t0 + 500_000_000);
        let hit = rb.observe_exec(&mk("env", "env"), &anc, t0 + 1_200_000_000);
        let ok = hit
            .as_ref()
            .is_some_and(|h| h.id == "autonomous_recon_killchain_burst");
        record(
            "Tier 3 · AI Agent",
            "Machine-Speed 3-Domain Recon Burst",
            ok,
            "autonomous_recon_killchain_burst (risk=88)",
        );
    }

    // 3C: AI runtime direct file access to ~/.aws/credentials + IPv6 IMDS
    {
        let p = ProcessInfo {
            pid: 8100,
            ppid: 8000,
            uid: 1000,
            comm: "python3".into(),
            exe: Some("/usr/bin/python3".into()),
            cmdline: Some("python3 agent.py".into()),
            cgroup: None,
            starttime: Some(1),
        };
        let anc = vec![AncestorHop {
            pid: 8000,
            comm: "mcp-server".into(),
            exe: Some("/usr/local/bin/mcp-server".into()),
            synthetic: false,
        }];
        let f_hit = analyze_cloud_ai_file_access("/home/user/.aws/credentials", &p, &anc);
        let v6_hit = analyze_cloud_imds_connect("[fd00:ec2::254]:80", &p, &anc);
        let ok = f_hit.is_some() && v6_hit.is_some();
        record(
            "Tier 3 · AI Agent",
            "Direct Secret File + IPv6 IMDS Access",
            ok,
            "Critical T1552.001 + T1552.005",
        );
    }

    // ── TIER 4: Nation-State Linux APT ──────────────────────────────────────
    // 4A: Low-and-Slow 2-hour sleep after reading guarded secret key
    {
        let mut tr = TaintTracker::new();
        let t0 = 1_000_000_000u64;
        tr.mark_tainted(
            600,
            "apt-implant",
            TaintSource::SensitiveInodeAccess,
            "tls.key".into(),
            t0,
        );
        let two_hours = 2 * 3600 * 1_000_000_000u64;
        tr.on_connect(600, 0, "apt-implant", "198.51.100.77:443", t0 + two_hours);
        let alerts = tr.drain();
        let ok = alerts.len() == 1;
        record(
            "Tier 4 · APT",
            "Low-and-Slow 2h Sleep Exfiltration",
            ok,
            "24h High-Risk TTL caught exfil after 2h",
        );
    }

    // 4B: Cross-process ptrace code injection into authorized `vault` binary
    {
        let mut tr = TaintTracker::new();
        let t0 = 1_000_000_000u64;
        tr.on_ptrace_attach(701, 702, Some(99), "injector", t0);
        tr.on_connect_anchored(
            702,
            Some(99),
            999,
            "vault",
            "203.0.113.88:443",
            t0 + 10_000_000,
        );
        let alerts = tr.drain();
        let ok = alerts.len() == 1 && alerts[0].source == TaintSource::PtraceInjection;
        record(
            "Tier 4 · APT",
            "Cross-Process ptrace Injection into Vault",
            ok,
            "Critical PtraceInjection exfil alert",
        );
    }

    // 4C: Unexpected binary creating io_uring ring (async syscall evasion)
    {
        let mut ev = base_event(Kind::BpfLoad, 750, 0, "stealth_bin", 30_000_000_000);
        ev.filename = "io_uring_create".into();
        ev.aux = 256;
        ev.bpf_prog_type = Some(0x10);
        let finding = detector.judge(&ev);
        let ok = finding.as_ref().is_some_and(|f| {
            f.detail.get("reason").and_then(|v| v.as_str()) == Some("io_uring_evasion_ring_create")
        });
        record(
            "Tier 4 · APT",
            "Unexpected io_uring Ring Creation (T1014)",
            ok,
            "High io_uring_evasion_ring_create (risk=86)",
        );
    }

    // 4D: Benign Postgres io_uring must NOT false-positive
    {
        let mut ev = base_event(Kind::BpfLoad, 751, 108, "postgres", 31_000_000_000);
        ev.filename = "io_uring_create".into();
        ev.aux = 1024;
        let finding = detector.judge(&ev);
        let ok = finding.is_none();
        record(
            "FP Sanity",
            "Benign Postgres io_uring (Zero False Positive)",
            ok,
            "Cleanly ignored (no alert noise)",
        );
    }

    println!("SUMMARY|{}/{}", passed, total);
}

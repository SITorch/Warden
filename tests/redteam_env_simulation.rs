use std::time::Instant;

use warden::config::Config;
use warden::detect::{Detector, Finding, Severity};
use warden::events::{CredChange, Event, Kind, Protocol, SignalDelivery};

fn base_event(kind: Kind, pid: u32, comm: &str, filename: &str, ts_ns: u64) -> Event {
    Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 0,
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

fn summarize(label: &str, findings: &[Finding]) {
    if findings.is_empty() {
        println!("[MISSED ] {label} => 0 findings");
        return;
    }
    let max_sev = findings
        .iter()
        .map(|f| format!("{:?}", f.severity))
        .collect::<Vec<_>>()
        .join(",");
    let types = findings
        .iter()
        .map(|f| format!("{:?}", f.event_type))
        .collect::<Vec<_>>()
        .join(",");
    let any_kill = findings.iter().any(|f| f.wants_kill);
    println!(
        "[CAUGHT ] {label} => count={} sev=[{max_sev}] types=[{types}] wants_kill={any_kill} | first=\"{}\"",
        findings.len(),
        findings[0].summary
    );
}

#[test]
fn redteam_four_sector_simulation_and_fp_audit() {
    let mut cfg = Config::safe_default();
    // Configure canary file for enterprise/fintech ransomware test
    cfg.file_rules
        .watch_names
        .push("/var/lib/fintech/.warden_canary_ledger.dat".to_string());
    let det = Detector::new(cfg);

    let mut ts = 1_000_000_000u64;
    let mut next_ts = |step_ms: u64| {
        ts += step_ms * 1_000_000;
        ts
    };

    println!("\n================ WARDEN v5 RED-TEAM & MULTI-SECTOR SIMULATION ================");

    // -------------------------------------------------------------------------
    // SECTOR 1: CRYPTO EXCHANGE / TRADING INFRASTRUCTURE
    // -------------------------------------------------------------------------
    println!("\n--- [SECTOR 1: CRYPTO EXCHANGE / HOT-WALLET & MATCHING ENGINE] ---");

    // 1A: Attacker attempts ptrace on protected signing daemon (PID 2001)
    let mut e_ptrace = base_event(Kind::Ptrace, 9101, "gdb", "/usr/bin/gdb", next_ts(10));
    e_ptrace.target_pid = 2001;
    e_ptrace.aux = 0x10; // PTRACE_ATTACH / READ
    let f1a = det.judge_and_drain(&e_ptrace);
    summarize("1A Exchange: ptrace against hot-wallet signer", &f1a);

    // 1B: Attacker attempts SIGKILL takedown against Warden/protected daemon
    let mut e_kill = base_event(Kind::Signal, 9102, "kill", "/usr/bin/kill", next_ts(10));
    e_kill.target_pid = 2001;
    e_kill.aux = 9; // SIGKILL
    e_kill.signal_delivery = Some(SignalDelivery::User);
    let f1b = det.judge_and_drain(&e_kill);
    summarize("1B Exchange: SIGKILL takedown of protected daemon", &f1b);

    // 1C: Fileless shellcode staging (anonymous RWX mprotect) + io_uring SQPOLL + C2 dial-out
    let pid_c2 = 9103;
    let mut f1c_all = Vec::new();
    let e_exec = base_event(
        Kind::Exec,
        pid_c2,
        "memfd:payload",
        "/memfd:payload",
        next_ts(10),
    );
    f1c_all.extend(det.judge_and_drain(&e_exec));

    let mut e_rwx = base_event(Kind::Mprotect, pid_c2, "memfd:payload", "", next_ts(10));
    e_rwx.aux = 0x7; // PROT_READ | PROT_WRITE | PROT_EXEC
    f1c_all.extend(det.judge_and_drain(&e_rwx));

    let mut e_uring = base_event(
        Kind::BpfLoad,
        pid_c2,
        "memfd:payload",
        "io_uring_create",
        next_ts(10),
    );
    e_uring.aux = 0x2; // IORING_SETUP_SQPOLL
    f1c_all.extend(det.judge_and_drain(&e_uring));

    let mut e_c2 = base_event(Kind::Connect, pid_c2, "memfd:payload", "", next_ts(10));
    e_c2.dest = Some("198.51.100.77:4444".to_string());
    e_c2.protocol = Some(Protocol::Tcp);
    f1c_all.extend(det.judge_and_drain(&e_c2));
    summarize(
        "1C Exchange: fileless memfd + RWX + io_uring SQPOLL + external C2:4444",
        &f1c_all,
    );

    // 1D: Stealthy slow C2 beacon (HTTPS port 443 from /tmp binary, single dial)
    let pid_stealth = 9104;
    let mut f1d = Vec::new();
    f1d.extend(det.judge_and_drain(&base_event(
        Kind::Exec,
        pid_stealth,
        "syncd",
        "/tmp/syncd",
        next_ts(10),
    )));
    let mut e_443 = base_event(Kind::Connect, pid_stealth, "syncd", "", next_ts(10));
    e_443.dest = Some("198.51.100.88:443".to_string());
    e_443.protocol = Some(Protocol::Tcp);
    f1d.extend(det.judge_and_drain(&e_443));
    summarize(
        "1D Exchange: stealthy /tmp/syncd masquerade + single HTTPS:443 dial",
        &f1d,
    );

    // -------------------------------------------------------------------------
    // SECTOR 2: FINTECH / PAYMENT GATEWAY (PCI-DSS)
    // -------------------------------------------------------------------------
    println!("\n--- [SECTOR 2: FINTECH / PAYMENT GATEWAY] ---");

    // 2A: Privilege escalation (UID 1000 -> UID 0 via commit_creds)
    let mut e_privesc = base_event(Kind::Creds, 9201, "exploit", "/dev/shm/.exp", next_ts(10));
    e_privesc.creds = Some(CredChange {
        old_uid: 1000,
        new_uid: 0,
        cap_old: 0,
        cap_new: 0x3fffffffff,
        user_ns_changed: false,
            any_id_to_root: false,
            non_eff_cap_gain: false,
    });
    let f2a = det.judge_and_drain(&e_privesc);
    summarize(
        "2A FinTech: UID 1000 -> 0 kernel privesc (commit_creds)",
        &f2a,
    );

    // 2B: Stealthy systemd persistence drop
    let mut e_svc = base_event(
        Kind::Service,
        9202,
        "sh",
        "/etc/systemd/system/payment-sync.service",
        next_ts(10),
    );
    e_svc.actor_uid = 0;
    let f2b = det.judge_and_drain(&e_svc);
    summarize(
        "2B FinTech: rogue systemd unit persistence (/etc/systemd/system/...)",
        &f2b,
    );

    // 2C: Persistence via rename-into-path (/tmp/evil.service -> /etc/systemd/system/...)
    let mut e_ren_svc = base_event(
        Kind::File,
        9203,
        "mv",
        "/etc/cron.d/settlement-job",
        next_ts(10),
    );
    e_ren_svc.aux = 1; // rename
    let f2c = det.judge_and_drain(&e_ren_svc);
    summarize(
        "2C FinTech: cron persistence rename (/etc/cron.d/...)",
        &f2c,
    );

    // 2D: Reverse shell spawned by payment web worker (bash/sh exec)
    let mut e_shell = base_event(Kind::Exec, 9204, "bash", "/bin/bash", next_ts(10));
    e_shell.actor_uid = 33; // www-data
    let f2d = det.judge_and_drain(&e_shell);
    summarize("2D FinTech: web worker spawns /bin/bash", &f2d);

    // -------------------------------------------------------------------------
    // SECTOR 3: ENTERPRISE / CORPORATE SERVER
    // -------------------------------------------------------------------------
    println!("\n--- [SECTOR 3: ENTERPRISE / CORPORATE SERVER] ---");

    // 3A: Ransomware canary touch (MUST fire Critical + wants_kill)
    let mut e_canary = base_event(
        Kind::File,
        9301,
        "lockbit",
        "/var/lib/fintech/.warden_canary_ledger.dat",
        next_ts(10),
    );
    e_canary.aux = 1; // rename
    let f3a = det.judge_and_drain(&e_canary);
    summarize("3A Enterprise: ransomware canary file touched", &f3a);

    // 3B: Rapid multi-directory ransomware encryption burst (40 renames across 8 dirs)
    let pid_ransom = 9302;
    let mut f3b = Vec::new();
    f3b.extend(det.judge_and_drain(&base_event(
        Kind::Exec,
        pid_ransom,
        "cryptor",
        "/tmp/cryptor",
        next_ts(10),
    )));
    for i in 0..40 {
        let mut ef = base_event(
            Kind::File,
            pid_ransom,
            "cryptor",
            &format!("/srv/shares/dept_{}/report_{i}.docx.locked", i % 8),
            next_ts(2),
        );
        ef.aux = 1; // rename
        f3b.extend(det.judge_and_drain(&ef));
    }
    summarize(
        "3B Enterprise: rapid 40-file multi-dir .locked encryption burst",
        &f3b,
    );

    // 3C: Evasion — 500 decoy short-lived PIDs trying to evict state before attack
    let mut f3c_noise = 0usize;
    for i in 0u32..500 {
        let dp = 30_000 + i;
        let ex = base_event(Kind::Exec, dp, "true", "/usr/bin/true", next_ts(1));
        f3c_noise += det.judge_and_drain(&ex).len();
        let exi = base_event(Kind::ProcExit, dp, "true", "", next_ts(1));
        f3c_noise += det.judge_and_drain(&exi).len();
    }
    // Now fire actual malicious payload after flood
    let mut e_post_flood = base_event(
        Kind::File,
        9303,
        "encrypt",
        "/var/lib/fintech/.warden_canary_ledger.dat",
        next_ts(5),
    );
    e_post_flood.aux = 2; // unlink
    let f3c_attack = det.judge_and_drain(&e_post_flood);
    println!("          (500-PID decoy flood noise findings={f3c_noise})");
    summarize(
        "3C Enterprise: canary unlink AFTER 500-PID decoy eviction flood",
        &f3c_attack,
    );

    // -------------------------------------------------------------------------
    // SECTOR 4: DATA CENTER / CLOUD HOST & KERNEL THREATS
    // -------------------------------------------------------------------------
    println!("\n--- [SECTOR 4: DATA CENTER / CLOUD HOST & KERNEL] ---");

    // 4A: LKM Rootkit module load
    let mut e_lkm = base_event(Kind::Module, 9401, "insmod", "diamorphine", next_ts(10));
    e_lkm.actor_uid = 0;
    let f4a = det.judge_and_drain(&e_lkm);
    summarize("4A DataCenter: LKM rootkit module load (diamorphine)", &f4a);

    // 4B: Unauthorized eBPF program load (kprobe/BPF rootkit implant)
    let mut e_bpf = base_event(Kind::BpfLoad, 9402, "bpftool", "evil_kprobe", next_ts(10));
    e_bpf.actor_uid = 0;
    e_bpf.bpf_prog_type = Some(2); // BPF_PROG_TYPE_KPROBE
    let f4b = det.judge_and_drain(&e_bpf);
    summarize("4B DataCenter: unauthorized eBPF kprobe implant load", &f4b);

    // 4C: Suspicious bind/listen on unexpected high port (backdoor listener)
    let mut e_listen = base_event(Kind::Listen, 9403, "ncat", "/tmp/ncat", next_ts(10));
    e_listen.dest = Some("0.0.0.0:31337".to_string());
    let f4c = det.judge_and_drain(&e_listen);
    summarize("4C DataCenter: rogue TCP listener on 0.0.0.0:31337", &f4c);

    // 4D: Mount namespace / rogue mount (container escape / rootkit hide)
    let mut e_mnt = base_event(Kind::Mount, 9404, "mount", "/proc/1234", next_ts(10));
    e_mnt.actor_uid = 0;
    let f4d = det.judge_and_drain(&e_mnt);
    summarize(
        "4D DataCenter: suspicious mount over /proc/1234 (PID hiding)",
        &f4d,
    );

    // -------------------------------------------------------------------------
    // BENIGN PRODUCTION WORKLOADS — FALSE POSITIVE & THROUGHPUT AUDIT
    // -------------------------------------------------------------------------
    println!("\n--- [BENIGN WORKLOADS: FALSE POSITIVE & THROUGHPUT AUDIT] ---");
    let t0 = Instant::now();
    let mut benign_events = 0usize;
    let mut fp_total = 0usize;
    let mut fp_high_crit = 0usize;

    // Simulate 2,000 realistic benign operations across Exchange/FinTech/Enterprise/DC:
    // - standard system binaries (/usr/bin/python3, /usr/bin/node, /usr/sbin/nginx, /usr/bin/rsync)
    // - internal RFC1918 DB/Redis connections (10.0.1.50:5432, 10.0.1.51:6379)
    // - process fork/exit churn
    let benign_bins = [
        ("nginx", "/usr/sbin/nginx"),
        ("postgres", "/usr/bin/postgres"),
        ("order-engine", "/usr/local/bin/order-engine"),
        ("rsync", "/usr/bin/rsync"),
        ("systemd-journal", "/usr/lib/systemd/systemd-journald"),
    ];
    for i in 0u32..400 {
        let (comm, path) = benign_bins[(i as usize) % benign_bins.len()];
        let pid = 40_000 + i;
        let e1 = base_event(Kind::Exec, pid, comm, path, next_ts(1));
        let mut e2 = base_event(Kind::Connect, pid, comm, "", next_ts(1));
        e2.dest = Some(format!("10.0.1.{}:5432", 50 + (i % 10)));
        e2.protocol = Some(Protocol::Tcp);
        let e3 = base_event(Kind::ProcFork, pid, comm, "", next_ts(1));
        let e4 = base_event(Kind::File, pid, comm, "/var/log/app/access.log", next_ts(1));
        let e5 = base_event(Kind::ProcExit, pid, comm, "", next_ts(1));

        for ev in [e1, e2, e3, e4, e5] {
            benign_events += 1;
            let fs = det.judge_and_drain(&ev);
            for f in &fs {
                fp_total += 1;
                if matches!(f.severity, Severity::High | Severity::Critical) {
                    fp_high_crit += 1;
                }
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let fpr = (fp_total as f64 / benign_events as f64) * 100.0;
    println!(
        "[BENIGN ] {benign_events} mixed production events in {elapsed_ms:.2} ms ({:.0} ev/s) | total_FP={fp_total} ({fpr:.3}%), high/crit_FP={fp_high_crit}",
        benign_events as f64 / (elapsed_ms / 1000.0)
    );
    println!("============================================================================\n");
}

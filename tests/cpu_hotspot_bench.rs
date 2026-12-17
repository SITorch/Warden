use std::time::Instant;
use warden::binary_provenance::BinaryProvenanceEngine;
use warden::config::Config;
use warden::detect::Detector;
use warden::events::{Event, Kind};
use warden::kernel_integrity::KernelIntegrityMonitor;
use warden::socket_coverage::SocketCoverageMonitor;

fn get_cpu_ms() -> (f64, f64) {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        let user = ru.ru_utime.tv_sec as f64 * 1000.0 + ru.ru_utime.tv_usec as f64 / 1000.0;
        let sys = ru.ru_stime.tv_sec as f64 * 1000.0 + ru.ru_stime.tv_usec as f64 / 1000.0;
        (user, sys)
    }
}

fn make_event(kind: Kind, pid: u32, comm: &str) -> Event {
    Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: 0,
        ts_ns: 0,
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
#[ignore]
fn measure_baseline_hotspots() {
    println!("\n================ BASELINE CPU PROFILE (RELEASE) ================");

    // 1. Measure poll_suid_cap_inventory() (runs every 10s in main loop!)
    let mut prov = BinaryProvenanceEngine::new();
    let _ = prov.poll_suid_cap_inventory(); // baseline capture
    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for _ in 0..5 {
        let _ = prov.poll_suid_cap_inventory();
    }
    let wall = t0.elapsed().as_secs_f64() * 1000.0 / 5.0;
    let (u1, s1) = get_cpu_ms();
    let cpu_per_call = ((u1 - u0) + (s1 - s0)) / 5.0;
    println!(
        "[1] poll_suid_cap_inventory() [every 10s]: wall={wall:.2} ms, cpu={cpu_per_call:.2} ms (user={:.2}, sys={:.2}) => {:.2}% of 1 vCPU",
        (u1 - u0) / 5.0,
        (s1 - s0) / 5.0,
        cpu_per_call / 10000.0 * 100.0
    );

    // 2. Measure kernel_integrity.poll_live() (runs every 10s)
    let mut ki = KernelIntegrityMonitor::new();
    let _ = ki.poll_live();
    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for _ in 0..5 {
        let _ = ki.poll_live();
    }
    let wall = t0.elapsed().as_secs_f64() * 1000.0 / 5.0;
    let (u1, s1) = get_cpu_ms();
    let cpu_per_call = ((u1 - u0) + (s1 - s0)) / 5.0;
    println!(
        "[2] kernel_integrity.poll_live() [every 10s]: wall={wall:.2} ms, cpu={cpu_per_call:.2} ms (user={:.2}, sys={:.2}) => {:.2}% of 1 vCPU",
        (u1 - u0) / 5.0,
        (s1 - s0) / 5.0,
        cpu_per_call / 10000.0 * 100.0
    );

    // 3. Measure socket_coverage.poll_live() (runs every 10s)
    let mut sc = SocketCoverageMonitor::new();
    let _ = sc.poll_live(1_000_000);
    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for i in 0..5 {
        let _ = sc.poll_live((i + 2) * 1_000_000);
    }
    let wall = t0.elapsed().as_secs_f64() * 1000.0 / 5.0;
    let (u1, s1) = get_cpu_ms();
    let cpu_per_call = ((u1 - u0) + (s1 - s0)) / 5.0;
    println!(
        "[3] socket_coverage.poll_live() [every 10s]: wall={wall:.2} ms, cpu={cpu_per_call:.2} ms (user={:.2}, sys={:.2}) => {:.2}% of 1 vCPU",
        (u1 - u0) / 5.0,
        (s1 - s0) / 5.0,
        cpu_per_call / 10000.0 * 100.0
    );

    // 4. Measure Detector::judge_and_drain() on realistic soak workload mix (10,000 events)
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 100;
    let det = Detector::new(cfg);
    let self_pid = std::process::id();

    let mut events = Vec::with_capacity(10_000);
    for i in 0..625u64 {
        let base_ts = (i + 1) * 200_000_000;
        for k in 0..4 {
            let mut e = make_event(Kind::Exec, self_pid, "bash");
            e.ts_ns = base_ts + k * 1000;
            e.filename = "/usr/bin/bash".into();
            events.push(e);
        }
        for k in 0..4u32 {
            let mut e = make_event(Kind::File, self_pid, "mv");
            e.ts_ns = base_ts + 10_000 + (k as u64) * 1000;
            e.aux = k;
            e.filename = format!("/tmp/warden-soak-f{}", i % 64);
            events.push(e);
        }
        for k in 0..2 {
            let mut e = make_event(Kind::Connect, self_pid, "bash");
            e.ts_ns = base_ts + 20_000 + k * 1000;
            e.dest = Some("127.0.0.1:22".into());
            events.push(e);
        }
        for k in 0..2 {
            let mut e = make_event(Kind::ConnectResult, self_pid, "bash");
            e.ts_ns = base_ts + 30_000 + k * 1000;
            e.dest = Some("127.0.0.1:22".into());
            events.push(e);
        }
        for k in 0..4 {
            let mut e = make_event(Kind::ProcExit, self_pid, "bash");
            e.ts_ns = base_ts + 40_000 + k * 1000;
            events.push(e);
        }
    }

    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    let mut total_findings = 0usize;
    for e in &events {
        total_findings += det.judge_and_drain(e).len();
    }
    let wall = t0.elapsed().as_secs_f64() * 1000.0;
    let (u1, s1) = get_cpu_ms();
    let cpu_total = (u1 - u0) + (s1 - s0);
    let us_per_event = (cpu_total * 1000.0) / events.len() as f64;
    let eps = events.len() as f64 / (cpu_total / 1000.0);
    let (hits, fetches, failed) = det.enrichment_counts();
    println!(
        "[4] judge_and_drain (10,000 soak events): wall={wall:.2} ms, cpu={cpu_total:.2} ms (user={:.2}, sys={:.2}) | {:.1} us/event ({:.0} ev/s) | enrich hits={hits} fetches={fetches} failed={failed} findings={total_findings}",
        u1 - u0,
        s1 - s0,
        us_per_event,
        eps
    );
    println!(
        "    At 80 ev/s soak rate => {:.2}% of 1 vCPU; at 1,000 ev/s => {:.2}% of 1 vCPU",
        (us_per_event * 80.0) / 10_000.0,
        (us_per_event * 1000.0) / 10_000.0,
    );
    println!("================================================================\n");
}

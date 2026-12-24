use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use warden::binary_provenance::BinaryProvenanceEngine;
use warden::bridge::{BridgeClient, Outcome, Record};
use warden::config::Config;
use warden::detect::Detector;
use warden::events::{Event, Kind};

fn get_cpu_ms() -> (f64, f64) {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        let user = ru.ru_utime.tv_sec as f64 * 1000.0 + ru.ru_utime.tv_usec as f64 / 1000.0;
        let sys = ru.ru_stime.tv_sec as f64 * 1000.0 + ru.ru_stime.tv_usec as f64 / 1000.0;
        (user, sys)
    }
}

fn read_rss_kb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn make_event(kind: Kind, pid: u32, comm: &str, ts_ns: u64) -> Event {
    Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 0,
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

fn spawn_mock_http_server(
    keep_alive: bool,
    total_reqs: usize,
) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);

    let handle = thread::spawn(move || {
        let mut served = 0usize;
        let resp: &[u8] = if keep_alive {
            b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: keep-alive\r\n\r\n{\"accepted\":true}"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"accepted\":true}"
        };
        while served < total_reqs {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let _ = stream.set_nodelay(true);
            let mut buf = vec![0u8; 8192];
            loop {
                if served >= total_reqs {
                    break;
                }
                let mut total = 0usize;
                let mut hdr_end = None;
                let mut content_len = 0usize;
                loop {
                    match stream.read(&mut buf[total..]) {
                        Ok(0) | Err(_) => {
                            total = 0;
                            break;
                        }
                        Ok(n) => {
                            total += n;
                            if hdr_end.is_none() {
                                if let Some(pos) =
                                    buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    hdr_end = Some(pos + 4);
                                    let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                                    for line in head.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(he) = hdr_end {
                                if total >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                }
                if total == 0 {
                    break;
                }
                if stream.write_all(resp).is_err() {
                    break;
                }
                served += 1;
                if !keep_alive {
                    break;
                }
            }
        }
    });

    (format!("http://{addr}/ingest"), accepts, handle)
}

fn bench_bridge(keep_alive: bool, batches: usize) -> (f64, f64, usize) {
    let (url, accepts, handle) = spawn_mock_http_server(keep_alive, batches);
    let cfg: warden::config::Bridge = toml::from_str(&format!(
        "url = \"{url}\"\napi_key = \"test-api-key-bench\"\ntimeout_ms = 2000\n"
    ))
    .unwrap();
    let client = BridgeClient::new(cfg).unwrap();
    let rec = Record {
        event_id: "evt-bench-1".into(),
        body: r#"{"event_id":"evt-bench-1","event_type":"endpoint:exec","severity":"low"}"#.into(),
    };
    let batch = vec![rec; 8];

    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for _ in 0..batches {
        assert!(matches!(client.deliver_batch(&batch), Outcome::Delivered));
    }
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (u1, s1) = get_cpu_ms();
    drop(client);
    let _ = handle.join();
    (
        wall_ms,
        (u1 - u0) + (s1 - s0),
        accepts.load(Ordering::Relaxed),
    )
}

#[test]
#[ignore = "performance benchmark: run explicitly with --ignored=full_phase2_benchmark_and_verification"]
fn full_phase2_benchmark_and_verification() {
    println!("\n================ PHASE 1 + PHASE 2 FULL BENCHMARK (RELEASE) ================");

    // 1. SUID/Cap inventory poll
    let mut prov = BinaryProvenanceEngine::new();
    let _ = prov.poll_suid_cap_inventory();
    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for _ in 0..5 {
        let _ = prov.poll_suid_cap_inventory();
    }
    let wall = t0.elapsed().as_secs_f64() * 1000.0 / 5.0;
    let (u1, s1) = get_cpu_ms();
    let cpu = ((u1 - u0) + (s1 - s0)) / 5.0;
    println!("[1] poll_suid_cap_inventory [every 10s]: wall={wall:.2} ms, cpu={cpu:.2} ms");

    // 2. 20,000 short-lived PID churn (O(N^2) fix + active ProcExit RAM reclamation)
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 5_000;
    let det = Detector::new(cfg);
    let (rss0, hwm0) = read_rss_kb();
    let (u0, s0) = get_cpu_ms();
    let t0 = Instant::now();
    for i in 0..20_000u32 {
        let pid = 100_000 + i;
        let base_ts = (i as u64 + 1) * 1_000_000;
        let mut e1 = make_event(Kind::Exec, pid, "curl", base_ts);
        e1.filename = "/usr/bin/curl".into();
        let _ = det.judge_and_drain(&e1);

        let mut e2 = make_event(Kind::File, pid, "curl", base_ts + 10_000);
        e2.filename = "/tmp/soak-work".into();
        let _ = det.judge_and_drain(&e2);

        let e3 = make_event(Kind::ProcExit, pid, "curl", base_ts + 20_000);
        let _ = det.judge_and_drain(&e3);
    }
    let churn_wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (u1, s1) = get_cpu_ms();
    let (rss1, hwm1) = read_rss_kb();
    let _ = det.enrichment_counts();
    println!(
        "[2] 20,000 short-lived PID churn (60,000 events): wall={churn_wall_ms:.2} ms, cpu={:.2} ms (user={:.2}, sys={:.2}) | VmRSS {} KB -> {} KB (delta {:+} KB) | VmHWM {} KB -> {} KB",
        (u1 - u0) + (s1 - s0),
        u1 - u0,
        s1 - s0,
        rss0,
        rss1,
        rss1 as i64 - rss0 as i64,
        hwm0,
        hwm1
    );

    // 3. Bridge HTTP/1.1 Keep-Alive vs Connection: close (500 batches of 8 findings = 4,000 findings)
    let (wall_close, cpu_close, accepts_close) = bench_bridge(false, 500);
    let (wall_ka, cpu_ka, accepts_ka) = bench_bridge(true, 500);
    assert_eq!(
        accepts_close, 500,
        "Connection: close must open 500 TCP sockets"
    );
    assert_eq!(
        accepts_ka, 1,
        "HTTP/1.1 Keep-Alive must reuse 1 single TCP socket across all 500 batches"
    );
    println!("[3] BridgeClient (500 batches / 4,000 findings):");
    println!(
        "    Connection: close      => wall={wall_close:.2} ms, cpu={cpu_close:.2} ms, tcp_handshakes={accepts_close}"
    );
    println!(
        "    HTTP/1.1 Keep-Alive    => wall={wall_ka:.2} ms, cpu={cpu_ka:.2} ms, tcp_handshakes={accepts_ka} ({:.1}x faster wall, {:.1}% less CPU)",
        wall_close / wall_ka.max(0.01),
        (1.0 - cpu_ka / cpu_close.max(0.01)) * 100.0
    );

    // 4. Verify transparent single-reconnect when server drops an idle keep-alive socket
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // First connection: answer 1st request with keep-alive, then immediately drop socket!
        let (mut s1, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = s1.read(&mut buf);
        let _ = s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: keep-alive\r\n\r\n{\"accepted\":true}");
        drop(s1);
        // Second connection: client must transparently reconnect and succeed!
        let (mut s2, _) = listener.accept().unwrap();
        let _ = s2.read(&mut buf);
        let _ = s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"accepted\":true}");
    });
    let cfg: warden::config::Bridge = toml::from_str(&format!(
        "url = \"http://{addr}/ingest\"\napi_key = \"test-api-key-reconnect\"\ntimeout_ms = 2000\n"
    ))
    .unwrap();
    let client = BridgeClient::new(cfg).unwrap();
    let rec = Record {
        event_id: "evt-reconn".into(),
        body: r#"{"event_id":"evt-reconn"}"#.into(),
    };
    assert!(matches!(client.deliver(&rec), Outcome::Delivered));
    thread::sleep(std::time::Duration::from_millis(20));
    assert!(matches!(client.deliver(&rec), Outcome::Delivered));
    let _ = server.join();
    println!("[4] Keep-Alive idle-socket drop => transparent single-reconnect PASSED");

    // 5. Verify RFC 9112 chunked response WITH trailer headers cleanly reuses the same keep-alive socket
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let accepts2 = Arc::new(AtomicUsize::new(0));
    let accepts2_bg = Arc::clone(&accepts2);
    let server2 = thread::spawn(move || {
        let (mut s, _) = listener2.accept().unwrap();
        accepts2_bg.fetch_add(1, Ordering::Relaxed);
        let mut buf = [0u8; 4096];
        for _ in 0..2 {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            let chunked_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n11\r\n{\"accepted\":true}\r\n0\r\nX-Trailer: verified\r\n\r\n";
            s.write_all(chunked_resp).unwrap();
        }
    });
    let cfg2: warden::config::Bridge = toml::from_str(&format!(
        "url = \"http://{addr2}/ingest\"\napi_key = \"test-api-key-chunked\"\ntimeout_ms = 2000\n"
    ))
    .unwrap();
    let client2 = BridgeClient::new(cfg2).unwrap();
    assert!(matches!(client2.deliver(&rec), Outcome::Delivered));
    assert!(matches!(client2.deliver(&rec), Outcome::Delivered));
    drop(client2);
    let _ = server2.join();
    assert_eq!(
        accepts2.load(Ordering::Relaxed),
        1,
        "Chunked response with trailers must reuse the same TCP socket"
    );
    println!("[5] Keep-Alive chunked + trailer framing => 1 TCP accept across 2 requests PASSED");
    println!("============================================================================\n");
}

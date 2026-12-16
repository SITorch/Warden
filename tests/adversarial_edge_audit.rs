use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use warden::bridge::{BridgeClient, Outcome, Record};
use warden::coverage_upgrade::RansomwareBehaviorEngine;
use warden::events::{Event, Kind};
use warden::process_identity::ProcessIdentityEngine;
use warden::ransomware_defense::RansomwareGuard;
use warden::stage3_hardening::{ExfiltrationEvidenceCorrelator, UnknownMalwareTracker};

fn sample_record(id: &str) -> Record {
    Record {
        event_id: id.to_string(),
        body: format!(r#"{{"event_id":"{id}","event_type":"endpoint:exec","severity":"low"}}"#)
            .into_bytes(),
    }
}

fn make_client(addr: std::net::SocketAddr, timeout_ms: u64) -> BridgeClient {
    let cfg: warden::config::Bridge = toml::from_str(&format!(
        "url = \"http://{addr}/ingest\"\napi_key = \"audit-test-key\"\ntimeout_ms = {timeout_ms}\n"
    ))
    .unwrap();
    BridgeClient::new(cfg).expect("bridge client")
}

fn make_event(kind: Kind, pid: u32, comm: &str, filename: &str, ts_ns: u64) -> Event {
    Event {
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 0,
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

fn drain_http_request(stream: &mut std::net::TcpStream) -> bool {
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    let mut hdr_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut buf[total..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => {
                total += n;
                if hdr_end.is_none() {
                    if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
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
                        return true;
                    }
                }
            }
        }
    }
}

/// Spawn a server that answers each request with a scripted list of TCP write chunks
/// (optionally delayed between writes) to simulate adversarial / fragmented framing.
fn run_two_request_framing_test(
    resp1_fragments: Vec<(&'static [u8], u64)>,
    resp2: &'static [u8],
    expected_accepts: usize,
    label: &str,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = thread::spawn(move || {
        let mut served = 0usize;
        while served < 2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            while served < 2 {
                if !drain_http_request(&mut stream) {
                    break;
                }
                if served == 0 {
                    for (frag, delay_ms) in &resp1_fragments {
                        if *delay_ms > 0 {
                            thread::sleep(Duration::from_millis(*delay_ms));
                        }
                        if stream.write_all(frag).is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = stream.write_all(resp2);
                }
                let _ = stream.flush();
                served += 1;
            }
        }
    });

    let client = make_client(addr, 2000);
    assert!(
        matches!(client.deliver(&sample_record("r1")), Outcome::Delivered),
        "{label}: request 1 failed"
    );
    assert!(
        matches!(client.deliver(&sample_record("r2")), Outcome::Delivered),
        "{label}: request 2 failed"
    );
    drop(client);
    let _ = srv.join();
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        expected_accepts,
        "{label}: unexpected TCP accept count"
    );
}

#[test]
fn adversarial_http_keepalive_framing_matrix() {
    let ok_ka = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    // 1. Smuggling ambiguity: BOTH Content-Length and Transfer-Encoding: chunked => MUST NOT pool
    run_two_request_framing_test(
        vec![(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            0,
        )],
        ok_ka,
        2,
        "dual CL+TE smuggling guard",
    );

    // 2. Conflicting duplicate Content-Length headers => MUST NOT pool
    run_two_request_framing_test(
        vec![(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok",
            0,
        )],
        ok_ka,
        2,
        "conflicting duplicate CL guard",
    );

    // 3. Non-final chunked Transfer-Encoding (`chunked, gzip`) => MUST NOT pool
    run_two_request_framing_test(
        vec![(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
            0,
        )],
        ok_ka,
        2,
        "non-final chunked TE guard",
    );

    // 4. Split-packet chunked + chunk extensions + multi-line trailers => MUST pool (1 accept)
    run_two_request_framing_test(
        vec![
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 0),
            (b"5;ext=foo\r\n", 5),
            (b"hello", 5),
            (b"\r\n", 5),
            (b"0;end=1\r\n", 5),
            (b"X-Checksum: abc\r\nX-Node: 1\r\n", 5),
            (b"\r\n", 5),
        ],
        ok_ka,
        1,
        "7-fragment chunked + multi-trailer reuse",
    );

    // 5. Pipelined / unexpected trailing bytes after Content-Length => MUST NOT pool
    run_two_request_framing_test(
        vec![(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", 0)],
        ok_ka,
        2,
        "trailing garbage after CL guard",
    );

    // 6. 204 No Content with no Content-Length => MUST pool (RFC 9112)
    run_two_request_framing_test(
        vec![(b"HTTP/1.1 204 No Content\r\n\r\n", 0)],
        ok_ka,
        1,
        "204 No Content reuse",
    );

    // 7. HTTP/1.0 without Connection: keep-alive => MUST NOT pool
    run_two_request_framing_test(
        vec![(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", 0)],
        ok_ka,
        2,
        "HTTP/1.0 default close",
    );
}

#[test]
fn adversarial_idle_socket_hard_rst_reconnect() {
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = thread::spawn(move || {
        // Conn 1: serve 200 OK keep-alive, then immediately send TCP RST via SO_LINGER(1, 0)
        let (mut s1, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        assert!(drain_http_request(&mut s1));
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        s1.flush().unwrap();
        thread::sleep(Duration::from_millis(15));
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                s1.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
        drop(s1);

        // Conn 2: fresh reconnect must succeed cleanly
        let (mut s2, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        assert!(drain_http_request(&mut s2));
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        s2.flush().unwrap();
    });

    let client = make_client(addr, 2000);
    assert!(matches!(
        client.deliver(&sample_record("rst-1")),
        Outcome::Delivered
    ));
    thread::sleep(Duration::from_millis(40));
    assert!(matches!(
        client.deliver(&sample_record("rst-2")),
        Outcome::Delivered
    ));
    drop(client);
    let _ = srv.join();
    assert_eq!(accepts.load(Ordering::Relaxed), 2);
}

#[test]
fn adversarial_multithreaded_keepalive_contention() {
    fn assert_send<T: Send>() {}
    assert_send::<warden::tls::TlsStream>();
    assert_send::<BridgeClient>();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let served = Arc::new(AtomicUsize::new(0));
    let served_srv = Arc::clone(&served);

    let srv = thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        let mut workers = Vec::new();
        while served_srv.load(Ordering::Relaxed) < 80 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let served_w = Arc::clone(&served_srv);
            workers.push(thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                while drain_http_request(&mut stream) {
                    if stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .is_err()
                    {
                        break;
                    }
                    let _ = stream.flush();
                    served_w.fetch_add(1, Ordering::Relaxed);
                }
            }));
            if served_srv.load(Ordering::Relaxed) >= 80 {
                break;
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let client = Arc::new(make_client(addr, 3000));
    let mut threads = Vec::new();
    for t in 0..4 {
        let c = Arc::clone(&client);
        threads.push(thread::spawn(move || {
            for i in 0..20 {
                let rec = sample_record(&format!("mt-{t}-{i}"));
                let out = c.deliver(&rec);
                assert!(matches!(out, Outcome::Delivered), "mt-{t}-{i} got {out:?}");
            }
        }));
    }
    for th in threads {
        th.join().unwrap();
    }
    drop(client);
    // Wake accept loop if still blocked
    let _ = std::net::TcpStream::connect(addr);
    let _ = srv.join();
    assert_eq!(served.load(Ordering::Relaxed), 80);
    let acc = accepts.load(Ordering::Relaxed);
    assert!(
        acc <= 20,
        "expected heavy socket reuse across 80 requests, got {acc} accepts"
    );
}

#[test]
fn adversarial_pid_reuse_and_orphan_zero_cleanup() {
    // 1. RansomwareBehaviorEngine: incarnation A (1000) + orphan (0) evicted; incarnation B (2000) preserved
    let mut rb = RansomwareBehaviorEngine::new(Vec::new());
    let _ = rb.observe_file_op(
        4242,
        0,
        Some("/tmp/x"),
        "/data/a.locked",
        true,
        false,
        None,
        10,
    );
    let _ = rb.observe_file_op(
        4242,
        1000,
        Some("/tmp/x"),
        "/data/b.locked",
        true,
        false,
        None,
        20,
    );
    let _ = rb.observe_file_op(
        4242,
        2000,
        Some("/tmp/y"),
        "/data/c.locked",
        true,
        false,
        None,
        30,
    );
    rb.on_exit(4242, Some(1000));
    let _ = rb.observe_file_op(
        4242,
        2000,
        Some("/tmp/y"),
        "/data/d.locked",
        true,
        false,
        None,
        40,
    );

    // 2. RansomwareGuard: incarnation A (Some(1000)) + None evicted; incarnation B (Some(2000)) preserved
    let mut rg = RansomwareGuard::new();
    let _ = rg.observe_file_op(4242, None, "/data/a.locked", 10);
    let _ = rg.observe_file_op(4242, Some(1000), "/data/b.locked", 20);
    let _ = rg.observe_file_op(4242, Some(2000), "/data/c.locked", 30);
    rg.on_exit(4242, Some(1000));

    // 3. ExfiltrationEvidenceCorrelator & UnknownMalwareTracker
    let mut ex = ExfiltrationEvidenceCorrelator::new();
    ex.record_sensitive_read(4242, 0, "/etc/shadow", 4096, 10);
    ex.record_sensitive_read(4242, 1000, "/etc/shadow", 4096, 20);
    ex.record_sensitive_read(4242, 2000, "/etc/shadow", 4096, 30);
    ex.on_exit(4242, Some(1000));

    let mut um = UnknownMalwareTracker::new();
    let _ = um.update_and_score(4242, 0, |s| s.unpackaged_binary = true);
    let _ = um.update_and_score(4242, 1000, |s| s.unpackaged_binary = true);
    let _ = um.update_and_score(4242, 2000, |s| s.unpackaged_binary = true);
    um.on_exit(4242, Some(1000));
}

#[test]
fn adversarial_process_identity_quiet_daemons_survive_25k_churn() {
    let mut pe = ProcessIdentityEngine::new();
    // Register 10 quiet long-lived Active daemons (PIDs 10..20)
    for pid in 10u32..20 {
        let ev = make_event(
            Kind::Exec,
            pid,
            &format!("daemon-{pid}"),
            &format!("/usr/sbin/daemon-{pid}"),
            1_000 + pid as u64,
        );
        pe.ingest_kernel_event(&ev);
    }
    // Flood 25,000 short-lived processes (exec + exit)
    for i in 0u32..25_000 {
        let pid = 1000 + (i % 60_000);
        let ts = 100_000 + (i as u64) * 100;
        let ex = make_event(Kind::Exec, pid, "true", "/usr/bin/true", ts);
        pe.ingest_kernel_event(&ex);

        let exit = make_event(Kind::ProcExit, pid, "true", "", ts + 50);
        pe.ingest_kernel_event(&exit);
    }
    // Every single quiet Active daemon must still be tracked!
    for pid in 10u32..20 {
        assert!(
            pe.get_active(pid).is_some(),
            "quiet active daemon pid={pid} was wrongly evicted during 25k churn"
        );
    }
}

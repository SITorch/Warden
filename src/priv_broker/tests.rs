#![cfg(test)]

use super::*;
use anyhow::bail;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn socketpair() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1i32; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn fresh_temp_dir(tag: &str) -> std::path::PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "warden_priv_broker_{tag}_{}_{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir");
    dir
}

fn spawn_sleeper() -> std::process::Child {
    std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep")
}

fn sample_token(pid: u32) -> ProcessToken {
    ProcessToken {
        pid,
        starttime: 4242,
        boot_id: [9u8; 16],
    }
}

fn sample_record(pid: u32) -> ProcIdentityRecord {
    ProcIdentityRecord {
        pid,
        uid: 1234,
        starttime: 5678,
        boot_id: [7u8; 16],
        comm: "warden-test".into(),
        exe: Some("/usr/bin/warden-test".into()),
        cgroup: Some("/system.slice/warden.service".into()),
        cmdline: Some("warden --test".into()),
    }
}

fn proc_state(pid: u32) -> Option<char> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    raw.get(rparen + 2..)?
        .split_whitespace()
        .next()?
        .chars()
        .next()
}

fn wait_for_proc_state(pid: u32, pred: impl Fn(char) -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if proc_state(pid).is_some_and(&pred) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "priv broker socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Default)]
struct FakeBackend {
    signals: Vec<(PrivSignal, ProcessToken, RawFd)>,
    identity_calls: Vec<u32>,
    identity_reply: Option<ProcIdentityRecord>,
    fail_signal: bool,
    fail_identity: bool,
}

impl PrivBackend for FakeBackend {
    fn signal_target(&mut self, request: SignalTargetRequest) -> anyhow::Result<()> {
        let SignalTargetRequest {
            pidfd,
            signal,
            token,
        } = request;
        self.signals.push((signal, token, pidfd.as_raw_fd()));
        if self.fail_signal {
            bail!("fake signal refusal");
        }
        Ok(())
    }

    fn read_proc_identity(&mut self, pid: u32) -> anyhow::Result<ProcIdentityRecord> {
        self.identity_calls.push(pid);
        if self.fail_identity {
            bail!("fake identity refusal");
        }
        Ok(self
            .identity_reply
            .clone()
            .unwrap_or_else(|| sample_record(pid)))
    }
}

#[test]
fn signal_wire_values_are_only_kill_stop_continue() {
    assert_eq!(PrivSignal::from_u8(1), Ok(PrivSignal::Kill));
    assert_eq!(PrivSignal::from_u8(2), Ok(PrivSignal::Stop));
    assert_eq!(PrivSignal::from_u8(3), Ok(PrivSignal::Continue));
    assert_eq!(PrivSignal::from_u8(4), Ok(PrivSignal::Term));
    for raw in [0u8, 5, 9, 15, 19, 255] {
        assert!(
            matches!(
                PrivSignal::from_u8(raw),
                Err(PrivProtocolError::InvalidPayload(_))
            ),
            "wire signal {raw} must be rejected"
        );
    }
    assert_eq!(PrivSignal::Kill.as_signal(), libc::SIGKILL);
    assert_eq!(PrivSignal::Stop.as_signal(), libc::SIGSTOP);
    assert_eq!(PrivSignal::Continue.as_signal(), libc::SIGCONT);
    assert_eq!(PrivSignal::Kill.as_str(), "SIGKILL");
    assert_eq!(PrivSignal::Stop.as_str(), "SIGSTOP");
    assert_eq!(PrivSignal::Continue.as_str(), "SIGCONT");
    assert_eq!(PrivSignal::Term.as_signal(), libc::SIGTERM);
    assert_eq!(PrivSignal::Term.as_str(), "SIGTERM");
}

#[test]
fn messages_roundtrip_through_frames() {
    let token = sample_token(42);
    let messages = [
        PrivMessage::SignalTarget {
            request_id: 1,
            signal: PrivSignal::Kill,
            token,
        },
        PrivMessage::SignalTarget {
            request_id: 2,
            signal: PrivSignal::Stop,
            token,
        },
        PrivMessage::SignalTarget {
            request_id: 3,
            signal: PrivSignal::Continue,
            token,
        },
        PrivMessage::ReadProcIdentity {
            request_id: 4,
            pid: 42,
        },
        PrivMessage::Shutdown { request_id: 5 },
        PrivMessage::Response {
            request_id: 6,
            code: PrivResponseCode::Rejected,
            data: vec![1, 2, 3],
        },
    ];
    for message in messages {
        let frame = message.encode().expect("encode");
        assert_eq!(&frame[..8], &PRIV_PROTOCOL_MAGIC);
        assert_eq!(PrivMessage::decode(&frame).expect("decode"), message);
    }
}

#[test]
fn decoder_rejects_malformed_frames_and_raw_signal_numbers() {
    let frame = PrivMessage::ReadProcIdentity {
        request_id: 9,
        pid: 42,
    }
    .encode()
    .expect("encode");
    assert_eq!(
        PrivMessage::decode(&frame[..PRIV_HEADER_LEN - 1]),
        Err(PrivProtocolError::TooShort(PRIV_HEADER_LEN - 1))
    );
    let mut bad_magic = frame.clone();
    bad_magic[0] ^= 0xff;
    assert_eq!(
        PrivMessage::decode(&bad_magic),
        Err(PrivProtocolError::BadMagic)
    );

    let mut bad_version = frame.clone();
    bad_version[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        PrivMessage::decode(&bad_version),
        Err(PrivProtocolError::UnsupportedVersion(2))
    );

    let mut bad_kind = frame.clone();
    bad_kind[10..12].copy_from_slice(&999u16.to_be_bytes());
    assert_eq!(
        PrivMessage::decode(&bad_kind),
        Err(PrivProtocolError::UnknownKind(999))
    );

    let mut reserved = frame.clone();
    reserved[23] = 1;
    assert_eq!(
        PrivMessage::decode(&reserved),
        Err(PrivProtocolError::ReservedFlags(1))
    );

    let mut trailing = frame.clone();
    trailing.push(0);
    assert_eq!(
        PrivMessage::decode(&trailing),
        Err(PrivProtocolError::LengthMismatch {
            declared: 4,
            actual: 5
        })
    );

    let too_large = vec![0u8; PRIV_MAX_FRAME_BYTES + 1];
    assert_eq!(
        PrivMessage::decode(&too_large),
        Err(PrivProtocolError::TooLarge(PRIV_MAX_FRAME_BYTES + 1))
    );

    let mut raw_signal = PrivMessage::SignalTarget {
        request_id: 1,
        signal: PrivSignal::Kill,
        token: sample_token(42),
    }
    .encode()
    .expect("encode");
    raw_signal[PRIV_HEADER_LEN] = 9;
    assert!(matches!(
        PrivMessage::decode(&raw_signal),
        Err(PrivProtocolError::InvalidPayload(_))
    ));

    let mut zero_pid = frame.clone();
    zero_pid[PRIV_HEADER_LEN..PRIV_HEADER_LEN + 4].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        PrivMessage::decode(&zero_pid),
        Err(PrivProtocolError::InvalidPayload(_))
    ));
    assert!(PrivMessage::ReadProcIdentity {
        request_id: 1,
        pid: 0
    }
    .encode()
    .is_err());

    let mut bad_code = PrivMessage::Response {
        request_id: 1,
        code: PrivResponseCode::Ok,
        data: Vec::new(),
    }
    .encode()
    .expect("encode");
    bad_code[PRIV_HEADER_LEN..PRIV_HEADER_LEN + 2].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(
        PrivMessage::decode(&bad_code),
        Err(PrivProtocolError::InvalidResponseCode(99))
    );

    assert!(PrivMessage::Response {
        request_id: 1,
        code: PrivResponseCode::Ok,
        data: vec![0u8; PRIV_MAX_PAYLOAD_BYTES],
    }
    .encode()
    .is_err());
}

#[test]
fn boot_id_parsing_and_current_token_capture() {
    let parsed = parse_boot_id("4b24551b-e32b-4f16-a778-b7a47cab36f2").expect("parse boot id");
    assert_eq!(parsed[0], 0x4b);
    assert_eq!(parsed[1], 0x24);
    assert_eq!(parsed[15], 0xf2);
    assert!(parse_boot_id("").is_err());
    assert!(parse_boot_id("4b24551b-e32b-4f16-a778-b7a47cab36f").is_err());
    assert!(parse_boot_id("4b24551b-e32b-4f16-a778-b7a47cab36f2a").is_err());
    assert!(parse_boot_id("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz").is_err());

    let boot = current_boot_id().expect("current boot id");
    let pid = std::process::id();
    let token = ProcessToken::capture(pid).expect("capture token");
    assert_eq!(token.pid, pid);
    assert_eq!(Some(token.starttime), crate::events::starttime_of(pid));
    assert_eq!(token.boot_id, boot);
    assert!(ProcessToken::capture(0).is_err());
}

#[test]
fn identity_verification_rejects_pid_reuse_and_boot_mismatch() {
    let token = sample_token(100);
    let boot = token.boot_id;
    verify_target_identity(&token, 100, token.starttime, &boot).expect("matching identity");
    for i in 0..64u64 {
        let wrong_start = token.starttime.wrapping_add(i + 1);
        assert!(verify_target_identity(&token, 100, wrong_start, &boot).is_err());
        let wrong_pid = 100u32.wrapping_add(i as u32 + 1);
        assert!(verify_target_identity(&token, wrong_pid, token.starttime, &boot).is_err());
        let mut wrong_boot = boot;
        wrong_boot[(i as usize) % 16] ^= 1;
        assert!(verify_target_identity(&token, 100, token.starttime, &wrong_boot).is_err());
    }
}

#[test]
fn identity_record_roundtrip_and_bounds() {
    let record = sample_record(77);
    let data = record.encode().expect("encode record");
    assert_eq!(
        ProcIdentityRecord::decode(&data).expect("decode record"),
        record
    );

    let mut none = record.clone();
    none.exe = None;
    none.cgroup = None;
    none.cmdline = None;
    let none_data = none.encode().expect("encode optional record");
    assert_eq!(
        ProcIdentityRecord::decode(&none_data).expect("decode optional record"),
        none
    );

    let mut too_long = record.clone();
    too_long.comm = "x".repeat(MAX_COMM_BYTES + 1);
    assert!(too_long.encode().is_err());
    let mut long_cmd = record.clone();
    long_cmd.cmdline = Some("y".repeat(MAX_CMDLINE_BYTES + 1));
    assert!(long_cmd.encode().is_err());

    let mut trailing = data.clone();
    trailing.push(0);
    assert!(ProcIdentityRecord::decode(&trailing).is_err());
    assert!(ProcIdentityRecord::decode(&data[..data.len() - 1]).is_err());

    let mut bad_utf8 = data.clone();
    let comm_len_pos = 4 + 4 + 8 + 16;
    assert_eq!(
        u16::from_be_bytes([bad_utf8[comm_len_pos], bad_utf8[comm_len_pos + 1]]) as usize,
        record.comm.len()
    );
    bad_utf8[comm_len_pos + 2] = 0xff;
    assert!(ProcIdentityRecord::decode(&bad_utf8).is_err());

    let multibyte = "é".repeat(300);
    let bounded = bound_string(&multibyte, 513);
    assert!(bounded.len() <= 513);
    assert!(multibyte.starts_with(&bounded));
}

#[test]
fn stat_parser_handles_hostile_comm_and_fields() {
    let mut rest = String::from("S 1 ");
    for i in 2..19 {
        rest.push_str(&format!("{i} "));
    }
    rest.push_str("987654 ");
    let raw = format!("1234 (a) b) c) {rest}");
    let stat = parse_proc_stat(&raw).expect("parse hostile stat");
    assert_eq!(stat.pid, 1234);
    assert_eq!(stat.ppid, 1);
    assert_eq!(stat.comm, "a) b) c");
    assert_eq!(stat.starttime, 987654);
    assert!(parse_proc_stat("garbage").is_err());
    assert!(parse_proc_stat("1234 () S").is_err());
}

#[test]
fn real_backend_reads_bounded_identity_of_current_process() {
    let mut backend = RealPrivBackend::default();
    let pid = std::process::id();
    let record = backend.read_proc_identity(pid).expect("read self identity");
    assert_eq!(record.pid, pid);
    assert_eq!(
        record.starttime,
        crate::events::starttime_of(pid).expect("self starttime")
    );
    assert_eq!(record.boot_id, current_boot_id().expect("boot id"));
    let uid = std::fs::metadata("/proc/self")
        .expect("stat /proc/self")
        .uid();
    assert_eq!(record.uid, uid);
    assert!(!record.comm.is_empty());
    assert!(record.exe.as_deref().is_some_and(|p| p.starts_with('/')));
    assert!(record.cmdline.is_some());
    assert!(record.cmdline.as_deref().unwrap_or("").len() <= MAX_CMDLINE_BYTES);
    assert!(backend.read_proc_identity(0).is_err());
    assert!(backend.read_proc_identity(u32::MAX).is_err());
}

#[test]
fn pidfd_open_and_resolution_fail_closed() {
    let mut child = spawn_sleeper();
    let pid = child.id();
    let pidfd = open_pidfd(pid).expect("open pidfd");
    assert_eq!(pidfd_pid(pidfd.as_fd()).expect("resolve pidfd"), pid);
    assert!(open_pidfd(0).is_err());
    assert!(open_pidfd(u32::MAX).is_err());
    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let not_pidfd: OwnedFd = file.into();
    assert!(pidfd_pid(not_pidfd.as_fd()).is_err());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn real_backend_rejects_mismatched_token_and_non_pidfd() {
    let mut child = spawn_sleeper();
    let pid = child.id();
    let token = ProcessToken::capture(pid).expect("capture token");
    let pidfd = open_pidfd(pid).expect("open pidfd");
    let mut backend = RealPrivBackend::default();

    let wrong_start = ProcessToken {
        starttime: token.starttime + 1,
        ..token
    };
    let err = backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token: wrong_start,
        })
        .expect_err("wrong starttime must be rejected");
    assert!(err.to_string().contains("starttime"), "{err}");

    let mut wrong_boot = token;
    wrong_boot.boot_id[0] ^= 0xff;
    assert!(backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token: wrong_boot,
        })
        .is_err());

    let wrong_pid = ProcessToken {
        pid: pid.wrapping_add(1),
        ..token
    };
    assert!(backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token: wrong_pid,
        })
        .is_err());

    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let not_pidfd: OwnedFd = file.into();
    assert!(backend
        .signal_target(SignalTargetRequest {
            pidfd: not_pidfd,
            signal: PrivSignal::Kill,
            token,
        })
        .is_err());

    let init_token = ProcessToken { pid: 1, ..token };
    assert!(backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token: init_token,
        })
        .is_err());

    let self_pid = std::process::id();
    let self_token = ProcessToken {
        pid: self_pid,
        ..token
    };
    assert!(backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token: self_token,
        })
        .is_err());

    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "rejected requests must not signal the child"
    );

    backend
        .signal_target(SignalTargetRequest {
            pidfd,
            signal: PrivSignal::Kill,
            token,
        })
        .expect("valid kill");
    let status = child.wait().expect("wait child");
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn real_backend_delivers_stop_continue_and_kill_via_pidfd() {
    let mut child = spawn_sleeper();
    let pid = child.id();
    let token = ProcessToken::capture(pid).expect("capture token");
    let mut backend = RealPrivBackend::default();

    backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Stop,
            token,
        })
        .expect("stop");
    assert!(
        wait_for_proc_state(pid, |state| state == 'T' || state == 't'),
        "child did not enter stopped state"
    );

    backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Continue,
            token,
        })
        .expect("continue");
    assert!(
        wait_for_proc_state(pid, |state| state != 'T' && state != 't'),
        "child did not continue"
    );

    backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token,
        })
        .expect("kill");
    let status = child.wait().expect("wait child");
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn session_serves_fake_backend_signal_and_identity() {
    let (client, server) = socketpair();
    let reply = sample_record(321);
    let expected_reply = reply.clone();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend {
            identity_reply: Some(reply),
            ..Default::default()
        };
        let result = handle_priv_session(server, &mut backend);
        (result, backend)
    });

    let token = sample_token(1234);
    let pidfd = open_pidfd(std::process::id()).expect("self pidfd");
    send_priv_message(
        client.as_fd(),
        &PrivMessage::SignalTarget {
            request_id: 7,
            signal: PrivSignal::Stop,
            token,
        },
        &[pidfd.as_raw_fd()],
    )
    .expect("send signal");
    let (message, fds) = recv_priv_message(client.as_fd())
        .expect("recv signal response")
        .expect("response frame");
    assert!(fds.is_empty());
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 7,
            code: PrivResponseCode::Ok,
            data: Vec::new(),
        }
    );

    send_priv_message(
        client.as_fd(),
        &PrivMessage::ReadProcIdentity {
            request_id: 8,
            pid: 321,
        },
        &[],
    )
    .expect("send identity");
    let (message, fds) = recv_priv_message(client.as_fd())
        .expect("recv identity response")
        .expect("response frame");
    assert!(fds.is_empty());
    match message {
        PrivMessage::Response {
            request_id: 8,
            code: PrivResponseCode::Ok,
            data,
        } => {
            assert_eq!(
                ProcIdentityRecord::decode(&data).expect("decode record"),
                expected_reply
            );
        }
        other => panic!("unexpected response: {other:?}"),
    }

    send_priv_message(
        client.as_fd(),
        &PrivMessage::Shutdown { request_id: 9 },
        &[],
    )
    .expect("send shutdown");
    let (message, _) = recv_priv_message(client.as_fd())
        .expect("recv shutdown response")
        .expect("response frame");
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 9,
            code: PrivResponseCode::Ok,
            data: Vec::new(),
        }
    );

    let (result, backend) = handle.join().expect("join session");
    result.expect("session clean");
    assert_eq!(backend.signals.len(), 1);
    assert_eq!(backend.signals[0].0, PrivSignal::Stop);
    assert_eq!(backend.signals[0].1, token);
    assert!(backend.signals[0].2 >= 0);
    assert_eq!(backend.identity_calls, vec![321]);
}

#[test]
fn session_rejects_missing_or_extra_descriptors() {
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend::default();
        let result = handle_priv_session(server, &mut backend);
        (result, backend)
    });
    send_priv_message(
        client.as_fd(),
        &PrivMessage::SignalTarget {
            request_id: 1,
            signal: PrivSignal::Kill,
            token: sample_token(55),
        },
        &[],
    )
    .expect("send without pidfd");
    let (message, fds) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert!(fds.is_empty());
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 1,
            code: PrivResponseCode::InvalidRequest,
            data: Vec::new(),
        }
    );
    let (result, backend) = handle.join().expect("join session");
    assert!(result.is_err());
    assert!(backend.signals.is_empty());

    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend::default();
        let result = handle_priv_session(server, &mut backend);
        (result, backend)
    });
    let pidfd = open_pidfd(std::process::id()).expect("pidfd");
    send_priv_message(
        client.as_fd(),
        &PrivMessage::ReadProcIdentity {
            request_id: 2,
            pid: 1,
        },
        &[pidfd.as_raw_fd()],
    )
    .expect("send with unexpected fd");
    let (message, fds) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert!(fds.is_empty());
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 2,
            code: PrivResponseCode::InvalidRequest,
            data: Vec::new(),
        }
    );
    let (result, backend) = handle.join().expect("join session");
    assert!(result.is_err());
    assert!(backend.identity_calls.is_empty());

    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend::default();
        handle_priv_session(server, &mut backend)
    });
    send_priv_message(
        client.as_fd(),
        &PrivMessage::Response {
            request_id: 3,
            code: PrivResponseCode::Ok,
            data: Vec::new(),
        },
        &[],
    )
    .expect("send response on request channel");
    let (message, _) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 3,
            code: PrivResponseCode::InvalidRequest,
            data: Vec::new(),
        }
    );
    assert!(handle.join().expect("join session").is_err());
}

#[test]
fn session_rejects_malformed_frames() {
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend::default();
        handle_priv_session(server, &mut backend)
    });
    send_priv_frame(client.as_fd(), b"not a priv frame", &[]).expect("send malformed frame");
    assert!(handle.join().expect("join session").is_err());
}

#[test]
fn session_maps_backend_refusal_to_rejected_and_keeps_serving() {
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = FakeBackend {
            fail_signal: true,
            fail_identity: true,
            ..Default::default()
        };
        let result = handle_priv_session(server, &mut backend);
        (result, backend)
    });
    let pidfd = open_pidfd(std::process::id()).expect("pidfd");
    send_priv_message(
        client.as_fd(),
        &PrivMessage::SignalTarget {
            request_id: 1,
            signal: PrivSignal::Kill,
            token: sample_token(9),
        },
        &[pidfd.as_raw_fd()],
    )
    .expect("send signal");
    let (message, _) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 1,
            code: PrivResponseCode::Rejected,
            data: Vec::new(),
        }
    );

    send_priv_message(
        client.as_fd(),
        &PrivMessage::ReadProcIdentity {
            request_id: 2,
            pid: 9,
        },
        &[],
    )
    .expect("send identity");
    let (message, _) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 2,
            code: PrivResponseCode::Rejected,
            data: Vec::new(),
        }
    );

    send_priv_message(
        client.as_fd(),
        &PrivMessage::Shutdown { request_id: 3 },
        &[],
    )
    .expect("send shutdown");
    let (message, _) = recv_priv_message(client.as_fd())
        .expect("recv")
        .expect("response frame");
    assert_eq!(
        message,
        PrivMessage::Response {
            request_id: 3,
            code: PrivResponseCode::Ok,
            data: Vec::new(),
        }
    );
    let (result, backend) = handle.join().expect("join session");
    result.expect("session clean");
    assert_eq!(backend.signals.len(), 1);
    assert_eq!(backend.identity_calls, vec![9]);
}

#[test]
fn listener_roundtrip_and_world_mode_refusal() {
    let dir = fresh_temp_dir("priv_listener");
    let path = dir.join("priv.sock");
    let meta = std::fs::metadata("/proc/self").expect("stat /proc/self");
    let uid = meta.uid();
    let gid = meta.gid();
    let server_path = path.clone();
    let handle = std::thread::spawn(move || {
        run_priv_broker_with_options(&server_path, uid, gid, 0o600, None)
    });
    wait_for_path(&path);
    let pid = std::process::id();
    let record = request_proc_identity(&path, uid, gid, pid).expect("identity through listener");
    assert_eq!(record.pid, pid);
    assert_eq!(
        record.starttime,
        crate::events::starttime_of(pid).expect("starttime")
    );
    request_shutdown_for_test(&path, uid, gid).expect("shutdown listener");
    handle.join().expect("join server").expect("server clean");
    assert!(!path.exists(), "broker removes its socket on exit");
    let _ = std::fs::remove_dir_all(&dir);

    let dir = fresh_temp_dir("priv_mode");
    let path = dir.join("priv.sock");
    let err = run_priv_broker_with_options(&path, uid, gid, 0o666, None)
        .expect_err("world-accessible mode must be refused");
    assert!(err.to_string().contains("0600 or 0660"), "{err}");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn client_signal_target_roundtrip_kills_child_through_listener() {
    let dir = fresh_temp_dir("priv_signal");
    let path = dir.join("priv.sock");
    let meta = std::fs::metadata("/proc/self").expect("stat /proc/self");
    let uid = meta.uid();
    let gid = meta.gid();
    let server_path = path.clone();
    let handle = std::thread::spawn(move || {
        run_priv_broker_with_options(&server_path, uid, gid, 0o600, None)
    });
    wait_for_path(&path);

    let mut child = spawn_sleeper();
    let pid = child.id();
    let token = ProcessToken::capture(pid).expect("capture token");
    let pidfd = open_pidfd(pid).expect("open pidfd");
    request_signal_target(&path, uid, gid, pidfd.as_fd(), PrivSignal::Kill, token)
        .expect("signal through listener");
    let status = child.wait().expect("wait child");
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    // A second request on a new connection proves the listener keeps serving
    // after the first client disconnected.
    let record = request_proc_identity(&path, uid, gid, std::process::id())
        .expect("identity through listener");
    assert_eq!(record.pid, std::process::id());
    assert!(!record.comm.is_empty());

    request_shutdown_for_test(&path, uid, gid).expect("shutdown listener");
    handle.join().expect("join server").expect("server clean");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h01_protected_target_policy_refuses_warden_services_and_operator_pids() {
    let mut protected = BTreeSet::new();
    protected.insert(4242);

    let base = TargetIdentity::default();
    assert_eq!(
        protected_target_reason(1, &base, &protected),
        Some("init or invalid pid")
    );
    assert_eq!(
        protected_target_reason(std::process::id(), &base, &protected),
        Some("broker's own pid")
    );
    assert_eq!(
        protected_target_reason(4242, &base, &protected),
        Some("operator-protected pid")
    );

    let warden_comm = TargetIdentity {
        comm: "warden",
        ..TargetIdentity::default()
    };
    assert_eq!(
        protected_target_reason(5000, &warden_comm, &protected),
        Some("Warden service process")
    );

    let warden_cgroup = TargetIdentity {
        comm: "sleep",
        cgroup: Some("/system.slice/warden-bpf.service"),
        ..TargetIdentity::default()
    };
    assert_eq!(
        protected_target_reason(5001, &warden_cgroup, &protected),
        Some("Warden service cgroup")
    );

    let same_exe = TargetIdentity {
        comm: "renamed",
        exe: Some(Path::new("/opt/other")),
        cgroup: None,
        broker_exe: Some((1, 99)),
        target_exe: Some((1, 99)),
    };
    assert_eq!(
        protected_target_reason(5002, &same_exe, &protected),
        Some("Warden service executable")
    );

    let ordinary = TargetIdentity {
        comm: "sleep",
        exe: Some(Path::new("/usr/bin/sleep")),
        cgroup: Some("/user.slice/session-1.scope"),
        broker_exe: Some((1, 99)),
        target_exe: Some((2, 7)),
    };
    assert_eq!(protected_target_reason(5003, &ordinary, &protected), None);
}

#[test]
fn h01_real_backend_refuses_operator_protected_pid_without_signalling() {
    let mut child = spawn_sleeper();
    let pid = child.id();
    let token = ProcessToken::capture(pid).expect("capture token");
    let mut backend = RealPrivBackend::with_protected_pids([pid]);

    let err = backend
        .signal_target(SignalTargetRequest {
            pidfd: open_pidfd(pid).expect("pidfd"),
            signal: PrivSignal::Kill,
            token,
        })
        .expect_err("protected pid must be refused");
    assert!(err.to_string().contains("protected"), "{err}");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "refused request must leave the process alive"
    );

    let _ = child.kill();
    let _ = child.wait();
}

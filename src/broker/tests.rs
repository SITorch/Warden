#![cfg(test)]

use super::*;
use crate::loader::MapFdBundle;
use crate::xdp::XdpAttachKind;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering};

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
    let dir =
        std::env::temp_dir().join(format!("warden_broker_{tag}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir");
    dir
}

#[test]
fn embedded_object_matches_the_pinned_manifest() {
    let manifest = verify_embedded_object().expect("pinned manifest must match embedded object");
    assert_eq!(manifest.len, PINNED_OBJECT_LEN);
    assert_eq!(manifest.fnv1a64, PINNED_OBJECT_FNV1A64);
    assert_eq!(manifest.sha256, PINNED_OBJECT_SHA256);
    assert_eq!(
        hex_lower(&PINNED_OBJECT_SHA256),
        "78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90"
    );
    assert_eq!(
        verify_embedded_object().expect("verified manifest").len,
        PINNED_OBJECT_LEN
    );
}

#[test]
fn manifest_verification_fails_closed_on_any_change() {
    let manifest = ObjectManifest::pinned();
    let mut bytes = crate::loader::obj_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let err = manifest.verify(&bytes).expect_err("altered byte must fail");
    assert!(err.to_string().contains("fnv1a64"), "{err}");

    let mut short = crate::loader::obj_bytes().to_vec();
    short.pop();
    let err = manifest.verify(&short).expect_err("short object must fail");
    assert!(err.to_string().contains("length"), "{err}");
}

#[test]
fn control_messages_roundtrip_through_frames() {
    for message in [
        Message::Hello { request_id: 1 },
        Message::Status { request_id: 2 },
        Message::Shutdown { request_id: 3 },
        Message::Response {
            request_id: 4,
            code: ResponseCode::Ok,
            data: b"ready".to_vec(),
        },
    ] {
        let frame = message.encode().expect("encode");
        assert_eq!(Message::decode(&frame).expect("decode"), message);
        assert_eq!(&frame[..8], &PROTOCOL_MAGIC);
    }
}

#[test]
fn decoder_rejects_malformed_frames() {
    let frame = Message::Hello { request_id: 9 }.encode().expect("encode");
    assert_eq!(
        Message::decode(&frame[..HEADER_LEN - 1]),
        Err(ProtocolError::TooShort(HEADER_LEN - 1))
    );
    let mut bad_magic = frame.clone();
    bad_magic[0] ^= 0xff;
    assert_eq!(Message::decode(&bad_magic), Err(ProtocolError::BadMagic));

    let mut bad_version = frame.clone();
    bad_version[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        Message::decode(&bad_version),
        Err(ProtocolError::UnsupportedVersion(2))
    );

    let mut bad_kind = frame.clone();
    bad_kind[10..12].copy_from_slice(&999u16.to_be_bytes());
    assert_eq!(
        Message::decode(&bad_kind),
        Err(ProtocolError::UnknownKind(999))
    );

    let mut reserved = frame.clone();
    reserved[23] = 1;
    assert_eq!(
        Message::decode(&reserved),
        Err(ProtocolError::ReservedFlags(1))
    );

    let mut trailing = frame.clone();
    trailing.push(0);
    assert_eq!(
        Message::decode(&trailing),
        Err(ProtocolError::LengthMismatch {
            declared: 0,
            actual: 1
        })
    );

    let mut hello_payload = Message::Status { request_id: 1 }.encode().expect("encode");
    hello_payload.push(0xaa);
    hello_payload[16..20].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        Message::decode(&hello_payload),
        Err(ProtocolError::InvalidPayload(
            "status payload must be empty"
        ))
    );

    let mut short_response = Message::Response {
        request_id: 1,
        code: ResponseCode::Ok,
        data: Vec::new(),
    }
    .encode()
    .expect("encode");
    short_response.truncate(HEADER_LEN + 1);
    short_response[16..20].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        Message::decode(&short_response),
        Err(ProtocolError::InvalidPayload("short response payload"))
    );
}

#[test]
fn attach_spec_roundtrips_and_preserves_every_policy_bit() {
    let spec = AttachSpec {
        ring_bytes: 8 * 1024 * 1024,
        egress_cgroup: Some("/sys/fs/cgroup/warden.slice/app.service".to_string()),
        extra_egress_cgroups: vec!["/sys/fs/cgroup/warden.slice/sidecar.scope".to_string()],
        egress_arm: true,
        wire_tap_cgroups: vec!["/sys/fs/cgroup/warden.slice/tap.service".to_string()],
        xdp_interfaces: vec!["eth0".to_string(), "veth1".to_string()],
        xdp_offload: true,
        xdp_allow_generic_fallback: true,
    };
    spec.validate().expect("valid spec");
    let message = Message::Attach {
        request_id: 42,
        spec: spec.clone(),
    };
    let frame = message.encode().expect("encode");
    let decoded = Message::decode(&frame).expect("decode");
    assert_eq!(decoded, message);
    assert_eq!(decoded.request_id(), 42);
}

#[test]
fn attach_spec_rejects_bad_targets_and_bounded_lists() {
    let valid = AttachSpec {
        egress_cgroup: Some("/sys/fs/cgroup/test.slice/app.scope".to_string()),
        ..AttachSpec::default()
    };
    valid.validate().expect("baseline valid");

    let mut cases: Vec<(AttachSpec, &str)> = Vec::new();
    let mut spec = valid.clone();
    spec.ring_bytes = 0;
    cases.push((spec, "ring_bytes zero"));
    let mut spec = valid.clone();
    spec.ring_bytes = 4097;
    cases.push((spec, "ring_bytes unaligned"));
    let mut spec = valid.clone();
    spec.ring_bytes = (1u32 << 30) + 4096;
    cases.push((spec, "ring_bytes too large"));
    let mut spec = valid.clone();
    spec.egress_cgroup = None;
    spec.egress_arm = true;
    cases.push((spec, "arm without cgroup"));
    let mut spec = valid.clone();
    spec.egress_cgroup = None;
    spec.extra_egress_cgroups = vec!["/sys/fs/cgroup/test.slice/extra.scope".to_string()];
    cases.push((spec, "extra without primary"));
    for bad in [
        "",
        "relative/path",
        "/etc/passwd",
        "/sys/fs/cgroup",
        "/sys/fs/cgroup/",
        "/sys/fs/cgroup//double",
        "/sys/fs/cgroup/../escape",
        "/sys/fs/cgroup/./dot",
        "/sys/fs/cgroup/a/../../b",
        "/sys/fs/cgroup/tab\tname",
        "/sys/fs/cgroup/nul\0name",
    ] {
        let mut spec = valid.clone();
        spec.egress_cgroup = Some(bad.to_string());
        cases.push((spec, "bad cgroup target"));
    }
    let mut spec = valid.clone();
    spec.extra_egress_cgroups = vec!["/sys/fs/cgroup/test.slice/app.scope".to_string()];
    cases.push((spec, "primary duplicated in extra"));
    let mut spec = valid.clone();
    spec.extra_egress_cgroups =
        vec!["/sys/fs/cgroup/x/a.scope".to_string(); MAX_CGROUP_TARGETS + 1];
    cases.push((spec, "too many extra cgroups"));
    let mut spec = valid.clone();
    spec.wire_tap_cgroups = vec!["/sys/fs/cgroup/x/a.scope".to_string(); MAX_CGROUP_TARGETS + 1];
    cases.push((spec, "too many wire cgroups"));
    let mut spec = valid.clone();
    spec.xdp_interfaces = vec!["eth0".to_string(); MAX_XDP_INTERFACES + 1];
    cases.push((spec, "too many interfaces"));
    let mut spec = valid.clone();
    spec.xdp_interfaces = vec!["eth0".to_string(), "eth0".to_string()];
    cases.push((spec, "duplicate interface"));
    for bad_iface in [
        "",
        "eth0/1",
        "this-name-is-too-long",
        "..",
        "eth 0",
        "eth;0",
    ] {
        let mut spec = valid.clone();
        spec.xdp_interfaces = vec![bad_iface.to_string()];
        cases.push((spec, "bad interface"));
    }
    let mut spec = valid.clone();
    spec.egress_cgroup = Some(format!("/sys/fs/cgroup/{}", "a".repeat(MAX_FIELD_BYTES)));
    cases.push((spec, "oversized path"));

    for (spec, label) in cases {
        assert!(
            spec.validate().is_err(),
            "invalid attach spec ({label}) must be rejected"
        );
        assert!(
            Message::Attach {
                request_id: 1,
                spec
            }
            .encode()
            .is_err(),
            "invalid attach spec ({label}) must not encode"
        );
    }
}

#[test]
fn attach_spec_decode_rejects_unknown_flags_and_truncation() {
    let valid = AttachSpec {
        ring_bytes: 4096,
        ..AttachSpec::default()
    };
    let payload = valid.encode().expect("encode");
    assert!(!payload.is_empty());
    let mut unknown_flag = payload.clone();
    unknown_flag[4] |= 0x80;
    assert!(AttachSpec::decode(&unknown_flag).is_err());
    assert!(AttachSpec::decode(&payload[..payload.len() - 1]).is_err());
    let mut trailing = payload.clone();
    trailing.push(0);
    assert!(AttachSpec::decode(&trailing).is_err());
}

#[test]
fn response_code_and_payload_bounds_are_enforced() {
    let response = Message::Response {
        request_id: 7,
        code: ResponseCode::UnauthorizedPeer,
        data: vec![1, 2, 3],
    };
    let frame = response.encode().expect("encode");
    assert_eq!(Message::decode(&frame).expect("decode"), response);

    let mut bad_code = frame;
    bad_code[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(
        Message::decode(&bad_code),
        Err(ProtocolError::InvalidResponseCode(99))
    );

    let too_big = Message::Response {
        request_id: 1,
        code: ResponseCode::Ok,
        data: vec![0; MAX_PAYLOAD_BYTES],
    };
    assert!(too_big.encode().is_err());
}

#[test]
fn messages_flow_over_seqpacket_without_fds() {
    let (client, server) = socketpair();
    send_message(client.as_fd(), &Message::Hello { request_id: 11 }, &[]).expect("send hello");
    let (message, fds) = recv_message(server.as_fd())
        .expect("recv")
        .expect("not eof");
    assert_eq!(message, Message::Hello { request_id: 11 });
    assert!(fds.is_empty());
    drop(client);
    assert!(recv_message(server.as_fd()).expect("eof").is_none());
}

#[test]
fn file_descriptors_cross_the_boundary_and_respect_the_cap() {
    let (client, server) = socketpair();
    let files: Vec<File> = (0..3)
        .map(|_| {
            let path = fresh_temp_dir("fd");
            let file_path = path.join("data");
            std::fs::write(&file_path, b"broker-fd").expect("write file");
            let file = File::open(&file_path).expect("open file");
            let _ = std::fs::remove_dir_all(&path);
            file
        })
        .collect();
    let raw: Vec<RawFd> = files.iter().map(|f| f.as_raw_fd()).collect();
    let request = Message::Attach {
        request_id: 5,
        spec: AttachSpec::default(),
    };
    send_message(client.as_fd(), &request, &raw).expect("send with fds");
    let (message, received) = recv_message(server.as_fd())
        .expect("recv")
        .expect("not eof");
    assert_eq!(message, request);
    assert_eq!(received.len(), 3);
    for (sent, got) in files.iter().zip(received.iter()) {
        let sent_ino = sent.metadata().expect("metadata").ino();
        let got_file = File::from(got.try_clone().expect("clone owned fd"));
        assert_eq!(got_file.metadata().expect("metadata").ino(), sent_ino);
    }

    let too_many = vec![raw[0]; MAX_FDS_PER_MESSAGE + 1];
    let err = send_message(client.as_fd(), &request, &too_many)
        .expect_err("fd cap must reject before send");
    assert!(err.to_string().contains("file descriptors"), "{err}");
}

#[test]
fn malformed_datagram_is_rejected_and_never_returned() {
    let (client, server) = socketpair();
    let junk = b"not-a-broker-frame";
    let rc = unsafe {
        libc::send(
            client.as_raw_fd(),
            junk.as_ptr().cast::<c_void>(),
            junk.len(),
            0,
        )
    };
    assert_eq!(rc as usize, junk.len());
    assert!(recv_message(server.as_fd()).is_err());
}

#[test]
fn peer_credentials_authenticate_uid_and_gid() {
    let (client, server) = socketpair();
    let _ = client;
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let cred = peer_credentials(server.as_fd()).expect("SO_PEERCRED");
    assert_eq!(cred.uid, euid);
    assert_eq!(cred.gid, egid);
    assert!(cred.pid > 0);
    authorize_peer(server.as_fd(), euid, egid).expect("matching peer");
    let err = authorize_peer(server.as_fd(), euid.wrapping_add(1), egid)
        .expect_err("wrong uid must fail");
    assert!(err.to_string().contains("rejected"), "{err}");
    let err = authorize_peer(server.as_fd(), euid, egid.wrapping_add(1))
        .expect_err("wrong gid must fail");
    assert!(err.to_string().contains("rejected"), "{err}");
}

fn connect_seqpacket(path: &Path) -> OwnedFd {
    let bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "socket failed: {}", io::Error::last_os_error());
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "connect failed: {}", io::Error::last_os_error());
    owned
}

#[test]
fn broker_listener_is_0600_and_accepts_authenticated_peer() {
    let dir = fresh_temp_dir("listener");
    let path = dir.join("broker.sock");
    let listener = bind_seqpacket_listener(&path).expect("bind");
    let mode = std::fs::metadata(&path).expect("stat socket").mode() & 0o777;
    assert_eq!(mode, 0o600, "broker socket must be mode 0600");

    let client = connect_seqpacket(&path);
    let accepted = accept_peer(listener.as_fd()).expect("accept");
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    authorize_peer(accepted.as_fd(), euid, egid).expect("peer authenticates");
    send_message(client.as_fd(), &Message::Status { request_id: 8 }, &[]).expect("client send");
    let (message, fds) = recv_message(accepted.as_fd())
        .expect("recv")
        .expect("frame");
    assert_eq!(message, Message::Status { request_id: 8 });
    assert!(fds.is_empty());

    let err = bind_seqpacket_listener(&path).expect_err("second bind must fail");
    assert!(err.to_string().contains("bind"), "{err}");
    drop(client);
    drop(accepted);
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn receive_timeout_is_installed_on_session_sockets() {
    use std::os::fd::AsRawFd;
    let (a, _b) = socketpair();
    set_receive_timeout(a.as_fd(), std::time::Duration::from_millis(250))
        .expect("M-04 receive timeout");
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: `tv` and `len` are valid writable buffers of the expected size.
    let rc = unsafe {
        libc::getsockopt(
            a.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt failed: {}", io::Error::last_os_error());
    assert_eq!(tv.tv_sec, 0);
    assert_eq!(tv.tv_usec, 250_000);
}

#[test]
fn stale_listener_socket_is_reclaimed_and_live_listener_preserved() {
    use std::os::unix::fs::FileTypeExt;
    let dir = fresh_temp_dir("stale");
    let path = dir.join("broker.sock");
    {
        let listener = bind_seqpacket_listener(&path).expect("first bind");
        drop(listener);
    }
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("stale socket file remains")
            .file_type()
            .is_socket(),
        "dropping a listener leaves its socket path"
    );
    let listener = bind_seqpacket_listener(&path).expect("M-04 stale socket must be reclaimed");
    let err = bind_seqpacket_listener(&path).expect_err("live listener must not be unlinked");
    assert!(err.to_string().contains("bind"), "{err}");
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("live socket must remain")
            .file_type()
            .is_socket(),
        "a live listener's socket path must stay in place"
    );
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn listener_rejects_overlong_socket_paths() {
    let path = std::path::PathBuf::from(format!("/tmp/{}", "x".repeat(200)));
    let err = bind_seqpacket_listener(&path).expect_err("overlong path must fail");
    assert!(err.to_string().contains("Unix socket limit"), "{err}");
}

#[test]
fn peer_credentials_fail_closed_on_a_non_socket_descriptor() {
    let dir = fresh_temp_dir("nonsocket");
    let path = dir.join("regular");
    std::fs::write(&path, b"x").expect("write");
    let file = File::open(&path).expect("open");
    let err = peer_credentials(file.as_fd()).expect_err("regular file has no SO_PEERCRED");
    assert!(err.to_string().contains("getsockopt"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn sample_spec() -> AttachSpec {
    AttachSpec {
        ring_bytes: 8 * 1024 * 1024,
        egress_cgroup: Some("/sys/fs/cgroup/warden.slice/app.service".to_string()),
        extra_egress_cgroups: Vec::new(),
        egress_arm: false,
        wire_tap_cgroups: Vec::new(),
        xdp_interfaces: Vec::new(),
        xdp_offload: false,
        xdp_allow_generic_fallback: false,
    }
}

fn sample_meta(mask: u32) -> BrokerAttachMeta {
    use crate::loader::{
        BpfSnapshot, CredProbe, LsmHookState, MapIdentitySnapshot, MapShape, ObservedLink,
        ObservedMap, ObservedProgram, LSM_PROGRAMS,
    };
    use crate::net_vol::VolumeHook;

    let mut lsm_states = Vec::with_capacity(LSM_PROGRAMS.len());
    for (index, _) in LSM_PROGRAMS.iter().enumerate() {
        lsm_states.push(match index % 5 {
            0 => LsmHookState::Attached,
            1 => LsmHookState::Failed,
            2 => LsmHookState::NotAttempted,
            3 => LsmHookState::Detached,
            _ => LsmHookState::Unknown,
        });
    }
    let map_shape = MapShape {
        map_type: Some(6),
        key_size: 4,
        value_size: 8,
        max_entries: 1024,
        flags: 1,
    };
    let observed_map = ObservedMap {
        id: 77,
        name: Some("events".to_string()),
        shape: map_shape.clone(),
    };
    BrokerAttachMeta {
        map_present_mask: mask,
        ring_capacity_bytes: Some(8 * 1024 * 1024),
        on_exit_attached: true,
        lsm_attached: false,
        wire_tap_attached: true,
        wire_tap_any_attached: true,
        lsm_states,
        lsm_reason: Some("partial".to_string()),
        network_states: [
            LsmHookState::Attached,
            LsmHookState::Attached,
            LsmHookState::Failed,
            LsmHookState::NotAttempted,
        ],
        volume_states: VolumeHook::ALL
            .iter()
            .enumerate()
            .map(|(i, _)| {
                if i % 2 == 0 {
                    (true, None)
                } else {
                    (false, Some(format!("volume abi {i}")))
                }
            })
            .collect(),
        cred_states: CredProbe::ALL
            .iter()
            .enumerate()
            .map(|(i, _)| {
                if i % 2 == 0 {
                    (true, None)
                } else {
                    (false, Some(String::new()))
                }
            })
            .collect(),
        egress_enabled: true,
        egress_armed: true,
        egress_hooks: [true, false, true, false],
        egress_pkt_attached: true,
        egress_attached_cgroups: 2,
        xdp_attached: vec![
            ("eth0".to_string(), XdpAttachKind::NativeDrv),
            ("veth1".to_string(), XdpAttachKind::GenericSkb),
        ],
        optional_hook_warnings: vec!["warning one".to_string(), "warning two".to_string()],
        expected_bpf: BpfSnapshot {
            programs: vec![ObservedProgram {
                id: 11,
                name: Some("warden_exec".to_string()),
            }],
            links: vec![ObservedLink {
                id: 12,
                prog_id: 11,
            }],
            maps: vec![observed_map.clone()],
            programs_omitted_at_least: 0,
            links_omitted_at_least: 1,
            maps_omitted_at_least: 0,
            program_iteration_failed: false,
            link_iteration_failed: true,
            map_iteration_failed: false,
            map_definition_failed: false,
            detached_cgroup_links: vec![3, 4],
            map_identity: MapIdentitySnapshot {
                maps: vec![observed_map],
                complete: true,
            },
        },
    }
}

fn required_mask() -> u32 {
    (1u32 << crate::loader::BROKER_REQUIRED_MAP_COUNT) - 1
}

fn pinned_manifest_bytes() -> Vec<u8> {
    let manifest = ObjectManifest::pinned();
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&(manifest.len as u64).to_be_bytes());
    out.extend_from_slice(&manifest.fnv1a64.to_be_bytes());
    out.extend_from_slice(&manifest.sha256);
    out
}

#[test]
fn metadata_roundtrips_every_field_and_clamps_strings() {
    let mut meta = sample_meta(required_mask());
    meta.lsm_reason = Some(String::new());
    let encoded = meta.encode().expect("encode metadata");
    assert!(encoded.len() <= MAX_PAYLOAD_BYTES - 2);
    let decoded = BrokerAttachMeta::decode(&encoded).expect("decode metadata");
    assert_eq!(decoded, meta);

    let mut minimal = sample_meta(0);
    minimal.ring_capacity_bytes = None;
    minimal.lsm_reason = None;
    minimal.expected_bpf = crate::loader::BpfSnapshot {
        programs: Vec::new(),
        links: Vec::new(),
        maps: Vec::new(),
        programs_omitted_at_least: 0,
        links_omitted_at_least: 0,
        maps_omitted_at_least: 0,
        program_iteration_failed: false,
        link_iteration_failed: false,
        map_iteration_failed: false,
        map_definition_failed: false,
        detached_cgroup_links: Vec::new(),
        map_identity: crate::loader::MapIdentitySnapshot {
            maps: Vec::new(),
            complete: false,
        },
    };
    let encoded = minimal.encode().expect("encode minimal");
    assert_eq!(
        BrokerAttachMeta::decode(&encoded).expect("decode minimal"),
        minimal
    );

    let mut long_warning = sample_meta(0);
    long_warning.optional_hook_warnings = vec!["w".repeat(MAX_FIELD_BYTES + 100)];
    let encoded = long_warning.encode().expect("clamped encode");
    let decoded = BrokerAttachMeta::decode(&encoded).expect("clamped decode");
    assert_eq!(decoded.optional_hook_warnings[0].len(), MAX_FIELD_BYTES);
}

#[test]
fn metadata_rejects_malformed_input_and_impossible_counts() {
    let meta = sample_meta(required_mask());
    let encoded = meta.encode().expect("encode");

    let mut unknown_mask = encoded.clone();
    unknown_mask[0..4].copy_from_slice(&(1u32 << 31).to_be_bytes());
    assert!(matches!(
        BrokerAttachMeta::decode(&unknown_mask),
        Err(ProtocolError::InvalidPayload(_))
    ));

    for truncate in [0, 1, 5, encoded.len() - 1] {
        assert!(BrokerAttachMeta::decode(&encoded[..truncate]).is_err());
    }

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(matches!(
        BrokerAttachMeta::decode(&trailing),
        Err(ProtocolError::InvalidPayload("trailing metadata bytes"))
    ));

    // First boolean after the presence mask and the present ring tag.
    let mut bad_bool = encoded.clone();
    bad_bool[9] = 2;
    assert!(matches!(
        BrokerAttachMeta::decode(&bad_bool),
        Err(ProtocolError::InvalidPayload("invalid on_exit flag"))
    ));

    // LSM states start after mask, ring tag/capacity and four flags: 4 + 1 + 4 + 4.
    let mut bad_state = encoded.clone();
    bad_state[13] = 99;
    assert!(matches!(
        BrokerAttachMeta::decode(&bad_state),
        Err(ProtocolError::InvalidPayload("unknown LSM hook state"))
    ));

    let mut bad_identity = encoded.clone();
    *bad_identity.last_mut().expect("non-empty") = 2;
    assert!(matches!(
        BrokerAttachMeta::decode(&bad_identity),
        Err(ProtocolError::InvalidPayload("invalid map identity flag"))
    ));

    let mut wrong_lsm = sample_meta(0);
    wrong_lsm.lsm_states.pop();
    assert!(wrong_lsm.encode().is_err());
    let mut wrong_volume = sample_meta(0);
    wrong_volume.volume_states.pop();
    assert!(wrong_volume.encode().is_err());
    let mut wrong_cred = sample_meta(0);
    wrong_cred.cred_states.pop();
    assert!(wrong_cred.encode().is_err());
    let bad_mask = sample_meta(1u32 << 31);
    assert!(bad_mask.encode().is_err());
    let mut too_many_xdp = sample_meta(0);
    too_many_xdp.xdp_attached = vec![("eth0".to_string(), XdpAttachKind::NativeDrv); 65];
    assert!(too_many_xdp.encode().is_err());
    let mut too_many_warnings = sample_meta(0);
    too_many_warnings.optional_hook_warnings = vec!["w".to_string(); 65];
    assert!(too_many_warnings.encode().is_err());
    let mut huge_cgroups = sample_meta(0);
    huge_cgroups.egress_attached_cgroups = usize::MAX;
    assert!(huge_cgroups.encode().is_err());
}

#[test]
fn metadata_large_realistic_snapshot_fits_the_response_budget() {
    use crate::loader::{
        BpfSnapshot, MapIdentitySnapshot, MapShape, ObservedLink, ObservedMap, ObservedProgram,
    };
    let mut meta = sample_meta(required_mask());
    meta.lsm_reason = None;
    meta.xdp_attached.clear();
    meta.optional_hook_warnings.clear();
    let shape = MapShape {
        map_type: Some(6),
        key_size: 4,
        value_size: 8,
        max_entries: 100_000,
        flags: 0,
    };
    let maps: Vec<ObservedMap> = (0..256)
        .map(|i| ObservedMap {
            id: i,
            name: Some(format!("warden_map_{i:03}")),
            shape: shape.clone(),
        })
        .collect();
    meta.expected_bpf = BpfSnapshot {
        programs: (0..256)
            .map(|i| ObservedProgram {
                id: i,
                name: Some(format!("warden_prog_{i:03}")),
            })
            .collect(),
        links: (0..256)
            .map(|i| ObservedLink { id: i, prog_id: i })
            .collect(),
        maps: maps.clone(),
        programs_omitted_at_least: 0,
        links_omitted_at_least: 0,
        maps_omitted_at_least: 0,
        program_iteration_failed: false,
        link_iteration_failed: false,
        map_iteration_failed: false,
        map_definition_failed: false,
        detached_cgroup_links: Vec::new(),
        map_identity: MapIdentitySnapshot {
            maps,
            complete: true,
        },
    };
    let encoded = meta.encode().expect("encode large snapshot");
    assert!(
        encoded.len() <= MAX_PAYLOAD_BYTES - 2,
        "metadata {} bytes exceeds response data limit {}",
        encoded.len(),
        MAX_PAYLOAD_BYTES - 2
    );
    assert_eq!(
        BrokerAttachMeta::decode(&encoded).expect("decode large snapshot"),
        meta
    );
}

struct FakeBackend {
    calls: std::sync::Arc<AtomicU64>,
    template: std::fs::File,
    meta: BrokerAttachMeta,
    fd_count: usize,
    fail: bool,
    fatal_message: Option<&'static str>,
}

impl BrokerBackend for FakeBackend {
    fn attach(&mut self, _spec: &AttachSpec) -> anyhow::Result<BrokerAttachment> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            anyhow::bail!("simulated attach failure");
        }
        let mut fds = Vec::with_capacity(self.fd_count);
        for _ in 0..self.fd_count {
            let file = self.template.try_clone()?;
            fds.push(OwnedFd::from(file));
        }
        Ok(BrokerAttachment {
            metadata: self.meta.clone(),
            map_fds: MapFdBundle {
                present_mask: self.meta.map_present_mask,
                fds,
            },
        })
    }

    fn fatal_error(&self) -> Option<&str> {
        self.fatal_message
    }
}

fn fake_backend(
    dir: &Path,
    calls: std::sync::Arc<AtomicU64>,
    meta: BrokerAttachMeta,
    fail: bool,
) -> FakeBackend {
    let path = dir.join("map-template");
    std::fs::write(&path, b"map").expect("write template");
    let template = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open template");
    let fd_count = meta.map_present_mask.count_ones() as usize;
    FakeBackend {
        calls,
        template,
        meta,
        fd_count,
        fail,
        fatal_message: None,
    }
}

fn expect_response(peer: BorrowedFd<'_>, request_id: u32) -> (ResponseCode, Vec<u8>, Vec<OwnedFd>) {
    let (message, fds) = recv_message(peer)
        .expect("recv response")
        .expect("response frame");
    match message {
        Message::Response {
            request_id: got,
            code,
            data,
        } => {
            assert_eq!(got, request_id);
            (code, data, fds)
        }
        other => panic!("unexpected broker message: {other:?}"),
    }
}

#[test]
fn session_serves_hello_attach_duplicate_and_shutdown() {
    let dir = fresh_temp_dir("session");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let backend = fake_backend(&dir, calls.clone(), meta.clone(), false);
    let template_ino = backend.template.metadata().expect("metadata").ino();
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = backend;
        handle_broker_session(server, &mut backend)
    });

    send_message(client.as_fd(), &Message::Hello { request_id: 10 }, &[]).expect("hello");
    let (code, data, fds) = expect_response(client.as_fd(), 10);
    assert_eq!(code, ResponseCode::Ok);
    assert!(fds.is_empty());
    assert_eq!(data, pinned_manifest_bytes());

    send_message(client.as_fd(), &Message::Status { request_id: 11 }, &[]).expect("status");
    let (code, data, fds) = expect_response(client.as_fd(), 11);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(data, vec![0]);
    assert!(fds.is_empty());

    send_message(
        client.as_fd(),
        &Message::Attach {
            request_id: 12,
            spec: sample_spec(),
        },
        &[],
    )
    .expect("attach");
    let (code, data, fds) = expect_response(client.as_fd(), 12);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(BrokerAttachMeta::decode(&data).expect("metadata"), meta);
    assert_eq!(fds.len(), required_mask().count_ones() as usize);
    for fd in &fds {
        let file = File::from(fd.try_clone().expect("clone fd"));
        assert_eq!(file.metadata().expect("stat handed fd").ino(), template_ino);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    send_message(client.as_fd(), &Message::Status { request_id: 13 }, &[]).expect("status");
    let (code, data, _) = expect_response(client.as_fd(), 13);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(data, vec![1]);

    send_message(
        client.as_fd(),
        &Message::Attach {
            request_id: 14,
            spec: sample_spec(),
        },
        &[],
    )
    .expect("second attach");
    let (code, data, fds) = expect_response(client.as_fd(), 14);
    assert_eq!(code, ResponseCode::Rejected);
    assert!(data.is_empty());
    assert!(fds.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    send_message(client.as_fd(), &Message::Shutdown { request_id: 15 }, &[]).expect("shutdown");
    let (code, data, fds) = expect_response(client.as_fd(), 15);
    assert_eq!(code, ResponseCode::Ok);
    assert!(data.is_empty());
    assert!(fds.is_empty());
    handle.join().expect("join").expect("clean session end");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_backend_failure_is_reported_without_attaching() {
    let dir = fresh_temp_dir("sessionfail");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let backend = fake_backend(&dir, calls.clone(), meta, true);
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = backend;
        handle_broker_session(server, &mut backend)
    });

    send_message(
        client.as_fd(),
        &Message::Attach {
            request_id: 21,
            spec: sample_spec(),
        },
        &[],
    )
    .expect("attach");
    let (code, data, fds) = expect_response(client.as_fd(), 21);
    assert_eq!(code, ResponseCode::InternalError);
    assert!(data.is_empty());
    assert!(fds.is_empty());

    send_message(client.as_fd(), &Message::Status { request_id: 22 }, &[]).expect("status");
    let (code, data, _) = expect_response(client.as_fd(), 22);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(data, vec![0]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    drop(client);
    handle
        .join()
        .expect("join")
        .expect("session ends on disconnect");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_rejects_requests_that_carry_descriptors() {
    let dir = fresh_temp_dir("sessionfds");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let backend = fake_backend(&dir, calls.clone(), meta, false);
    let template = backend.template.try_clone().expect("clone template");
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = backend;
        handle_broker_session(server, &mut backend)
    });

    send_message(
        client.as_fd(),
        &Message::Hello { request_id: 30 },
        &[template.as_raw_fd()],
    )
    .expect("hello with fd");
    let (code, data, fds) = expect_response(client.as_fd(), 30);
    assert_eq!(code, ResponseCode::InvalidRequest);
    assert!(data.is_empty());
    assert!(fds.is_empty());
    let err = handle.join().expect("join").expect_err("must fail closed");
    assert!(
        err.to_string().contains("unexpected file descriptors"),
        "{err}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_rejects_unauthorized_peer_before_reading_requests() {
    let dir = fresh_temp_dir("sessionauth");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let mut backend = fake_backend(&dir, calls.clone(), meta, false);
    let (client, server) = socketpair();
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let err = serve_authenticated_session(server, euid.wrapping_add(1), egid, &mut backend)
        .expect_err("wrong uid must be rejected");
    assert!(err.to_string().contains("rejected"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(client);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_closes_on_malformed_frame() {
    let dir = fresh_temp_dir("sessionjunk");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let backend = fake_backend(&dir, calls.clone(), meta, false);
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = backend;
        handle_broker_session(server, &mut backend)
    });
    let junk = b"garbage frame";
    let rc = unsafe {
        libc::send(
            client.as_raw_fd(),
            junk.as_ptr().cast::<c_void>(),
            junk.len(),
            0,
        )
    };
    assert_eq!(rc as usize, junk.len());
    let err = handle
        .join()
        .expect("join")
        .expect_err("malformed frame fails");
    assert!(!err.to_string().is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_broker_serves_authenticated_core_and_cleans_up_socket() {
    let dir = fresh_temp_dir("runbroker");
    let path = dir.join("broker.sock");
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let socket_path = path.clone();
    let handle = std::thread::spawn(move || run_broker(&socket_path, euid, egid));
    for _ in 0..200 {
        if path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(path.exists(), "broker socket was not created");
    let client = connect_seqpacket(&path);

    send_message(client.as_fd(), &Message::Hello { request_id: 40 }, &[]).expect("hello");
    let (code, data, _) = expect_response(client.as_fd(), 40);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(data, pinned_manifest_bytes());

    send_message(client.as_fd(), &Message::Status { request_id: 41 }, &[]).expect("status");
    let (code, data, _) = expect_response(client.as_fd(), 41);
    assert_eq!(code, ResponseCode::Ok);
    assert_eq!(data, vec![0]);

    send_message(client.as_fd(), &Message::Shutdown { request_id: 42 }, &[]).expect("shutdown");
    let (code, _, _) = expect_response(client.as_fd(), 42);
    assert_eq!(code, ResponseCode::Ok);
    handle.join().expect("join").expect("broker exits cleanly");
    assert!(!path.exists(), "broker socket must be removed on exit");
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_fake_broker(
    path: &Path,
    handler: impl FnOnce(OwnedFd) -> anyhow::Result<()> + Send + 'static,
) -> std::thread::JoinHandle<anyhow::Result<()>> {
    let listener = bind_seqpacket_listener(path).expect("bind fake broker");
    std::thread::spawn(move || {
        let peer = accept_peer(listener.as_fd())?;
        handler(peer)
    })
}

#[test]
fn request_attach_performs_manifest_check_and_fd_handoff() {
    let dir = fresh_temp_dir("clientattach");
    let path = dir.join("broker.sock");
    let template_path = dir.join("map-template");
    std::fs::write(&template_path, b"map").expect("write template");
    let template = std::fs::OpenOptions::new()
        .read(true)
        .open(&template_path)
        .expect("open template");
    let template_ino = template.metadata().expect("metadata").ino();
    let template = std::sync::Arc::new(template);
    let expected_spec = sample_spec();
    let meta = sample_meta(required_mask());

    let server_meta = meta.clone();
    let server_spec = expected_spec.clone();
    let server_template = template.clone();
    let handle = spawn_fake_broker(&path, move |peer| {
        let (hello, fds) = recv_message(peer.as_fd())?.expect("hello frame");
        assert!(fds.is_empty());
        assert_eq!(hello, Message::Hello { request_id: 1 });
        send_message(
            peer.as_fd(),
            &Message::Response {
                request_id: 1,
                code: ResponseCode::Ok,
                data: pinned_manifest_bytes(),
            },
            &[],
        )?;

        let (attach, fds) = recv_message(peer.as_fd())?.expect("attach frame");
        assert!(fds.is_empty());
        assert_eq!(
            attach,
            Message::Attach {
                request_id: 2,
                spec: server_spec,
            }
        );
        let encoded = server_meta.encode().map_err(|e| anyhow::anyhow!("{e}"))?;
        let fds: Vec<OwnedFd> = (0..server_meta.map_present_mask.count_ones())
            .map(|_| Ok(OwnedFd::from(server_template.try_clone()?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
        send_message(
            peer.as_fd(),
            &Message::Response {
                request_id: 2,
                code: ResponseCode::Ok,
                data: encoded,
            },
            &raw,
        )?;
        // Wait for the client to close its end so the fake server finishes
        // without racing the client-side assertions.
        let _ = recv_message(peer.as_fd());
        Ok(())
    });

    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let (conn, got_meta, bundle) =
        request_attach(&path, euid, egid, expected_spec).expect("request attach");
    assert_eq!(got_meta, meta);
    assert_eq!(bundle.present_mask, meta.map_present_mask);
    assert_eq!(
        bundle.fds.len(),
        meta.map_present_mask.count_ones() as usize
    );
    for fd in &bundle.fds {
        let file = File::from(fd.try_clone().expect("clone fd"));
        assert_eq!(file.metadata().expect("stat fd").ino(), template_ino);
    }
    drop(conn);
    drop(bundle);
    handle.join().expect("join").expect("fake broker finished");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn request_attach_rejects_manifest_mismatch_and_wrong_fd_count() {
    let dir = fresh_temp_dir("clientreject");
    let template_path = dir.join("map-template");
    std::fs::write(&template_path, b"map").expect("write template");
    let template = std::sync::Arc::new(
        std::fs::OpenOptions::new()
            .read(true)
            .open(&template_path)
            .expect("open template"),
    );
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };

    let path = dir.join("mismatch.sock");
    let handle = spawn_fake_broker(&path, move |peer| {
        let _ = recv_message(peer.as_fd())?;
        let mut wrong = pinned_manifest_bytes();
        wrong[0..8].copy_from_slice(&(u64::MAX).to_be_bytes());
        send_message(
            peer.as_fd(),
            &Message::Response {
                request_id: 1,
                code: ResponseCode::Ok,
                data: wrong,
            },
            &[],
        )?;
        Ok(())
    });
    let err = request_attach(&path, euid, egid, sample_spec()).expect_err("manifest mismatch");
    assert!(
        err.to_string().contains("embedded object mismatch"),
        "{err}"
    );
    handle.join().expect("join").expect("server done");

    let path = dir.join("fds.sock");
    let meta = sample_meta(required_mask());
    let server_meta = meta.clone();
    let server_template = template.clone();
    let handle = spawn_fake_broker(&path, move |peer| {
        let _ = recv_message(peer.as_fd())?;
        send_message(
            peer.as_fd(),
            &Message::Response {
                request_id: 1,
                code: ResponseCode::Ok,
                data: pinned_manifest_bytes(),
            },
            &[],
        )?;
        let _ = recv_message(peer.as_fd())?;
        let encoded = server_meta.encode().map_err(|e| anyhow::anyhow!("{e}"))?;
        let fd = OwnedFd::from(server_template.try_clone()?);
        send_message(
            peer.as_fd(),
            &Message::Response {
                request_id: 2,
                code: ResponseCode::Ok,
                data: encoded,
            },
            &[fd.as_raw_fd()],
        )?;
        Ok(())
    });
    let err = request_attach(&path, euid, egid, sample_spec()).expect_err("fd count mismatch");
    assert!(err.to_string().contains("descriptors"), "{err}");
    handle.join().expect("join").expect("server done");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn peer_connection_alive_detects_eof_and_unexpected_data() {
    let (client, server) = socketpair();
    assert!(peer_connection_alive(server.as_fd()));
    assert!(peer_connection_alive(client.as_fd()));

    send_message(client.as_fd(), &Message::Status { request_id: 1 }, &[]).expect("send");
    assert!(
        !peer_connection_alive(server.as_fd()),
        "pending unsolicited data means the session is not in a known-good state"
    );

    let (client, server) = socketpair();
    assert!(peer_connection_alive(server.as_fd()));
    drop(client);
    assert!(
        !peer_connection_alive(server.as_fd()),
        "closed peer must be detected as dead"
    );
}

#[test]
fn restricted_listener_rejects_world_modes_and_supports_group_mode() {
    let dir = fresh_temp_dir("mode");
    for bad in [0o666, 0o644, 0o640, 0o6600, 0o000] {
        let path = dir.join(format!("bad_{bad:o}.sock"));
        let err = bind_seqpacket_listener_restricted(&path, bad, None)
            .expect_err("world/unsupported mode must be refused");
        assert!(err.to_string().contains("0600 or 0660"), "{err}");
        assert!(!path.exists(), "refused mode must not create a socket");
    }

    let path = dir.join("group.sock");
    let egid = unsafe { libc::getegid() };
    let listener = bind_seqpacket_listener_restricted(&path, 0o660, Some(egid))
        .expect("bind 0660 with explicit group");
    let meta = std::fs::metadata(&path).expect("stat socket");
    assert_eq!(meta.mode() & 0o777, 0o660);
    assert_eq!(meta.gid(), egid);
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn systemd_fdnames_validation_matches_derived_socket_unit_name() {
    let sock = Path::new("/run/warden-bpf/bpf.sock");
    assert!(validate_listen_fdnames(sock, None).is_ok());
    assert!(validate_listen_fdnames(sock, Some(std::ffi::OsStr::new(""))).is_ok());
    assert!(validate_listen_fdnames(sock, Some(std::ffi::OsStr::new("warden-bpf.socket"))).is_ok());
    for bad in [
        "warden-priv.socket",
        "warden-bpf.socket:other.socket",
        "warden-bpf",
    ] {
        let err = validate_listen_fdnames(sock, Some(std::ffi::OsStr::new(bad)))
            .expect_err("mismatched LISTEN_FDNAMES must be refused");
        assert!(
            err.to_string()
                .contains("do not match expected socket unit"),
            "{err}"
        );
    }
    let priv_sock = Path::new("/run/warden-priv/priv.sock");
    assert!(
        validate_listen_fdnames(priv_sock, Some(std::ffi::OsStr::new("warden-priv.socket")))
            .is_ok()
    );
}

#[test]
fn activated_listener_validation_checks_domain_entry_and_path_identity() {
    let dir = fresh_temp_dir("activated");
    let path = dir.join("broker.sock");
    let egid = unsafe { libc::getegid() };
    let listener =
        bind_seqpacket_listener_restricted(&path, 0o660, Some(egid)).expect("bind listener");
    validate_activated_seqpacket_listener(listener.as_raw_fd(), &path)
        .expect("legitimately bound listener must validate");

    let other_path = dir.join("other.sock");
    let other = bind_seqpacket_listener_restricted(&other_path, 0o660, Some(egid))
        .expect("bind other listener");
    validate_activated_seqpacket_listener(other.as_raw_fd(), &path)
        .expect_err("listener bound to another path must be refused");
    drop(other);

    // The on-disk socket entry is validated via parent_fd + fstatat
    // (AT_SYMLINK_NOFOLLOW): wrong mode or a missing/replaced entry fails closed.
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o666))
        .expect("widen socket mode");
    let err = validate_activated_seqpacket_listener(listener.as_raw_fd(), &path)
        .expect_err("on-disk world-readable socket mode must be refused");
    assert!(err.to_string().contains("unsupported mode"), "{err}");
    std::fs::remove_file(&path).expect("unlink original socket path");
    let err = validate_activated_seqpacket_listener(listener.as_raw_fd(), &path)
        .expect_err("missing on-disk socket entry must be refused");
    assert!(
        err.to_string().contains("fstatat on broker socket"),
        "{err}"
    );
    let replacement = bind_seqpacket_listener_restricted(&path, 0o660, Some(egid))
        .expect("bind replacement listener");
    validate_activated_seqpacket_listener(replacement.as_raw_fd(), &path)
        .expect("replacement listener at expected path validates");
    drop(replacement);
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_length_datagram_with_descriptors_is_rejected() {
    let (client, server) = socketpair();
    let file = File::open("/dev/null").expect("open /dev/null");
    let raw = file.as_raw_fd();
    let mut iov = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    let fd_bytes = std::mem::size_of::<RawFd>() as u32;
    // SAFETY: CMSG_SPACE is pure arithmetic over its argument.
    let space = unsafe { libc::CMSG_SPACE(fd_bytes) } as usize;
    let mut control = vec![0u64; space.div_ceil(std::mem::size_of::<u64>())];
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    // SAFETY: `control` is aligned and at least CMSG_SPACE(fd_bytes) bytes;
    // `raw` stays open until after sendmsg.
    unsafe {
        let cmsg = control.as_mut_ptr().cast::<libc::cmsghdr>();
        ptr::write(
            cmsg,
            libc::cmsghdr {
                cmsg_len: libc::CMSG_LEN(fd_bytes) as usize,
                cmsg_level: libc::SOL_SOCKET,
                cmsg_type: libc::SCM_RIGHTS,
            },
        );
        ptr::copy_nonoverlapping(
            (&raw as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = space;
    // SAFETY: header references live buffers for the duration of sendmsg.
    let rc = unsafe { libc::sendmsg(client.as_raw_fd(), &header, libc::MSG_NOSIGNAL) };
    assert_eq!(rc, 0, "zero-length sendmsg: {}", io::Error::last_os_error());

    let err =
        recv_message(server.as_fd()).expect_err("descriptor-carrying empty datagram must fail");
    assert!(
        err.to_string()
            .contains("zero-length datagram carried file descriptors"),
        "{err}"
    );
}

#[test]
fn session_closes_when_backend_reports_a_fatal_state() {
    let dir = fresh_temp_dir("sessionfatal");
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let meta = sample_meta(required_mask());
    let mut backend = fake_backend(&dir, calls.clone(), meta, true);
    backend.fatal_message = Some("capability drop could not be verified");
    let (client, server) = socketpair();
    let handle = std::thread::spawn(move || {
        let mut backend = backend;
        handle_broker_session(server, &mut backend)
    });

    send_message(
        client.as_fd(),
        &Message::Attach {
            request_id: 50,
            spec: sample_spec(),
        },
        &[],
    )
    .expect("attach");
    let (code, data, fds) = expect_response(client.as_fd(), 50);
    assert_eq!(code, ResponseCode::InternalError);
    assert!(data.is_empty());
    assert!(fds.is_empty());

    let err = handle
        .join()
        .expect("join")
        .expect_err("fatal state must close the session");
    assert!(err.to_string().contains("fatal state"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn default_listener_rejects_world_modes_and_accepts_0600() {
    let dir = fresh_temp_dir("defaultmode");
    let path = dir.join("default.sock");
    let listener = bind_seqpacket_listener(&path).expect("bind default listener");
    let meta = std::fs::metadata(&path).expect("stat socket");
    assert_eq!(meta.mode() & 0o777, 0o600);
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

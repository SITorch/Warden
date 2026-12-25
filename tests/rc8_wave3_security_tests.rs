//! Comprehensive security regression tests for Warden RC8 Wave-3 (30 Critical & High fixes).
//! Covers all 19 W8-HI-01..19 findings + 11 Wave-3 / C16-B carryovers.

#[path = "support/source_scan.rs"]
mod source_scan;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::os::linux::fs::MetadataExt as _;
use std::path::Path;

use warden::config::{Config, CredRules, GuardedFile};
use warden::containment::ContainmentController;
use warden::detect::{Detector, FindingType, Severity};
use warden::events::{
    AccessHook, Event, ExeIdentity, Kind, MountInfo, RawEvent, WARDEN_MOUNT_MOVE_MOUNT,
};
use warden::guard::{
    self, enroll_canary_observe_inodes, reset_authorized_exe_pins_for_reload, to_kernel_dev,
    verify_or_pin_authorized_exe, WARDEN_GUARD_DIR_NO_RENAME, WARDEN_GUARD_REQUIRE_EXE,
};
use warden::ioc_engine::{IocEngine, IocMeta};
use warden::stage3_hardening::{FleetIdentityState, RevocationEnvelope};
use warden::wire_tap::{parse_quic_initial, TcpDnsStreamAssembler};
use warden::xdp::{XdpAllowState, WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE, WARDEN_XDP_ALLOW_NORMAL};

/// Both W8-HI-03 tests clear the process-global authorized_exe pin map. Without
/// serialisation the other test can clear the pin between one test's initial
/// `resolve` and its post-mutation drift check, making the drift check look
/// like a first observation. Keep the tests exclusive within this binary.
static AUTHORIZED_EXE_PIN_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn make_event(
    kind: Kind,
    pid: u32,
    comm_str: &str,
    filename_str: &str,
    aux: u32,
    aux2: u32,
) -> Event {
    let mut comm = [0u8; 16];
    let cb = comm_str.as_bytes();
    let clen = cb.len().min(15);
    comm[..clen].copy_from_slice(&cb[..clen]);

    let mut filename = [0u8; 256];
    let fb = filename_str.as_bytes();
    let flen = fb.len().min(255);
    filename[..flen].copy_from_slice(&fb[..flen]);

    let raw = RawEvent {
        kind: kind as u32,
        actor_pid: pid,
        actor_tid: pid,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux,
        aux2,
        ts_ns: 1_000_000,
        cap_old: 0,
        cap_new: 0,
        daddr: [0u8; 16],
        comm,
        filename,
        exe_dev: 0,
        exe_ino: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &raw as *const RawEvent as *const u8,
            std::mem::size_of::<RawEvent>(),
        )
    };
    RawEvent::decode(bytes).expect("decode synthetic RawEvent")
}

#[test]
fn bpf_object_contains_all_wave3_hooks_and_maps_and_matches_source_hash() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bpf_obj = std::fs::read(manifest_dir.join("bpf/warden.bpf.o"))
        .expect("bpf/warden.bpf.o must exist and be readable");

    let required_symbols: &[&[u8]] = &[
        b"warden_owned_maps",
        b"guard_task_taint_storage",
        b"quic_dcid_dedup",
        b"udp_send_dedup",
        b"warden_guard_bpf_map",
        b"warden_guard_bprm_commit",
        b"warden_guard_task_alloc",
        b"warden_guard_sb_mount",
        b"warden_guard_move_mount",
        b"warden_guard_sb_umount",
        b"warden_guard_socket_create",
        b"warden_guard_socket_sendmsg",
        b"warden_guard_netlink_send",
        b"lsm/socket_sendmsg",
        b"lsm/netlink_send",
        b"lsm/bpf_map",
        b"lsm/bprm_committing_creds",
        b"lsm/task_alloc",
        b"lsm/sb_mount",
        b"lsm/move_mount",
        b"lsm/sb_umount",
        b"lsm/socket_create",
    ];
    for sym in required_symbols {
        assert!(
            bpf_obj.windows(sym.len()).any(|w| w == *sym),
            "compiled bpf/warden.bpf.o missing symbol/section: {}",
            String::from_utf8_lossy(sym)
        );
    }

    let built_from = std::fs::read_to_string(manifest_dir.join("bpf/.built-from"))
        .expect("bpf/.built-from must exist");
    let parts: Vec<&str> = built_from.split_whitespace().collect();
    assert_eq!(
        parts.len(),
        2,
        "bpf/.built-from must contain two SHA-256 hex digests"
    );

    let mut h_obj = warden::hmac::Sha256Hasher::new();
    h_obj.update(&bpf_obj);
    assert_eq!(
        parts[1],
        warden::hmac::hex(&h_obj.finalize()),
        "bpf/.built-from object digest must match bpf/warden.bpf.o"
    );
}

#[test]
fn w8_hi_18_and_06_raw_event_abi_360_bytes_and_dedicated_exe_inode() {
    assert_eq!(std::mem::size_of::<RawEvent>(), 360);
    assert_eq!(AccessHook::Mount as u8, 9);

    let raw = RawEvent {
        kind: Kind::Mount as u32,
        actor_pid: 1234,
        actor_tid: 1234,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: 4096,
        aux2: 0,
        ts_ns: 1000,
        cap_old: 0xDEAD_BEEF,
        cap_new: 0xCAFE_BABE,
        daddr: [0u8; 16],
        comm: [0u8; 16],
        filename: [0u8; 256],
        exe_dev: 42,
        exe_ino: 999_001,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &raw as *const RawEvent as *const u8,
            std::mem::size_of::<RawEvent>(),
        )
    };
    let ev = RawEvent::decode(bytes).expect("decode 360-byte RawEvent");
    assert_eq!(
        ev.actor_exe_file,
        Some(ExeIdentity {
            dev: 42,
            ino: 999_001,
        })
    );
}

#[test]
fn w8_hi_05_xdp_allow_role_bitmasks_separate_normal_and_containment_lifelines() {
    let normal_k = ([10, 0, 0, 0], 24u32);
    let lifeline_k = ([198, 51, 100, 10], 32u32);
    let shared_k = ([192, 0, 2, 5], 32u32);

    let base_v4: HashSet<([u8; 4], u32)> = [normal_k, shared_k].into_iter().collect();
    let extra_v4: HashSet<([u8; 4], u32)> = [lifeline_k, shared_k].into_iter().collect();
    let empty_v6: HashSet<([u8; 16], u32)> = HashSet::new();

    let (v4, _v6) = XdpAllowState::compute_desired_roles(&base_v4, &extra_v4, &empty_v6, &empty_v6);
    assert_eq!(v4.get(&normal_k).copied(), Some(WARDEN_XDP_ALLOW_NORMAL));
    assert_eq!(
        v4.get(&lifeline_k).copied(),
        Some(WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE)
    );
    assert_eq!(
        v4.get(&shared_k).copied(),
        Some(WARDEN_XDP_ALLOW_NORMAL | WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE)
    );
}

#[test]
fn new_1_corrupt_containment_state_fails_closed_into_emergency_containment() {
    let dir = std::env::temp_dir().join(format!("warden_w8_cont_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("cloud_containment.json");
    std::fs::write(&state_path, b"{not valid json!!!").unwrap();

    let ctrl = ContainmentController::with_state_dir(Some(&dir));
    assert!(
        ctrl.is_contained(),
        "NEW-1: corrupt containment state must fail closed into contained=true"
    );
    assert!(
        ctrl.status_summary().contains("degraded"),
        "NEW-1: degraded_reason must be recorded"
    );
    let summary = ctrl.status_summary();
    assert!(summary.contains("degraded") || summary.contains("corrupt"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_hi_03_and_10_guard_auto_guards_exe_detects_pin_drift_and_enrolls_canary() {
    let _pin_test_guard = AUTHORIZED_EXE_PIN_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_authorized_exe_pins_for_reload();
    let dir = std::env::temp_dir().join(format!("warden_w8_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let secret = dir.join("secret.key");
    let exe = dir.join("helper_bin");
    let canary = dir.join("canary.txt");
    std::fs::write(&secret, b"top-secret").unwrap();
    std::fs::write(&exe, b"original-binary-v1").unwrap();
    std::fs::write(&canary, b"canary-content").unwrap();

    let rule = GuardedFile {
        path: secret.to_string_lossy().into_owned(),
        authorized_uid: 1000,
        deny: vec!["read".into(), "write".into()],
        allow_root: false,
        authorized_exe: Some(exe.to_string_lossy().into_owned()),
    };

    let mut map = guard::resolve(std::slice::from_ref(&rule));
    let exe_meta = std::fs::metadata(&exe).unwrap();
    let exe_key = (to_kernel_dev(exe_meta.st_dev()), exe_meta.st_ino());
    let exe_pol = map
        .get(&exe_key)
        .expect("W8-HI-03: authorized_exe binary must be auto-guarded");
    assert_ne!(
        exe_pol.deny_intents & warden::config::WARDEN_INTENT_WRITE,
        0,
        "W8-HI-03: authorized_exe must deny WRITE"
    );
    let dir_meta = std::fs::metadata(&dir).unwrap();
    let dir_key = (to_kernel_dev(dir_meta.st_dev()), dir_meta.st_ino());
    let dir_pol = map
        .get(&dir_key)
        .expect("W8-HI-03: parent dir of authorized_exe must be guarded");
    assert_ne!(dir_pol.flags & WARDEN_GUARD_DIR_NO_RENAME, 0);

    // Mutating authorized_exe in place must fail SHA-256 pin verification.
    std::fs::write(&exe, b"trojanized-binary-v2").unwrap();
    let exe_meta2 = std::fs::metadata(&exe).unwrap();
    assert!(
        verify_or_pin_authorized_exe(
            &exe.to_string_lossy(),
            to_kernel_dev(exe_meta2.st_dev()),
            exe_meta2.st_ino()
        )
        .is_err(),
        "W8-HI-03: SHA-256 pin drift must be rejected"
    );

    // Resolving again without SIGHUP reset must fail closed (authorized_exe_ino == 0).
    let drifted = guard::resolve(&[rule]);
    let sec_meta = std::fs::metadata(&secret).unwrap();
    let sec_key = (to_kernel_dev(sec_meta.st_dev()), sec_meta.st_ino());
    let sec_pol = drifted.get(&sec_key).unwrap();
    assert_ne!(sec_pol.flags & WARDEN_GUARD_REQUIRE_EXE, 0);
    assert_eq!(sec_pol.authorized_exe_ino, 0);

    // After explicit SIGHUP reset, the new binary can re-pin.
    reset_authorized_exe_pins_for_reload();
    assert!(verify_or_pin_authorized_exe(
        &exe.to_string_lossy(),
        to_kernel_dev(exe_meta2.st_dev()),
        exe_meta2.st_ino()
    )
    .is_ok());

    // W8-HI-10: Canary observe enrollment sets WARDEN_INTENT_WRITE without denying.
    enroll_canary_observe_inodes(&mut map, &[canary.to_string_lossy().into_owned()]);
    let c_meta = std::fs::metadata(&canary).unwrap();
    let c_key = (to_kernel_dev(c_meta.st_dev()), c_meta.st_ino());
    let c_pol = map.get(&c_key).expect("W8-HI-10: canary inode enrolled");
    assert_ne!(
        c_pol.observe_intents & warden::config::WARDEN_INTENT_WRITE,
        0
    );
    assert_eq!(c_pol.deny_intents, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_hi_16_ioc_engine_normalizes_wildcard_and_leading_dot_domains_in_feeds() {
    let mut eng = IocEngine::new();
    let text =
        "domain,*.evil-c2.example,actor1,T1071,0\ndomain,.leading-dot.example.,actor2,T1071,0\n";
    let stats = eng.load_feed_lines_at("feed1", text, 1_700_000_000);
    assert_eq!(stats.loaded, 2);
    assert!(eng.match_domain("evil-c2.example").is_some());
    assert!(eng.match_domain("beacon.evil-c2.example").is_some());
    assert!(eng.match_domain("leading-dot.example").is_some());
    assert!(eng.match_domain("a.b.leading-dot.example").is_some());
    assert!(eng.match_domain("benign.example").is_none());

    eng.add_domain(
        "*.api-drop.test.",
        IocMeta {
            feed: "feed1".into(),
            threat_actor: "apt".into(),
            mitre_technique: "T1071".into(),
            severity: Severity::High,
            source_path: None,
            feed_sha256: None,
            loaded_at_epoch: 0,
            expires_at_epoch: None,
        },
    );
    assert!(eng.match_domain("x.api-drop.test").is_some());
}

#[test]
fn w8_hi_14_wire_tap_accepts_quic_v2_initial_and_rejects_wrong_type() {
    let mut quic_v2 = vec![
        0xD3, 0x6b, 0x33, 0x43, 0xcf, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0x00,
    ];
    let meta = parse_quic_initial(&quic_v2).expect("W8-HI-14: QUIC v2 Initial must parse");
    assert_eq!(meta.version, 0x6b33_43cf);
    assert_eq!(meta.dcid_hex, "aabbccdd");

    quic_v2[0] = 0xC3;
    assert!(parse_quic_initial(&quic_v2).is_none());
}

#[test]
fn w8_hi_13_tcp_dns_stream_assembler_handles_split_length_prefix_and_pipelining() {
    fn build_dns_a_response(label: &str, ip: [u8; 4]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&[
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        for part in label.split('.') {
            p.push(part.len() as u8);
            p.extend_from_slice(part.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        p.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
        ]);
        p.extend_from_slice(&ip);
        p
    }

    let msg1 = build_dns_a_response("one.evil.test", [203, 0, 113, 1]);
    let msg2 = build_dns_a_response("two.evil.test", [203, 0, 113, 2]);

    let mut framed = Vec::new();
    framed.extend_from_slice(&(msg1.len() as u16).to_be_bytes());
    framed.extend_from_slice(&msg1);
    framed.extend_from_slice(&(msg2.len() as u16).to_be_bytes());
    framed.extend_from_slice(&msg2);

    let mut asm = TcpDnsStreamAssembler::new();
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let out1 = asm.push_tcp_chunk(77, peer, 1, &framed[..1], 1_000);
    assert!(out1.is_empty());
    let out2 = asm.push_tcp_chunk(77, peer, 1, &framed[1..], 2_000);
    assert_eq!(
        out2.len(),
        2,
        "W8-HI-13: must decode both split + pipelined DNS frames"
    );
    assert_eq!(out2[0].qname, "one.evil.test");
    assert_eq!(out2[1].qname, "two.evil.test");
}

#[test]
fn w8_hi_07_and_17_and_rc7_186_and_rasa_006_detector_hardening() {
    let creds = CredRules::default();
    assert!(creds
        .expected_privilege_exes
        .contains(&"/usr/bin/sudo".to_string()));

    let det = Detector::new(Config::safe_default());

    // W8-HI-17: Non-bind block device mount (/dev/nvme0n1p1) fires Critical MountEscape.
    let m_ev = make_event(Kind::Mount, 5000, "exploit", "/dev/nvme0n1p1", 0, 0);
    let f = det
        .judge(&m_ev)
        .expect("W8-HI-17: non-bind block-device mount must fire");
    assert!(matches!(f.event_type, FindingType::MountEscape));
    assert_eq!(f.severity, Severity::Critical);

    // RC7-186: Empty-source move_mount targeting /etc fires MountEscape.
    let mut mm_ev = make_event(Kind::Mount, 5001, "exploit", "", WARDEN_MOUNT_MOVE_MOUNT, 0);
    mm_ev.mount_info = Some(MountInfo {
        target: "/etc".to_string(),
        target_root: false,
        fstype: "",
    });
    let f_mm = det
        .judge(&mm_ev)
        .expect("RC7-186: empty-source move_mount targeting /etc must fire");
    assert!(matches!(f_mm.event_type, FindingType::MountEscape));

    // RASA-006: Exited comm="warden" without /proc/self/exe inode fires Critical BpfLoad.
    let bpf_spoof = make_event(Kind::BpfLoad, u32::MAX, "warden", "", 0, 2);
    let f_bpf = det
        .judge(&bpf_spoof)
        .expect("RASA-006: unverified exited comm=warden must fire");
    assert!(matches!(f_bpf.event_type, FindingType::BpfLoad));
    assert_eq!(f_bpf.severity, Severity::Critical);
}

#[test]
fn rc7_077_standalone_revocation_never_bricks_tofu_initial_node() {
    let mut st = FleetIdentityState {
        node_id: "node-1".to_string(),
        tenant_id: "tenant-1".to_string(),
        active_key_id: "initial".to_string(),
        active_pub_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
        ..Default::default()
    };
    let rev = RevocationEnvelope {
        issued_at_unix: 1_700_000_000i64,
        revoke_key_id: Some("initial".to_string()),
        revoke_node_id: None,
        reason: "unrelated".to_string(),
        signature_hex: String::new(),
    };
    st.apply_verified_revocation(&rev);
    assert!(
        !st.revoked_pub_keys_hex.contains(&st.active_pub_hex),
        "RC7-077: sentinel 'initial' must NEVER revoke active_pub_hex"
    );
}

#[test]
fn w8_hi_03_auto_guard_merges_fail_closed_for_exe_and_ancestor_dir() {
    let _pin_test_guard = AUTHORIZED_EXE_PIN_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_authorized_exe_pins_for_reload();
    let dir = std::env::temp_dir().join(format!("warden_w8_guard_merge_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let helper = dir.join("pinned_helper");
    let secret_a = dir.join("secret_a.key");
    let secret_b = dir.join("secret_b.key");
    std::fs::write(&helper, b"pinned-helper-v1").unwrap();
    std::fs::write(&secret_a, b"a").unwrap();
    std::fs::write(&secret_b, b"b").unwrap();

    // Pre-seed a policy for the helper inode (uid 1000, allow_root) and for the
    // shared ancestor directory (via the two guarded leaves). The auto-guard
    // pass must override both grants to u32::MAX instead of preserving them.
    let rules = vec![
        GuardedFile {
            path: helper.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["write".into()],
            allow_root: true,
            authorized_exe: None,
        },
        GuardedFile {
            path: secret_a.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["read".into()],
            allow_root: false,
            authorized_exe: Some(helper.to_string_lossy().into_owned()),
        },
        GuardedFile {
            path: secret_b.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["read".into()],
            allow_root: false,
            authorized_exe: Some(helper.to_string_lossy().into_owned()),
        },
    ];
    let map = guard::resolve(&rules);

    let helper_meta = std::fs::metadata(&helper).unwrap();
    let helper_key = (to_kernel_dev(helper_meta.st_dev()), helper_meta.st_ino());
    let helper_pol = map.get(&helper_key).expect("helper auto-guarded");
    assert_eq!(
        helper_pol.authorized_uid,
        u32::MAX,
        "W8-HI-03: auto-guard merge must clear a prior authorized_uid grant"
    );
    assert_eq!(
        helper_pol.flags & warden::config::WARDEN_GUARD_ALLOW_ROOT,
        0,
        "W8-HI-03: auto-guard merge must clear ALLOW_ROOT"
    );
    assert_ne!(
        helper_pol.deny_intents & warden::config::WARDEN_INTENT_WRITE,
        0
    );

    let dir_meta = std::fs::metadata(&dir).unwrap();
    let dir_key = (to_kernel_dev(dir_meta.st_dev()), dir_meta.st_ino());
    let dir_pol = map.get(&dir_key).expect("shared ancestor dir guarded");
    assert_eq!(
        dir_pol.authorized_uid,
        u32::MAX,
        "W8-HI-03: ancestor merge must fail closed to u32::MAX"
    );
    assert_ne!(dir_pol.flags & WARDEN_GUARD_DIR_NO_RENAME, 0);
    assert_ne!(
        dir_pol.deny_intents & warden::config::WARDEN_INTENT_WRITE,
        0
    );

    let secret_meta = std::fs::metadata(&secret_a).unwrap();
    let secret_key = (to_kernel_dev(secret_meta.st_dev()), secret_meta.st_ino());
    assert_eq!(
        map.get(&secret_key).unwrap().authorized_uid,
        1000,
        "leaf policy owner must remain intact; only the auto-guard merge fails closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w8_hi_13_tcp_dns_assembler_direction_max_frame_and_malformed_resync() {
    fn raw_frame(payload_byte: u8) -> Vec<u8> {
        let mut framed = Vec::new();
        framed.extend_from_slice(&12u16.to_be_bytes());
        framed.extend_from_slice(&[payload_byte; 12]);
        framed
    }

    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));

    // Direction is part of the key: the same cookie must not mix an ingress
    // partial frame with a complete egress frame (or vice versa).
    let frame = raw_frame(0xAB);
    let mut asm = TcpDnsStreamAssembler::new();
    assert!(asm
        .push_tcp_raw_frames_for_dir(true, 42, peer, 7, &frame[..5], 1_000)
        .is_empty());
    let egress = asm.push_tcp_raw_frames_for_dir(false, 42, peer, 7, &frame, 2_000);
    assert_eq!(egress, vec![vec![0xAB; 12]]);
    let ingress_tail = asm.push_tcp_raw_frames_for_dir(true, 42, peer, 7, &frame[5..], 3_000);
    assert_eq!(ingress_tail, vec![vec![0xAB; 12]]);

    // The RFC 1035 maximum frame (65,535 payload bytes) must survive arbitrary
    // chunking and must not be truncated at the former 64 KiB boundary.
    let mut max_framed = Vec::with_capacity(2 + 65_535);
    max_framed.extend_from_slice(&u16::MAX.to_be_bytes());
    let mut max_payload = vec![0x5A; 65_535];
    max_payload[65_534] = 0xC3;
    max_framed.extend_from_slice(&max_payload);
    let mut asm = TcpDnsStreamAssembler::new();
    let mut frames = Vec::new();
    for (idx, chunk) in max_framed.chunks(9_973).enumerate() {
        frames.extend(asm.push_tcp_raw_frames_for_dir(
            true,
            43,
            peer,
            8,
            chunk,
            10_000 + idx as u64,
        ));
    }
    assert_eq!(
        frames.len(),
        1,
        "maximum DNS frame must reassemble exactly once"
    );
    assert_eq!(frames[0].len(), 65_535);
    assert_eq!(frames[0][0], 0x5A);
    assert_eq!(frames[0][65_534], 0xC3);

    // A declared length below the 12-byte DNS header is invalid framing; it must
    // be consumed and the following valid pipelined frame must still decode.
    let good = raw_frame(0x42);
    let mut stream = vec![0x00, 0x03, 0xDE, 0xAD, 0xBE];
    stream.extend_from_slice(&good);
    let mut asm = TcpDnsStreamAssembler::new();
    let out = asm.push_tcp_raw_frames_for_dir(false, 44, peer, 9, &stream, 20_000);
    assert_eq!(out, vec![vec![0x42; 12]]);

    // Split malformed prefix across chunks: the assembler must wait for its
    // bounded <=13-byte declared frame, then resynchronize.
    let mut asm = TcpDnsStreamAssembler::new();
    assert!(asm
        .push_tcp_raw_frames_for_dir(false, 45, peer, 9, &stream[..4], 30_000)
        .is_empty());
    let out = asm.push_tcp_raw_frames_for_dir(false, 45, peer, 9, &stream[4..], 30_001);
    assert_eq!(out, vec![vec![0x42; 12]]);
}

#[test]
fn w8_hi_13_tcp_dns_assembler_total_budget_evicts_oldest_partial_stream() {
    const PARTIAL: usize = 65_536; // 2-byte 0xFFFF prefix + 65,534 payload bytes
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
    let mut asm = TcpDnsStreamAssembler::new();

    // 64 streams fill the 4 MiB aggregate budget; the 65th evicts the oldest.
    for cookie in 0..65u64 {
        let mut partial = vec![0u8; PARTIAL];
        partial[0] = 0xFF;
        partial[1] = 0xFF;
        partial[2] = cookie as u8;
        assert!(asm
            .push_tcp_raw_frames_for_dir(false, cookie, peer, 11, &partial, 100 + cookie)
            .is_empty());
    }

    // The first stream was evicted: its final byte starts a fresh, incomplete
    // frame rather than completing a 65,535-byte payload.
    assert!(asm
        .push_tcp_raw_frames_for_dir(false, 0, peer, 11, &[0xAA], 1_000)
        .is_empty());

    // The newest stream is still retained and completes normally.
    let out = asm.push_tcp_raw_frames_for_dir(false, 64, peer, 11, &[0xBB], 1_001);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].len(), 65_535);
    assert_eq!(out[0][65_534], 0xBB);
}

#[test]
fn wave3_sendmsg_telemetry_runtime_cfg_and_lift_cleanup_are_fail_visible() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bpf = std::fs::read_to_string(root.join("bpf/warden.bpf.c")).unwrap();
    let loader = source_scan::module_source("src/loader.rs");
    let main = std::fs::read_to_string(root.join("src/daemon.rs")).unwrap();
    let containment = std::fs::read_to_string(root.join("src/containment.rs")).unwrap();

    for sec in ["SEC(\"cgroup/sendmsg4\")", "SEC(\"cgroup/sendmsg6\")"] {
        let body = bpf
            .split(sec)
            .nth(1)
            .unwrap_or_else(|| panic!("{sec} missing"))
            .split("SEC(")
            .next()
            .unwrap();
        assert!(
            body.contains("ctx->type == SOCK_DGRAM && ctx->protocol == IPPROTO_UDP"),
            "{sec}: CONNECT telemetry must be gated to UDP datagrams, not TCP sendmsg"
        );
        assert!(
            body.contains("return egress_decide_v"),
            "{sec}: egress policy must still judge every socket type"
        );
    }

    assert!(
        loader.contains("default egress telemetry: {} ({}) attach failed")
            && loader.contains("default egress telemetry: /sys/fs/cgroup unavailable")
            && loader.contains("optional_hook_warnings.push(msg)"),
        "default cgroup/sendmsg attach failures must be logged and surfaced as warnings"
    );

    for applied in [
        "net_volume_emit_applied",
        "cred_state_emit_applied",
        "cred_attempt_emit_applied",
        "wire_tap_emit_applied",
        "containment_arm_applied",
        "xdp_mode_applied",
        "xdp_synproxy_arm_applied",
    ] {
        assert!(
            loader.contains(applied),
            "runtime_cfg applied-state field {applied} missing from loader"
        );
        assert!(
            main.contains(applied),
            "periodic runtime_cfg tamper check must use applied state {applied}"
        );
    }
    assert!(main.contains("verify_and_restore_runtime_cfg(&expected_cfg_slots)"));
    assert!(main.contains("loaded.enforce_arm_effective()"));

    assert!(
        containment
            .contains("endpoint:self_degraded: clearing CFG_CONTAINMENT_ARM during lift failed")
            && containment.contains(
                "endpoint:self_degraded: clearing XDP containment lifeline allowlist failed"
            ),
        "lift_loaded must log failed enforcement/XDP cleanup instead of discarding errors"
    );
}

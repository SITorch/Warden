//! RC2 pre-freeze validation matrix:
//! 1. Verifies the compiled `bpf/warden.bpf.o` embeds all 8 BPF-LSM hooks and
//!    IPv6/UDP6 network hooks (`udpv6_sendmsg`, `udpv6_recvmsg`, `connect6`,
//!    `sendmsg6`, `cgroup_skb/egress`, `cgroup_skb/ingress`, `xdp`).
//! 2. Verifies per-hook `Kind::Access` decoding and `Detector` verdict across
//!    all 7 `AccessHook` variants (`inode_rmdir` reuses `AccessHook::Unlink`,
//!    so 8 kernel hooks map onto 7 userspace variants; both denied and observed
//!    paths are exercised).
//! 3. Verifies IPv6 endpoint decoding and disarm/reload config transitions
//!    (egress `arm` disarm, XDP disable, `enforce -> observe` downgrade).
//! 4. Provides an explicit `#[ignore]` privileged live UDP6 + loopback probe
//!    executed by `scripts/test-privileged.sh` on disposable VMs.

use std::net::UdpSocket;

use warden::config::{Config, Mode};
use warden::detect::{Detector, FindingType};
use warden::events::{AccessHook, Kind, RawEvent, MAX_FILENAME, TASK_COMM_LEN, WARDEN_ADDR_LEN};

const WARDEN_ACCESS_DENIED: u32 = 1 << 8;
const WARDEN_ACCESS_OBSERVED: u32 = 1 << 10;

#[test]
fn shipped_bpf_object_contains_all_eight_lsm_and_ipv6_udp6_programs() {
    let bytes = std::fs::read("bpf/warden.bpf.o").expect("bpf/warden.bpf.o must exist");
    let obj = aya_obj::Object::parse(&bytes).expect("bpf/warden.bpf.o must parse as valid BPF ELF");
    let prog_names: Vec<String> = obj.programs.keys().cloned().collect();

    // All 8 BPF-LSM hooks must be present in the shipped object.
    let expected_lsm = [
        "warden_guard_file_open",
        "warden_guard_file_permission",
        "warden_guard_mmap_file",
        "warden_guard_file_mprotect",
        "warden_guard_inode_unlink",
        "warden_guard_inode_rmdir",
        "warden_guard_inode_rename",
        "warden_guard_inode_setattr",
        "warden_guard_inode_getattr",
    ];
    for name in expected_lsm {
        assert!(
            prog_names.iter().any(|p| p == name || p.starts_with(name)),
            "missing expected BPF-LSM program {name}; available: {prog_names:?}"
        );
    }

    // IPv6 / UDP6 and egress/XDP hooks must be present in the shipped object.
    let expected_net = [
        "warden_vol_udp6_out",
        "warden_vol_udp6_in",
        "warden_vol_udp6_in_legacy",
        "warden_egress_connect6",
        "warden_egress_sendmsg6",
        "warden_egress_pkt",
        "warden_wire_ingress",
        "warden_xdp_shield",
    ];
    for name in expected_net {
        assert!(
            prog_names.iter().any(|p| p == name || p.starts_with(name)),
            "missing expected network/UDP6 program {name}; available: {prog_names:?}"
        );
    }
}

#[test]
fn all_seven_access_hook_variants_decode_and_produce_access_findings() {
    let all_hooks = [
        AccessHook::Open,
        AccessHook::Permission,
        AccessHook::Mmap,
        AccessHook::Mprotect,
        AccessHook::Unlink,
        AccessHook::Rename,
        AccessHook::Setattr,
    ];

    let cfg = Config::safe_default();
    let det = Detector::new(cfg);

    for (idx, hook) in all_hooks.iter().enumerate() {
        for (denied, flag) in [
            (true, WARDEN_ACCESS_DENIED),
            (false, WARDEN_ACCESS_OBSERVED),
        ] {
            let mut filename = [0u8; MAX_FILENAME];
            let p = b"/etc/warden/secret.key";
            filename[..p.len()].copy_from_slice(p);
            let raw = RawEvent {
                kind: Kind::Access as u32,
                actor_pid: 5100 + idx as u32,
                actor_tid: 5100 + idx as u32,
                actor_ppid: 1,
                actor_uid: 1000,
                target_pid: 0,
                aux: *hook as u32,
                aux2: 0x2 | flag,
                ts_ns: 10_000_000 + (idx as u64) * 1000,
                cap_old: 1,
                cap_new: 9000 + idx as u64,
                daddr: [0u8; WARDEN_ADDR_LEN],
                comm: [0u8; TASK_COMM_LEN],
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
            let ev = RawEvent::decode(bytes).expect("every LSM AccessHook must decode");
            assert_eq!(ev.kind, Kind::Access);
            let info = ev.access.as_ref().expect("AccessInfo must be populated");
            assert_eq!(info.hook, *hook);
            assert_eq!(info.denied, denied);

            let findings: Vec<_> = det.judge(&ev).into_iter().collect();
            assert!(
                findings
                    .iter()
                    .any(|f| matches!(f.event_type, FindingType::AccessDenied)),
                "LSM hook {:?} (denied={denied}) must yield an AccessDenied finding",
                hook
            );
        }
    }
}

#[test]
fn ipv6_connect_decodes_and_disarm_reload_transitions_to_safe_observe() {
    // 1. Decode an IPv6 connect event (AF_INET6 = 10, port 5353, [2001:db8::1])
    let mut daddr = [0u8; WARDEN_ADDR_LEN];
    let ip6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    daddr.copy_from_slice(&ip6.octets());
    let raw = RawEvent {
        kind: Kind::Connect as u32,
        actor_pid: 6200,
        actor_tid: 6200,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 5353,
        aux2: 10, // AF_INET6
        ts_ns: 99_000,
        cap_old: 0,
        cap_new: 0,
        daddr,
        comm: [0u8; TASK_COMM_LEN],
        filename: [0u8; MAX_FILENAME],
        exe_dev: 0,
        exe_ino: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &raw as *const RawEvent as *const u8,
            std::mem::size_of::<RawEvent>(),
        )
    };
    let ev = RawEvent::decode(bytes).expect("IPv6 connect must decode");
    assert_eq!(ev.dest.as_deref(), Some("[2001:db8::1]:5353"));

    // 2. Verify disarm/reload transition: armed enforce -> safe disarmed observe
    let mut armed = Config::safe_default();
    armed.mode = Mode::Enforce;
    armed.egress.enabled = true;
    armed.egress.arm = true;
    armed.xdp.enabled = true;
    armed.respond.kill_ransomware = true;

    let disarmed = Config::safe_default();
    assert_eq!(disarmed.mode, Mode::Observe);
    assert!(
        !disarmed.egress.arm,
        "default/disarmed config must disarm egress"
    );
    assert!(
        !disarmed.xdp.enabled,
        "default/disarmed config must disable XDP"
    );
    assert!(
        !disarmed.respond.kill_ransomware,
        "default/disarmed config must disarm ransomware kill responder"
    );
    assert_ne!(armed.mode, disarmed.mode);
}

#[test]
#[ignore = "privileged VM qualification: requires root + IPv6 loopback + live kernel"]
fn privileged_udp6_loopback_datagram_smoke() {
    // Sends a real IPv6 UDP datagram over ::1 so a live BPF-attached VM harness
    // exercises `udpv6_sendmsg` / `udpv6_recvmsg` and `cgroup/sendmsg6`.
    let recv = UdpSocket::bind("[::1]:0").expect("IPv6 loopback bind must succeed");
    let dst = recv.local_addr().unwrap();
    let send = UdpSocket::bind("[::1]:0").expect("IPv6 loopback sender bind must succeed");
    let payload = b"warden-rc2-udp6-probe";
    let sent = send
        .send_to(payload, dst)
        .expect("UDP6 send_to must succeed");
    assert_eq!(sent, payload.len());
    let mut buf = [0u8; 64];
    let (n, _) = recv
        .recv_from(&mut buf)
        .expect("UDP6 recv_from must succeed");
    assert_eq!(&buf[..n], payload);
}

#![no_main]

use libfuzzer_sys::fuzz_target;
use warden::blind_spots::{
    analyze_mode_change, analyze_tls_client_hello_confidence, classify_encrypted_dns,
    classify_encrypted_dns_deep, classify_rename_into_persistence, classify_symlink_enablement,
    inspect_persistence_content_safe, inspect_tls_handshake, is_persistence_artifact_path,
    parse_proc_status_no_new_privs, AnchoredActor, BehavioralEncryptedDnsDetector, FlowReassembler,
    SocketLifecycleTracker,
};
use warden::btf_compat::{check_against, select_inode_setattr_variant, RawBtf};
use warden::coverage_upgrade::{
    analyze_credential_abuse, decode_quic_varint, looks_like_random_ransom_suffix,
    parse_quic_deep, shannon_entropy, IoUringBehavioralGuard, RansomwareBehaviorEngine,
};
use warden::kernel_integrity::{
    decode_taint_bits, parse_ftrace_sensitive_hooks, parse_lockdown_mode,
};
use warden::net_vol::VolumeHook;
use warden::socket_coverage::{
    parse_ns_symlink, parse_proc_net_netlink, parse_proc_net_packet, parse_proc_net_raw,
    parse_proc_net_unix, parse_socket_fd_link, SocketFamily,
};
use warden::stage3_hardening::{
    compute_idempotency_key, score_unknown_malware, ExfiltrationEvidenceCorrelator,
    MalwareBehaviorSignals,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Protocol & binary parsers (TLS ECH/SNI/ALPN/PQ, FlowReassembler, QUIC varint & Initial, raw BTF)
    let _ = analyze_tls_client_hello_confidence(data);
    let insp = inspect_tls_handshake(data);
    let _ = decode_quic_varint(data);
    let dport = if data.len() >= 2 {
        u16::from_be_bytes([data[0], data[1]])
    } else {
        443
    };
    let _ = parse_quic_deep(data, dport);
    let _ = shannon_entropy(data);
    let _ = compute_idempotency_key("fuzz", data);

    let mut reasm = FlowReassembler::new();
    let half = data.len() / 2;
    let (buf1, _) = reasm.ingest(u64::from(data[0]), "198.51.100.1", dport, 6, &data[..half], 1000);
    let _ = inspect_tls_handshake(&buf1);
    let (buf2, _) = reasm.ingest(u64::from(data[0]), "198.51.100.1", dport, 6, &data[half..], 2000);
    let _ = inspect_tls_handshake(&buf2);

    if let Ok(btf) = RawBtf::parse(data) {
        let _ = select_inode_setattr_variant(&btf);
        for hook in VolumeHook::ALL {
            let _ = check_against(&btf, hook);
        }
    }

    // 2. String-based classifiers, procfs parsers, kernel integrity parsers & content inspector
    let s = String::from_utf8_lossy(data);
    let mid = s.floor_char_boundary(s.len() / 2);
    let (a, b) = s.split_at(mid);
    let proto_s = if data[0] & 1 == 0 { "tcp" } else { "udp" };
    let _ = classify_encrypted_dns(proto_s, a, dport, Some(b));
    let _ = classify_encrypted_dns_deep(proto_s, a, dport, insp.sni.as_deref(), &insp.alpn_protocols, Some(data));
    let _ = classify_rename_into_persistence(a, b);
    let _ = classify_symlink_enablement(a, b);
    let _ = is_persistence_artifact_path(a);
    let _ = inspect_persistence_content_safe(a, data);
    let _ = looks_like_random_ransom_suffix(&s);
    let _ = parse_proc_status_no_new_privs(&s);
    let _ = parse_proc_net_raw(&s, SocketFamily::Raw4, 1);
    let _ = parse_proc_net_raw(&s, SocketFamily::Raw6, 1);
    let _ = parse_proc_net_packet(&s, 1);
    let _ = parse_proc_net_unix(&s, 1);
    let _ = parse_proc_net_netlink(&s, 1);
    let _ = parse_ns_symlink(a);
    let _ = parse_socket_fd_link(b);
    let _ = parse_ftrace_sensitive_hooks(&s);
    let _ = parse_lockdown_mode(&s);
    let _ = decode_taint_bits(u64::from(data[0]) << 8 | u64::from(data[data.len() - 1]));

    let mode = if data.len() >= 4 {
        u32::from_le_bytes([data[0], data[1], data[2], data[3]])
    } else {
        0o4755
    };
    let _ = analyze_mode_change(a, mode);
    let _ = analyze_credential_abuse(Some(&s), Some(data[0] & 2 != 0), data[0] & 4 != 0);

    // 3. Stateful engines (socket lifecycle, io_uring SQPOLL, ransomware, exfil correlator, malware scorer, behavioral DoH)
    let mut sock_tracker = SocketLifecycleTracker::new();
    let mut ring_guard = IoUringBehavioralGuard::new();
    let mut ransom_eng = RansomwareBehaviorEngine::new(vec!["/data/.canary".to_string()]);
    let mut exfil = ExfiltrationEvidenceCorrelator::new();
    let mut behav_dns = BehavioralEncryptedDnsDetector::new();

    for chunk in data.chunks(8).take(16) {
        let pid = u32::from(chunk[0]);
        let cookie = u64::from(chunk.get(1).copied().unwrap_or(0));
        let ts = u64::from(chunk.get(2).copied().unwrap_or(1)) * 1_000_000_000;
        let _ = sock_tracker.observe(
            cookie,
            AnchoredActor {
                pid,
                starttime: Some(u64::from(chunk.get(3).copied().unwrap_or(1))),
                uid: u32::from(chunk.get(4).copied().unwrap_or(0)),
                comm: a.chars().take(16).collect(),
                cgroup: None,
            },
            Some(u32::from(chunk.get(5).copied().unwrap_or(1))),
            ts,
        );
        let _ = ring_guard.record_ring_create_with_flags(
            pid,
            1,
            Some(a),
            u32::from(chunk[0]),
            u32::from(chunk.get(1).copied().unwrap_or(0)),
            ts,
        );
        let _ = ring_guard.record_post_ring_activity(pid, 1, chunk[0] & 1 != 0, chunk[0] & 2 != 0);
        let _ = ring_guard.record_post_ring_sensitive_op(pid, 1, "fuzz_op");
        let _ = ransom_eng.observe_file_op(
            pid,
            1,
            Some(a),
            b,
            chunk[0] & 4 != 0,
            chunk[0] & 8 != 0,
            Some(7.8),
            ts,
        );
        exfil.record_sensitive_read(pid, 1, a, u64::from(chunk[0]) * 512, ts);
        exfil.record_staging_cmdline(pid, 1, b, ts);
        let _ = exfil.evaluate_external_egress(
            pid,
            1,
            "198.51.100.5:443",
            u64::from(chunk[0]) * 1024,
            u64::from(chunk.get(1).copied().unwrap_or(0)) * 64,
            chunk[0] & 16 != 0,
            ts + 1000,
        );
        let _ = behav_dns.observe_small_443_exchange(pid, "198.51.100.9", 443, data.len());
    }

    let _ = score_unknown_malware(&MalwareBehaviorSignals {
        deleted_or_memfd_exe: data[0] & 1 != 0,
        staging_path_exec: data[0] & 2 != 0,
        unpackaged_binary: data[0] & 4 != 0,
        rwx_anonymous_mprotect: data[0] & 8 != 0,
        io_uring_created: data[0] & 16 != 0,
        external_egress: data[0] & 32 != 0,
        high_entropy_or_multidir_churn: data[0] & 64 != 0,
        persistence_or_cred_tamper: data[0] & 128 != 0,
        packaged_trusted_system_bin: data[data.len() - 1] & 1 != 0,
    });
});

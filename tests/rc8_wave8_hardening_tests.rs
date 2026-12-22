//! Wave-8 enterprise self-defense & containment regression tests (`W8-01`..`W8-04`):
//! - `W8-01`: `self_cgroup_control_paths()` covers `cgroup.kill`, `cgroup.freeze`, and
//!   `cgroup.procs`, and `src/daemon.rs` detects live cgroup migration (`endpoint:self_tamper`).
//! - `W8-02` / `MH-04`: `lsm/socket_create` blocks `AF_PACKET`, `AF_XDP` (44),
//!   `AF_VSOCK` (40), and IPv4/IPv6 `SOCK_RAW` (3) during `egress_containment_armed()`;
//!   `lsm/socket_sendmsg` re-checks already-open raw/packet/XDP/VSOCK sockets;
//!   non-IPv4/IPv6 `warden_egress_pkt` frames fail closed through the deny gate.
//! - `MH-06`: `lsm/task_alloc` propagates taint to the child tgid fallback map and
//!   `lsm/bprm_committing_creds` preserves taint for `LD_PRELOAD=`/`LD_AUDIT=` env.
//! - `W8-03`: `lsm/file_receive` enforces `guard_inode` (mode-matched) on `SCM_RIGHTS` FD passing
//!   and matches the complete `anon_inode:[io_uring]` string.
//! - `W8-04`: `sync_guarded_storage_paths` pins `self_cgroup_control_paths()` in `guarded_inode_storage`.

#[path = "support/source_scan.rs"]
mod source_scan;

#[test]
fn w8_01_self_cgroup_guards_include_cgroup_procs_and_drift_detection() {
    let guard_rs = std::fs::read_to_string("src/guard.rs").unwrap();
    assert!(guard_rs.contains("pub fn self_cgroup_control_paths()"));
    assert!(guard_rs.contains("\"cgroup.kill\""));
    assert!(guard_rs.contains("\"cgroup.freeze\""));
    assert!(guard_rs.contains("\"cgroup.procs\""));

    let main_rs = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(main_rs.contains("tracked_self_cgroup"));
    assert!(main_rs.contains("endpoint:self_tamper: Warden cgroup path drifted"));
}

#[test]
fn w8_02_socket_create_blocks_af_xdp_and_sock_raw_during_containment() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("int BPF_PROG(warden_guard_socket_create,")
        .expect("warden_guard_socket_create must exist");
    let end = start
        + bpf[start..]
            .find("SEC(\"lsm/socket_sendmsg\")")
            .expect("socket_sendmsg follows socket_create");
    let body = &bpf[start..end];
    assert!(body.contains("AF_PACKET"));
    assert!(body.contains("44 /* AF_XDP */"));
    assert!(body.contains("AF_VSOCK"));
    assert!(body.contains("3 /* SOCK_RAW */"));
    assert!(body.contains("egress_containment_armed()"));
}

#[test]
fn mh_04_socket_sendmsg_and_non_ip_egress_fail_closed() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("SEC(\"lsm/socket_sendmsg\")")
        .expect("lsm/socket_sendmsg must exist");
    let end = start
        + bpf[start..]
            .find("SEC(\"lsm/socket_listen\")")
            .or_else(|| bpf[start..].find("/* ── "))
            .expect("next hook follows socket_sendmsg");
    let body = &bpf[start..end];
    for marker in [
        "egress_containment_armed()",
        "AF_PACKET",
        "AF_VSOCK",
        "44 /* AF_XDP */",
        "3 /* SOCK_RAW */",
        "return -EPERM;",
    ] {
        assert!(
            body.contains(marker),
            "MH-04: lsm/socket_sendmsg missing marker {marker}"
        );
    }
    let egress = bpf
        .find("int warden_egress_pkt(struct __sk_buff *skb)")
        .expect("warden_egress_pkt must exist");
    let egress_body = &bpf[egress..(egress + 4000).min(bpf.len())];
    let non_ip = egress_body
        .find("non-IPv4/IPv6 Ethernet frames")
        .expect("MH-04: non-IP fail-closed branch must be documented");
    let non_ip_branch = &egress_body[non_ip..(non_ip + 600).min(egress_body.len())];
    assert!(
        non_ip_branch.contains("return egress_apply_deny_gate(true);"),
        "MH-04: non-IPv4/IPv6 egress packet path must fail closed through the shared deny gate"
    );
}

#[test]
fn mh_06_task_taint_fallback_and_loader_env_hijack_preserve_taint() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let alloc = bpf
        .find("int BPF_PROG(warden_guard_task_alloc,")
        .expect("warden_guard_task_alloc must exist");
    let alloc_body = &bpf[alloc..(alloc + 900).min(bpf.len())];
    assert!(
        alloc_body.contains("BPF_CORE_READ(task, tgid)")
            && alloc_body.contains("set_task_taint_for(task, child_tgid, ptaint)"),
        "MH-06: task_alloc must propagate parent taint to the child tgid fallback map"
    );
    let commit = bpf
        .find("int BPF_PROG(warden_guard_bprm_commit,")
        .expect("warden_guard_bprm_commit must exist");
    let commit_body = &bpf[commit..(commit + 1400).min(bpf.len())];
    assert!(
        commit_body.contains("bprm_env_has_hijack(bprm)")
            && commit_body.contains("WARDEN_TASK_TAINT_UNSAFE_EXEC"),
        "MH-06: bprm_committing_creds must taint LD_PRELOAD/LD_AUDIT execs instead of clearing"
    );
    let helper = bpf
        .find("static __always_inline bool bprm_env_has_hijack(")
        .expect("bprm_env_has_hijack helper must exist");
    // The scan bound and the chunk matcher are declared immediately above the
    // helper, so anchor the slice at the bound rather than at the helper body.
    let scan = bpf[..helper]
        .rfind("#define WARDEN_ENV_SCAN_MAX")
        .expect("WARDEN_ENV_SCAN_MAX must precede the env scan helper");
    let scan_end = bpf[helper..]
        .find("SEC(\"lsm/task_alloc\")")
        .map(|off| helper + off)
        .unwrap_or(bpf.len());
    let helper_body = &bpf[scan..scan_end];
    for marker in [
        "WARDEN_ENV_SCAN_MAX    8192U",
        "WARDEN_ENV_CHUNK       128U",
        "WARDEN_ENV_READ        (WARDEN_ENV_CHUNK + WARDEN_ENV_LOOKAHEAD)",
        "bpf_probe_read_user",
        "env_eq_mask(word, 'L')",
        "env_eq_mask(word, 'D')",
        "env_pack_ld(words[k], words[k + 1])",
        "int warden_env_check_word(__u64 base, __u64 mask, __u64 at, __u64 remain)",
        "env_match_at(addr, (__u64)i, span)",
        "buf[0] != 'L' || buf[1] != 'D' || buf[2] != '_'",
        "buf[3] == 'P' && buf[4] == 'R' && buf[5] == 'E' &&",
        "buf[6] == 'L' && buf[7] == 'O' && buf[8] == 'A' &&",
        "buf[9] == 'D' && buf[10] == '='",
        "buf[3] == 'A' && buf[4] == 'U' && buf[5] == 'D' &&",
        "buf[6] == 'I' && buf[7] == 'T' && buf[8] == '='",
        "if (total > WARDEN_ENV_SCAN_MAX)\n\t\treturn true;",
        "if (bpf_probe_read_user(words, WARDEN_ENV_READ,\n\t\t\t\t\t(const void *)(start + off)) < 0)\n\t\t\treturn true;",
        "return env_scan_window(start + tail, words, WARDEN_ENV_READ) != 0;",
        "return true;",
    ] {
        assert!(
            helper_body.contains(marker),
            "MH-06: env scan helper missing marker {marker}"
        );
    }
}

#[test]
fn w8_03_file_receive_enforces_guard_inode_and_full_io_uring_match() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("int BPF_PROG(warden_on_file_receive,")
        .expect("warden_on_file_receive must exist");
    let end = start + 1800;
    let body = &bpf[start..end.min(bpf.len())];

    let guard_pos = body
        .find("guard_inode(inode, intent, WARDEN_ACCESS_OPEN)")
        .expect("W8-03: file_receive must enforce guard_inode on received FDs");
    let emit_pos = body
        .find("sensor_emitting(CFG_BPF_EMIT)")
        .expect("file_receive must check CFG_BPF_EMIT for io_uring telemetry");
    assert!(
        guard_pos < emit_pos,
        "W8-03: guarded-inode enforcement must precede CFG_BPF_EMIT early return"
    );
    assert!(
        body.contains("buf[4] == '_' && buf[5] == 'i' && buf[6] == 'n'"),
        "W8-03: anon_inode:[io_uring] match must check bytes 4..9"
    );
}

#[test]
fn w8_04_self_cgroup_controls_pinned_in_guarded_inode_storage() {
    let loader = source_scan::module_source("src/loader.rs");
    let start = loader
        .find("pub fn sync_guarded_storage_paths(")
        .expect("sync_guarded_storage_paths must exist");
    let end = start + 10000;
    let body = &loader[start..end.min(loader.len())];
    assert!(
        body.contains("crate::guard::self_cgroup_control_paths()"),
        "W8-04: sync_guarded_storage_paths must pin self cgroup controls in guarded_inode_storage"
    );
    assert!(body.contains("WARDEN_GUARD_ALLOW_INIT"));
}

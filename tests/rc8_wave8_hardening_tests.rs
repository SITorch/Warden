//! Wave-8 enterprise self-defense & containment regression tests (`W8-01`..`W8-04`):
//! - `W8-01`: `self_cgroup_control_paths()` covers `cgroup.kill`, `cgroup.freeze`, and
//!   `cgroup.procs`, and `src/main.rs` detects live cgroup migration (`endpoint:self_tamper`).
//! - `W8-02`: `lsm/socket_create` blocks `AF_PACKET`, `AF_XDP` (44), and IPv4/IPv6 `SOCK_RAW` (3)
//!   during `egress_containment_armed()`.
//! - `W8-03`: `lsm/file_receive` enforces `guard_inode` (mode-matched) on `SCM_RIGHTS` FD passing
//!   and matches the complete `anon_inode:[io_uring]` string.
//! - `W8-04`: `sync_guarded_storage_paths` pins `self_cgroup_control_paths()` in `guarded_inode_storage`.

#[test]
fn w8_01_self_cgroup_guards_include_cgroup_procs_and_drift_detection() {
    let guard_rs = std::fs::read_to_string("src/guard.rs").unwrap();
    assert!(guard_rs.contains("pub fn self_cgroup_control_paths()"));
    assert!(guard_rs.contains("\"cgroup.kill\""));
    assert!(guard_rs.contains("\"cgroup.freeze\""));
    assert!(guard_rs.contains("\"cgroup.procs\""));

    let main_rs = std::fs::read_to_string("src/main.rs").unwrap();
    assert!(main_rs.contains("tracked_self_cgroup"));
    assert!(main_rs.contains("endpoint:self_tamper: Warden cgroup path drifted"));
}

#[test]
fn w8_02_socket_create_blocks_af_xdp_and_sock_raw_during_containment() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("int BPF_PROG(warden_guard_socket_create,")
        .expect("warden_guard_socket_create must exist");
    let end = start + 800;
    let body = &bpf[start..end.min(bpf.len())];
    assert!(body.contains("AF_PACKET"));
    assert!(body.contains("44 /* AF_XDP */"));
    assert!(body.contains("3 /* SOCK_RAW */"));
    assert!(body.contains("egress_containment_armed()"));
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
    let loader = std::fs::read_to_string("src/loader.rs").unwrap();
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

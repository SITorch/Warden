//! Wave-7 deep self-defense & kernel-compatibility regression tests (`W7-01`..`W7-05`):
//! - `W7-01`: `WARDEN_GUARD_ALLOW_INIT` wire parity + `/proc/self/cgroup` parser + auto-guarding
//!   of Warden's own `cgroup.kill` & `cgroup.freeze` control files.
//! - `W7-02`: `lsm/bpf` gates `BPF_MAP_FREEZE` and emits `WARDEN_BPFLOAD` telemetry even in
//!   `observe` mode while enforcing `-EPERM` only when `enforce_armed()`.
//! - `W7-03`: Dual-arity `lsm/inode_setxattr` & `lsm/inode_removexattr` (6/5-arg & 3/2-arg)
//!   compiled into `bpf/warden.bpf.o` with BTF arity preflight in `src/loader.rs`.
//! - `W7-04`: Coalescing `SIGHUP` rate-limiter (`SIGHUP_MIN_INTERVAL`) in `src/daemon.rs`.
//! - `W7-05`: `FS_IOC_ENABLE_VERITY` (`0x40806685U`) gated in `warden_guard_file_ioctl`.

#[path = "support/source_scan.rs"]
mod source_scan;

use warden::btf_compat::{
    INODE_REMOVEXATTR_PROG_2ARG, INODE_REMOVEXATTR_PROG_3ARG, INODE_SETXATTR_PROG_5ARG,
    INODE_SETXATTR_PROG_6ARG,
};
use warden::guard::{parse_proc_cgroup_v2_path, WARDEN_GUARD_ALLOW_INIT};

#[test]
fn w7_01_allow_init_flag_and_self_cgroup_control_guard() {
    assert_eq!(WARDEN_GUARD_ALLOW_INIT, 0x8);

    // Valid cgroup v2 service path
    assert_eq!(
        parse_proc_cgroup_v2_path("0::/system.slice/warden.service\n"),
        Some("/system.slice/warden.service".to_string())
    );
    // Root cgroup and traversal paths must be rejected
    assert_eq!(parse_proc_cgroup_v2_path("0::/\n"), None);
    assert_eq!(parse_proc_cgroup_v2_path("0::\n"), None);
    assert_eq!(parse_proc_cgroup_v2_path("0::/system.slice/../etc\n"), None);
    assert_eq!(parse_proc_cgroup_v2_path("1:name=systemd:/foo\n"), None);

    let hdr = std::fs::read_to_string("bpf/warden.h").unwrap();
    assert!(
        hdr.contains("#define WARDEN_GUARD_ALLOW_INIT    0x8u"),
        "bpf/warden.h must define WARDEN_GUARD_ALLOW_INIT as 0x8u"
    );

    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    assert!(
        bpf.contains("WARDEN_GUARD_ALLOW_INIT"),
        "guard_inode must honor WARDEN_GUARD_ALLOW_INIT for host PID 1 + Warden"
    );

    let guard_rs = std::fs::read_to_string("src/guard.rs").unwrap();
    assert!(guard_rs.contains("pub fn enroll_self_cgroup_control_guards"));
    let main_rs = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(main_rs.contains("guard::enroll_self_cgroup_control_guards(&mut guarded)"));
    assert!(guard_rs.contains("cgroup.kill"));
    assert!(guard_rs.contains("cgroup.freeze"));
}

#[test]
fn w7_02_lsm_bpf_gates_map_freeze_and_emits_telemetry_in_observe_mode() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("static __always_inline int guard_bpf_detach_or_freeze")
        .expect("lsm/bpf guard helper must exist");
    let end = bpf[start..]
        .find("static __always_inline int guard_mount_inode")
        .map(|off| start + off)
        .expect("guard_mount_inode follows lsm/bpf");
    let body = &bpf[start..end];

    assert!(
        body.contains("BPF_MAP_FREEZE"),
        "W7-02: lsm/bpf must gate BPF_MAP_FREEZE"
    );
    let emit_pos = body
        .find("sensor_emitting(CFG_BPF_EMIT)")
        .expect("lsm/bpf must emit WARDEN_BPFLOAD");
    let arm_pos = body
        .find("if (!enforce_armed())")
        .expect("lsm/bpf must check enforce_armed()");
    assert!(
        emit_pos < arm_pos,
        "W7-02: telemetry emission must precede enforce_armed() so observe mode sees detach/freeze attempts"
    );
}

#[test]
fn w7_03_dual_arity_xattr_programs_present_and_btf_preflight_wired() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    for prog in [
        INODE_SETXATTR_PROG_6ARG,
        INODE_SETXATTR_PROG_5ARG,
        INODE_REMOVEXATTR_PROG_3ARG,
        INODE_REMOVEXATTR_PROG_2ARG,
    ] {
        assert!(
            bpf.contains(prog),
            "bpf/warden.bpf.c must define dual-arity program {prog}"
        );
    }

    let obj = std::fs::read("bpf/warden.bpf.o").expect("shipped bpf/warden.bpf.o");
    for prog in [
        INODE_SETXATTR_PROG_6ARG,
        INODE_SETXATTR_PROG_5ARG,
        INODE_REMOVEXATTR_PROG_3ARG,
        INODE_REMOVEXATTR_PROG_2ARG,
    ] {
        assert!(
            obj.windows(prog.len()).any(|w| w == prog.as_bytes()),
            "shipped bpf/warden.bpf.o must contain symbol {prog}"
        );
    }

    let loader = source_scan::module_source("src/loader.rs");
    assert!(
        loader.contains("load_host_btf")
            && loader.contains("select_inode_setxattr_variant")
            && loader.contains("select_inode_removexattr_variant"),
        "W7-03: loader must select the dual-arity xattr variants from the cached host BTF"
    );
}

#[test]
fn w7_04_sighup_reload_has_coalescing_rate_limit() {
    let main_rs = std::fs::read_to_string("src/daemon.rs").unwrap();
    assert!(
        main_rs.contains("SIGHUP_MIN_INTERVAL"),
        "W7-04: src/daemon.rs must define SIGHUP_MIN_INTERVAL cooldown"
    );
    assert!(
        main_rs.contains("deferred_sighup"),
        "W7-04: src/daemon.rs must coalesce pending reloads during cooldown"
    );
}

#[test]
fn w7_05_file_ioctl_gates_fs_ioc_enable_verity() {
    let bpf = std::fs::read_to_string("bpf/warden.bpf.c").unwrap();
    let start = bpf
        .find("int BPF_PROG(warden_guard_file_ioctl,")
        .expect("warden_guard_file_ioctl must exist");
    let end = start + 800;
    let body = &bpf[start..end.min(bpf.len())];
    assert!(
        body.contains("0x40806685U"),
        "W7-05: warden_guard_file_ioctl must gate FS_IOC_ENABLE_VERITY (0x40806685U)"
    );
}

//! Wave-6 self-defense & anti-bypass verification tests (`W6-01` .. `W6-06`).
//!
//! Verifies:
//! - `W6-01`: `lsm/task_kill` (`warden_guard_task_kill`) is compiled into `bpf/warden.bpf.o`,
//!   registered in `CRITICAL_ADDITIVE_LSM_PROGRAMS`, and preserves anti-lockout exemptions
//!   (sig <= 0, kernel-generated info < 4096, SIGHUP/SIGCHLD/SIGCONT/SIGWINCH, host PID 1,
//!   self-signals, and `enforce_armed()` gating).
//! - `W6-02` / `MH-03`: `lsm/bpf` (`warden_guard_bpf`) blocks foreign
//!   `BPF_LINK_DETACH`, `BPF_LINK_UPDATE`, `BPF_PROG_DETACH`, and
//!   `BPF_PROG_ATTACH` with `BPF_F_REPLACE` while keeping read-only inspection and
//!   Warden itself exempt (host PID 1 is NOT exempt). `lsm/netlink_send` blocks
//!   rtnetlink `RTM_NEWLINK`/`RTM_SETLINK` requests carrying `IFLA_XDP`.
//! - `W6-03`: `lsm/sb_pivotroot` (`warden_guard_sb_pivotroot`) guards both `old_path` and
//!   `new_path` via `guard_mount_dentry`.
//! - `W6-04`: `lsm/inode_setxattr` & `lsm/inode_removexattr` guard security xattrs on
//!   protected inodes across Linux 5.15+ and 6.x CO-RE prototypes.
//! - `W6-05`: `lsm/file_ioctl` (`warden_guard_file_ioctl`) blocks mutating/reflink ioctls
//!   (`FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`, `FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE`)
//!   without interfering with benign read-only/TTY ioctls.
//! - `W6-06`: `systemd/warden.service` keeps `PrivateDevices=true` and never grants a
//!   DAC bypass for `/dev/mapper/control`; dm-verity status therefore fails closed to
//!   `unknown` unless the operator deliberately supplies access outside the shipped unit.

#[path = "support/source_scan.rs"]
mod source_scan;

use warden::loader::CRITICAL_ADDITIVE_LSM_PROGRAMS;

#[test]
fn w6_01_through_05_new_lsm_programs_exist_in_shipped_bpf_object_and_loader_table() {
    let disk = std::fs::read("bpf/warden.bpf.o").expect("read bpf/warden.bpf.o");
    let obj = aya_obj::Object::parse(&disk).expect("parse bpf/warden.bpf.o");

    let expected = [
        ("warden_guard_task_kill", "task_kill"),
        ("warden_guard_bpf", "bpf"),
        ("warden_guard_sb_pivotroot", "sb_pivotroot"),
        ("warden_guard_inode_setxattr", "inode_setxattr"),
        ("warden_guard_inode_removexattr", "inode_removexattr"),
        ("warden_guard_file_ioctl", "file_ioctl"),
    ];

    for (prog, hook) in expected {
        assert!(
            obj.programs.contains_key(prog),
            "shipped bpf/warden.bpf.o must contain LSM program {prog}"
        );
        assert!(
            CRITICAL_ADDITIVE_LSM_PROGRAMS
                .iter()
                .any(|(p, h)| *p == prog && *h == hook),
            "CRITICAL_ADDITIVE_LSM_PROGRAMS must register ({prog}, {hook})"
        );
    }
}

#[test]
fn w6_01_task_kill_lsm_preserves_anti_lockout_exemptions() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    let start = bpf_c
        .find("SEC(\"lsm/task_kill\")")
        .expect("lsm/task_kill section must exist");
    let end = bpf_c[start..]
        .find("SEC(\"lsm/bpf\")")
        .map(|off| start + off)
        .expect("lsm/bpf section follows lsm/task_kill");
    let body = &bpf_c[start..end];

    assert!(
        body.contains("sig <= 0") && body.contains("(unsigned long)info < 4096UL"),
        "W6-01: lsm/task_kill must never block sig<=0 probes or kernel-generated signals (OOM)"
    );
    assert!(
        body.contains("sig == 1 || sig == 17 || sig == 18 || sig == 28"),
        "W6-01: lsm/task_kill must allow SIGHUP reload and benign job-control signals"
    );
    assert!(
        body.contains("enforce_armed()"),
        "W6-01: lsm/task_kill must only deny when enforcement is armed"
    );
    assert!(
        body.contains("self_tgid == target || self_tgid == agent_tgid || self_tgid == 1"),
        "W6-01: lsm/task_kill must exempt self-signals, Warden itself, and host PID 1 (systemd)"
    );
    assert!(
        body.contains("return -EPERM;"),
        "W6-01: lsm/task_kill must deny unauthorized signals with -EPERM"
    );
}

#[test]
fn h04_task_kill_with_unset_agent_tgid_denies_only_protected_targets() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    let start = bpf_c
        .find("SEC(\"lsm/task_kill\")")
        .expect("lsm/task_kill section must exist");
    let end = bpf_c[start..]
        .find("SEC(\"lsm/bpf\")")
        .map(|off| start + off)
        .expect("lsm/bpf section follows lsm/task_kill");
    let body = &bpf_c[start..end];

    assert!(
        body.contains("!pid_is_protected(target) &&\n\t    (agent_tgid == 0 || target != agent_tgid)"),
        "H-04: an unset agent_tgid must fail SAFE (host-wide task_kill), denying only explicitly protected PIDs; it must never deny every signal in the system"
    );
    assert!(
        !body.contains("agent_tgid != 0 && target != agent_tgid && !pid_is_protected(target)"),
        "H-04: the old zero-identity path globally denied unrelated signals and must not return"
    );
}

#[test]
fn w6_02_bpf_lsm_gates_only_detach_and_update_and_exempts_systemd() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    let replace_helper = bpf_c
        .find("static __always_inline bool bpf_attach_is_replace")
        .expect("lsm/bpf replace-attach helper must exist");
    let start = bpf_c[..replace_helper]
        .rfind("struct warden_bpf_attach_attr")
        .expect("lsm/bpf attach attribute mirror must precede the replace helper");
    assert!(
        bpf_c[start..].contains("guard_bpf_detach_or_freeze"),
        "lsm/bpf guard helper must follow the replace-attach helper"
    );
    let end = bpf_c[start..]
        .find("static __always_inline int guard_mount_inode")
        .map(|off| start + off)
        .expect("guard_mount_inode follows lsm/bpf");
    let body = &bpf_c[start..end];

    assert!(
        body.contains("BPF_PROG(warden_guard_bpf,")
            && body.contains("BPF_PROG(warden_guard_bpf_kernel,")
            && body.contains("bool kernel")
            && body.contains("if (kernel)"),
        "W6-02: lsm/bpf must carry both the 3-arg and Linux 7.0 4-arg (kernel) variants"
    );
    let loader = source_scan::module_source("src/loader.rs");
    assert!(
        loader.contains("load_host_btf")
            && loader.contains("select_bpf_variant")
            && loader.contains("select_inode_setattr_variant")
            && loader.contains("select_inode_setxattr_variant")
            && loader.contains("select_inode_removexattr_variant"),
        "W6-02: loader must select the lsm/bpf variant from the host BTF prototype"
    );

    assert!(
        body.contains("BPF_LINK_DETACH")
            && body.contains("BPF_LINK_UPDATE")
            && body.contains("BPF_PROG_DETACH"),
        "W6-02: lsm/bpf must gate link/program detach and update commands"
    );
    assert!(
        body.contains("BPF_PROG_ATTACH")
            && body.contains("BPF_F_REPLACE")
            && body.contains("attach_flags"),
        "MH-03: lsm/bpf must gate BPF_PROG_ATTACH only when BPF_F_REPLACE is set"
    );
    assert!(
        !body.contains("BPF_PROG_GET_NEXT_ID") && !body.contains("BPF_OBJ_GET_INFO_BY_FD"),
        "W6-02: lsm/bpf must not block read-only bpftool inspection"
    );
    assert!(
        body.contains("self_tgid == agent_tgid")
            && !body.contains("self_tgid == agent_tgid || self_tgid == 1"),
        "MH-03: lsm/bpf must exempt Warden itself but never grant host PID 1 an unconditional bypass"
    );
    assert!(
        body.contains("enforce_armed()") && body.contains("return -EPERM;"),
        "W6-02: lsm/bpf must deny foreign detach/update with -EPERM when armed"
    );
    assert!(
        body.contains("SEC(\"lsm/netlink_send\")")
            && body.contains("IFLA_XDP")
            && body.contains("RTM_NEWLINK")
            && body.contains("RTM_SETLINK"),
        "MH-03: lsm/netlink_send must block rtnetlink IFLA_XDP shield detachment"
    );
}

#[test]
fn w6_03_04_05_pivotroot_xattr_and_ioctl_guards_are_wired_to_existing_policy() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    for marker in [
        "SEC(\"lsm/sb_pivotroot\")",
        "SEC(\"lsm/inode_setxattr\")",
        "SEC(\"lsm/inode_removexattr\")",
        "SEC(\"lsm/file_ioctl\")",
        "0x40086602U",
        "0x401c5820U",
        "0x40049409U",
        "0x4020940dU",
        "0xc0189436U",
        "current_fd_inode_key",
        "guard_fd_inode",
        "WARDEN_FICLONE",
        "WARDEN_FICLONERANGE",
        "WARDEN_FIDEDUPERANGE",
        "warden_dedupe_range_hdr",
    ] {
        assert!(
            bpf_c.contains(marker),
            "W6-03..05: missing expected BPF guard marker {marker}"
        );
    }
}

#[test]
fn w6_06_systemd_unit_preserves_private_devices_without_dac_bypass() {
    let unit =
        std::fs::read_to_string("systemd/warden.service").expect("read systemd/warden.service");
    let active: Vec<&str> = unit
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
        .collect();
    assert!(
        active.contains(&"PrivateDevices=true"),
        "W6-06: must preserve PrivateDevices=true"
    );
    for line in &active {
        if line.starts_with("AmbientCapabilities=") || line.starts_with("CapabilityBoundingSet=") {
            assert!(
                !line.contains("CAP_DAC_OVERRIDE") && !line.contains("CAP_DAC_READ_SEARCH"),
                "W6-06: must not grant a DAC bypass ({line})"
            );
        }
    }
    assert!(
        !active.contains(&"BindReadOnlyPaths=-/dev/mapper/control")
            && !active.contains(&"DeviceAllow=/dev/mapper/control r"),
        "W6-06: a read-only bind/DeviceAllow does not override 0600 root:root and must not imply access"
    );
}

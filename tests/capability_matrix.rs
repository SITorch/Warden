//! W-R1 / Phase 7: the shipped capability matrix must not drift away from the
//! shipped object.
//!
//! The audit's finding (W-R1, "DESIGN capability drift") was that the design
//! notes described capabilities the build does not have — an in-kernel egress
//! *block* (`cgroup/connect4|6`) and an in-kernel kill (`bpf_send_signal`) — while
//! under-describing what it did ship at the time (seven `lsm/*` guarded-file
//! programs; nine in the current object). Prose
//! cannot fail, so the drift survived across revisions: `DESIGN.md` asserted
//! "egress-block already works" while no such program existed anywhere.
//!
//! Phase 7 changes that fact deliberately and with an explicit contract: four
//! `cgroup/sock_addr` programs now ship in the embedded object, but they are
//! **OFF by default**, attach only to a named isolated cgroup when
//! `[egress] enabled = true`, and deny only when `[egress] arm = true` and an
//! exact DENY rule matches. The `Preflight` honesty layer in `src/policy.rs`
//! still requires positive kernel proof before any finding may claim a block.
//! This test is updated in the same change as those programs (the mistake W-R1
//! existed to prevent would be leaving this contract describing the old build).
//!
//! It reads the section table out of the exact bytes the binary embeds (same
//! `include_bytes_aligned!` and same path as `src/loader.rs`, so this is the
//! shipping artifact and not a copy of it) and freezes the set of eBPF programs
//! that ship. Then it asserts:
//!
//!   1. the shipped section set is exactly the documented 84 program sections:
//!      75 logical programs (thirty-two observational programs including
//!      fork/exit/mprotect/mmap and io_uring ring creation, six fexit volume
//!      counters, thirty BPF-LSM file-integrity and process-hardening
//!      hooks, four optional Phase 7 cgroup egress hooks, two cgroup_skb taps
//!      and optional XDP) plus nine fentry fast-path trampolines (the object's
//!      90 program symbols also include six cross-kernel ABI variants that
//!      share sections with their primary probes);
//!   2. the cgroup egress set is exactly the four Phase 7 programs — neither a
//!      fifth hook nor a missing v6/sendmsg half may slip in;
//!   3. every shipped section is named in `README_TECHNICAL_REFERENCE.md`; the
//!      README summarizes the egress caveat, while DESIGN retains the policy contract.
//!
//! It runs unprivileged: it reads the ELF and source text, it does not load
//! programs or touch a kernel map. The empirical half — that an armed rule
//! actually returns -EPERM on a real kernel — needs the isolated privileged VM
//! and lives in `docs/release/PRQ_06_ENFORCEMENT_QUALIFICATION.md`; it is never
//! faked here with a test that would pass without loading a BPF instruction.

use aya::include_bytes_aligned;

/// The bytes embedded into the `warden` binary. Same macro and same path as
/// `src/loader.rs`, so this is what ships — `bpf/warden.bpf.o` is prebuilt and
/// embedded, never read from disk at runtime.
fn embedded_object() -> &'static [u8] {
    include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.o"))
}

/// The public README stays concise; the technical reference owns the full inventory.
const README: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"));
const TECHNICAL_REFERENCE: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README_TECHNICAL_REFERENCE.md"));
const DESIGN: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/DESIGN.md"));

fn u16le(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}
fn u32le(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize
}
fn u64le(b: &[u8], o: usize) -> usize {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes")) as usize
}

/// The names of the object's program sections — i.e. the `SEC("…")` strings that
/// became real, loadable programs. Read straight from the ELF section-header
/// string table.
///
/// Filtering to names that contain `/` and do not start with `.` selects exactly
/// the program sections: relocation sections (`.relkprobe/…`) are dot-prefixed,
/// and clang's own sections (`.text`, `.maps`, `.rodata`, `license`, …) carry no
/// slash. This keeps the test from mistaking a string *literal* in the object for
/// a section name, which a raw `strings | grep` would.
fn program_sections(elf: &[u8]) -> Vec<String> {
    assert_eq!(
        &elf[0..4],
        b"\x7fELF",
        "the embedded object is not an ELF file"
    );
    assert_eq!(elf[4], 2, "expected ELFCLASS64; the BPF target is 64-bit");
    assert_eq!(elf[5], 1, "expected ELFDATA2LSB (little-endian)");

    let shoff = u64le(elf, 40);
    let shentsize = u16le(elf, 58);
    let shnum = u16le(elf, 60);
    let shstrndx = u16le(elf, 62);
    assert!(shnum > 0, "the object has no section headers");

    // The section-header string table, by its own header's offset/size.
    let strtab_hdr = shoff + shstrndx * shentsize;
    let str_off = u64le(elf, strtab_hdr + 24);
    let str_size = u64le(elf, strtab_hdr + 32);
    let strtab = &elf[str_off..str_off + str_size];

    let mut names = Vec::new();
    for i in 0..shnum {
        let hdr = shoff + i * shentsize;
        let name_off = u32le(elf, hdr); // sh_name
        if name_off >= strtab.len() {
            continue;
        }
        let rest = &strtab[name_off..];
        let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        let name = String::from_utf8_lossy(&rest[..end]).into_owned();
        if name == "xdp" || (name.contains('/') && !name.starts_with('.')) {
            names.push(name);
        }
    }
    names.sort();
    names.dedup();
    names
}

/// The 75 logical programs the build ships: thirty-two observational sensors
/// (including `sched_process_fork`, `sched_process_exit`, `security_file_mprotect`,
/// `security_mmap_file`, `security_inode_link`, `security_inode_symlink`,
/// `io_uring_create`, `wake_up_new_task`, and the six `set*id` checks), six
/// `fexit` volume counters, thirty BPF-LSM file/process-hardening hooks
/// (including `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`,
/// `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`,
/// `lsm/socket_create`, `lsm/task_kill`, `lsm/bpf`, `lsm/sb_pivotroot`,
/// `lsm/inode_setxattr`, `lsm/inode_removexattr` and `lsm/file_ioctl`), and the
/// four Phase 7 cgroup egress programs plus the two `cgroup_skb` taps and XDP
/// (OFF by default — see the next test). The ELF object carries 90 programs
/// across 84 sections because nine fentry fast-path trampolines and six
/// cross-kernel ABI variants also ship.
const SHIPPED: &[&str] = &[
    // ── thirty-two observational program rows ───────────────────────────────
    "kprobe/commit_creds",
    "kprobe/__inet_stream_connect",
    "kprobe/inet_accept",
    "kprobe/security_bpf",
    "kprobe/security_inode_create",
    "kprobe/security_inode_rename",
    "kprobe/security_inode_unlink",
    "kprobe/security_ptrace_access_check",
    "kprobe/security_sb_mount",
    "kprobe/security_move_mount",
    "kprobe/security_sb_pivotroot",
    "kprobe/security_sb_umount",
    "kprobe/security_socket_connect",
    "kprobe/security_socket_listen",
    "kprobe/security_task_kill",
    "kretprobe/__inet_stream_connect",
    "kretprobe/inet_accept",
    "tp/module/module_load",
    "tp/io_uring/io_uring_create",
    "kprobe/security_file_mprotect",
    "kprobe/security_mmap_file",
    "kprobe/security_task_fix_setuid",
    "kretprobe/security_task_fix_setuid",
    "kprobe/security_task_fix_setgid",
    "kretprobe/security_task_fix_setgid",
    "kprobe/security_task_fix_setgroups",
    "kretprobe/security_task_fix_setgroups",
    "tp/sched/sched_process_exec",
    "tp/sched/sched_process_exit",
    "kprobe/wake_up_new_task",
    "kprobe/security_inode_link",
    "kprobe/security_inode_symlink",
    // ── nine fentry fast-path trampolines (Linux 5.10+ BTF, fallback to kprobe) ──
    "fentry/commit_creds",
    "fentry/security_file_mprotect",
    "fentry/security_inode_create",
    "fentry/security_inode_rename",
    "fentry/security_inode_unlink",
    "fentry/security_ptrace_access_check",
    "fentry/security_socket_connect",
    "fentry/security_task_kill",
    "fentry/wake_up_new_task",
    // ── six fexit volume counters (N-05, off by default) ───────────────────
    "fexit/tcp_cleanup_rbuf",
    "fexit/tcp_sendmsg",
    "fexit/udp_recvmsg",
    "fexit/udp_sendmsg",
    "fexit/udpv6_recvmsg",
    "fexit/udpv6_sendmsg",
    // ── thirty LSM guarded-file / process-hardening programs ─────────────────
    "lsm/bpf",
    "lsm/bpf_map",
    "lsm/bprm_check_security",
    "lsm/bprm_committing_creds",
    "lsm/file_ioctl",
    "lsm/file_mprotect",
    "lsm/file_open",
    "lsm/file_permission",
    "lsm/file_receive",
    "lsm/inode_getattr",
    "lsm/inode_link",
    "lsm/netlink_send",
    "lsm/inode_removexattr",
    "lsm/inode_rename",
    "lsm/inode_rmdir",
    "lsm/inode_setattr",
    "lsm/inode_setxattr",
    "lsm/inode_unlink",
    "lsm/mmap_file",
    "lsm/move_mount",
    "lsm/ptrace_access_check",
    "lsm/ptrace_traceme",
    "lsm/sb_mount",
    "lsm/sb_pivotroot",
    "lsm/sb_umount",
    "lsm/socket_create",
    "lsm/socket_sendmsg",
    "lsm/task_alloc",
    "lsm/task_kill",
    "lsm/task_prctl",
    // ── Phase 7 egress hooks + V3 cgroup_skb & XDP wire shield hooks ───────
    "cgroup/connect4",
    "cgroup/connect6",
    "cgroup/sendmsg4",
    "cgroup/sendmsg6",
    "cgroup_skb/egress",
    "cgroup_skb/ingress",
    "xdp",
];

#[test]
fn the_shipped_program_set_is_exactly_the_documented_set() {
    let actual = program_sections(embedded_object());
    // `SHIPPED` is grouped by role to stay readable; `program_sections` returns
    // ELF order sorted. Sort a copy rather than reorder the constant, so the
    // declaration keeps explaining itself and both are compared as sets.
    let mut expected: Vec<String> = SHIPPED.iter().map(|s| s.to_string()).collect();
    expected.sort();

    assert_eq!(
        actual, expected,
        "\n\nThe set of eBPF programs in the embedded object changed.\n\
         If you ADDED a program, add it to SHIPPED here AND to the README capability \
         matrix AND to DESIGN §4 — an undocumented capability is the W-R1 bug.\n\
         If you REMOVED one, remove it from all three, and say so in the commit \
         message: a sensor that stops shipping is a detection gap, not a tidy-up.\n\
         If the change is only a rename, update SHIPPED and both docs.\n"
    );
}

#[test]
fn the_only_cgroup_hooks_are_the_four_documented_phase7_egress_programs() {
    let sections = program_sections(embedded_object());

    let cgroup: Vec<&String> = sections
        .iter()
        .filter(|s| s.starts_with("cgroup/"))
        .collect();
    let expected = [
        "cgroup/connect4",
        "cgroup/connect6",
        "cgroup/sendmsg4",
        "cgroup/sendmsg6",
    ];
    for name in expected {
        assert!(
            cgroup.iter().any(|s| s.as_str() == name),
            "Phase 7 promised the cgroup hook {name}, but it is not in the embedded object"
        );
    }
    assert_eq!(
        cgroup.len(),
        expected.len(),
        "an undocumented cgroup/… program ships ({cgroup:?}). Phase 7's contract is \
         exactly connect4/connect6/sendmsg4/sendmsg6 — a fifth hook is a new \
         capability and must be documented in README, DESIGN and the Phase 7 matrix"
    );

    let cgroup_skb: Vec<&String> = sections
        .iter()
        .filter(|s| s.starts_with("cgroup_skb/"))
        .collect();
    assert_eq!(
        cgroup_skb.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        vec!["cgroup_skb/egress", "cgroup_skb/ingress"],
        "unexpected cgroup_skb/* hook shipped ({cgroup_skb:?})"
    );

    let xdp: Vec<&String> = sections
        .iter()
        .filter(|s| *s == "xdp" || s.starts_with("xdp/"))
        .collect();
    assert_eq!(
        xdp.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        vec!["xdp"],
        "unexpected xdp hook shipped ({xdp:?})"
    );

    // The thirty LSM programs are the expanded file-guard, attribute-read,
    // execution, FD-passing, prctl, ptrace, mount, socket, BPF-map, netlink,
    // xattr, ioctl and kill-defense surface.
    // Pinning the count keeps LSM hooks explicitly accounted for in docs and
    // release audits.
    let lsm: Vec<&String> = sections.iter().filter(|s| s.starts_with("lsm/")).collect();
    assert_eq!(
        lsm.len(),
        30,
        "expected exactly thirty lsm/* enforcement programs, found {}: {lsm:?}",
        lsm.len()
    );
}

#[test]
fn the_docs_say_the_cgroup_egress_hooks_are_optional_and_shadow_by_default() {
    // The README communicates the operator-facing boundary without becoming
    // an implementation inventory. Exact arming and scope semantics live in
    // the technical reference; DESIGN remains the policy-level source.
    let readme = README.to_ascii_lowercase();
    for phrase in [
        "optional egress blocking",
        "disabled by default",
        "shadow mode",
        "isolated cgroup",
    ] {
        assert!(
            readme.contains(phrase),
            "README lost the concise egress safety caveat {phrase:?}"
        );
    }

    let technical = TECHNICAL_REFERENCE.to_ascii_lowercase();
    for phrase in ["arm = true", "exact rule", "isolated cgroup", "disabled by default"] {
        assert!(
            technical.contains(phrase),
            "Technical reference lost the egress behavior contract {phrase:?}"
        );
    }

    let design = DESIGN.to_ascii_lowercase();
    assert!(
        design.contains("phase 7") && design.contains("shadow by default"),
        "DESIGN must describe the Phase 7 cgroup hooks as optional and shadow-by-default"
    );
}

#[test]
fn every_shipped_program_is_named_in_the_technical_reference() {
    let sections = program_sections(embedded_object());

    let missing: Vec<&String> = sections
        .iter()
        .filter(|name| !TECHNICAL_REFERENCE.contains(name.as_str()))
        .collect();

    assert!(
        missing.is_empty(),
        "\\nThese programs ship but are not named in README_TECHNICAL_REFERENCE.md: {missing:?}\\n\\
         The technical reference is the canonical section-level inventory. Keep README.md \\
         focused on user-facing capabilities rather than repeating every ELF section.\\n"
    );
}

#[test]
fn every_shipped_program_is_named_in_the_readme() {
    let sections = program_sections(embedded_object());

    let missing: Vec<&String> = sections
        .iter()
        .filter(|name| !README.contains(name.as_str()))
        .collect();

    assert!(
        missing.is_empty(),
        "\nThese programs ship but are not named anywhere in README.md: {missing:?}\n\
         The README's \"What it detects today\" table is the operator-facing list of \
         what the agent can see; a sensor missing from it is a capability nobody knows \
         they have. Add each one to the table (and its `endpoint:*` finding type).\n"
    );
}

#[test]
fn anonymous_mmap_rwx_uses_a_kprobe_not_the_trusted_lsm_pointer() {
    const BPF_C: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.c"));

    let lsm_start = BPF_C
        .find("SEC(\"lsm/mmap_file\")")
        .expect("the guarded-file mmap LSM hook must still ship");
    let lsm_end = BPF_C[lsm_start..]
        .find("SEC(\"lsm/inode_unlink\")")
        .map(|offset| lsm_start + offset)
        .expect("lsm/inode_unlink follows lsm/mmap_file");
    let lsm_body = &BPF_C[lsm_start..lsm_end];

    assert!(
        !lsm_body.contains("if (!file) {"),
        "the LSM mmap_file hook cannot observe file == NULL: the kernel types the hook \
         argument as trusted, so the verifier prunes that branch. Keep anonymous mmap \
         detection on the security_mmap_file kprobe."
    );
    assert!(
        !lsm_body.contains("WARDEN_MPROTECT"),
        "the LSM mmap_file program must stay file-backed and deny-capable; emitting \
         WARDEN_MPROTECT from it silently returned to the pruned-branch design"
    );
    assert!(
        BPF_C.contains("SEC(\"kprobe/security_mmap_file\")")
            && BPF_C.contains("BPF_KPROBE(warden_on_mmap"),
        "anonymous mmap(RWX) must be observed through the security_mmap_file kprobe"
    );
}

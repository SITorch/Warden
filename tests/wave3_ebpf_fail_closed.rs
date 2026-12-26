//! Wave 3 (RC-1) kernel eBPF fail-closed invariant regression tests.

const BPF_C: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.c"));

fn fn_body<'a>(src: &'a str, marker: &str) -> &'a str {
    let start = src
        .find(marker)
        .unwrap_or_else(|| panic!("missing marker `{marker}` in bpf/warden.bpf.c"));
    &src[start..src.len().min(start + 3000)]
}

#[test]
fn wave3_guard_fd_inode_fails_closed_when_lookup_fails() {
    let body = fn_body(BPF_C, "guard_fd_inode(int fd,");
    assert!(
        body.contains("return enforce_armed() ? -EPERM : 0;"),
        "R12-H-01: guard_fd_inode must fail closed when fd lookup fails while armed"
    );
}

#[test]
fn wave3_file_ioctl_fails_closed_on_probe_read_user_errors() {
    let body = fn_body(BPF_C, "else if (cmd == WARDEN_FICLONERANGE)");
    let count = body
        .matches("return enforce_armed() ? -EPERM : 0;")
        .count();
    assert!(
        count >= 3,
        "R11-H-01: FICLONERANGE src_fd, FIDEDUPERANGE hdr, and dest_fd loop must all fail closed (found {count})"
    );
}

#[test]
fn wave3_lpm_probe_walks_multiple_prefix_steps() {
    // The kernel verifier rejects an inline 32/128-iteration loop around a
    // noinline probe on 6.x (>1M processed insns).  The walk is therefore a
    // bounded bpf_loop over an exact-match callback, one per prefix length;
    // assert both the loop bound and every covering-prefix lookup step.
    let v4 = fn_body(BPF_C, "egress_lpm_probe_v4(");
    let v4_cb = fn_body(BPF_C, "lpm_cov_walk_v4_cb(__u32 idx, void *ctx)");
    assert!(
        v4.contains("bpf_loop(32, lpm_cov_walk_v4_cb, &x, 0);")
            && v4.contains("if (x.deny)")
            && v4.contains("if (x.leaf_allow)")
            && v4_cb.contains("if (idx >= 32u)")
            && v4_cb.contains("__u32 p = 31u - idx;")
            && v4_cb.contains("k.prefixlen = 64u + p;")
            && v4_cb.contains("bpf_map_lookup_elem(&egress_cov_v4, &k)")
            && v4_cb.contains("x->deny = rcov;")
            && v4_cb.contains("if (!x->allow)"),
        "R30-T1-01: egress_lpm_probe_v4 must walk every IPv4 CIDR prefix /31../0 via exact-match egress_cov_v4"
    );
    let v6 = fn_body(BPF_C, "egress_lpm_probe_v6(");
    let v6_cb = fn_body(BPF_C, "lpm_cov_walk_v6_cb(__u32 idx, void *ctx)");
    assert!(
        v6.contains("bpf_loop(128, lpm_cov_walk_v6_cb, &x, 0);")
            && v6.contains("if (x.deny)")
            && v6.contains("if (x.leaf_allow)")
            && v6_cb.contains("if (idx >= 128u)")
            && v6_cb.contains("k.prefixlen = 191u - idx;")
            && v6_cb.contains("bpf_map_lookup_elem(&egress_cov_v6, &k)")
            && v6_cb.contains("x->deny = rcov;")
            && v6_cb.contains("if (!x->allow)"),
        "R30-T1-01: egress_lpm_probe_v6 must walk every IPv6 CIDR prefix /127../0 via exact-match egress_cov_v6"
    );
}

#[test]
fn wave3_umount_uses_core_field_offset_and_l4_parse_fails_closed() {
    let umount = fn_body(BPF_C, "BPF_PROG(warden_guard_sb_umount,");
    let end = umount.find(r#"SEC("lsm/sb_pivotroot")"#).unwrap_or(umount.len());
    assert!(
        umount[..end].contains("bpf_core_field_offset(struct mount, mnt)"),
        "REG-04: warden_guard_sb_umount must use CO-RE bpf_core_field_offset"
    );
    let parse_start = BPF_C.find("if (eth_proto == ETH_P_IP) {").unwrap();
    let parse = &BPF_C[parse_start..BPF_C.len().min(parse_start + 5000)];
    let l4_fails = parse
        .matches("bpf_skb_load_bytes(skb, l4_off + 2, &dport_be, 2) < 0)\n\t\t\t\treturn egress_apply_deny_gate(true)")
        .count();
    assert_eq!(
        l4_fails, 2,
        "R12-H-02: both IPv4 and IPv6 truncated L4 port reads must fail closed via egress_apply_deny_gate"
    );
}

#[test]
fn wave3_ext_overflow_walks_ancestors_and_wildcard_proto() {
    let v4 = fn_body(BPF_C, "egress_skb_lpm_lookup_v4(");
    let v4_ext = fn_body(BPF_C, "lpm_skb_ext_v4_cb(__u32 idx, void *ctx)");
    assert!(
        v4.contains("if (!x.deny && ext_overflow)")
            && v4.contains("bpf_loop(9, lpm_skb_ext_v4_cb, &x, 0);")
            && v4_ext.contains("bpf_skb_ancestor_cgroup_id(skb, lvl)")
            && v4_ext.contains("if (idx == 8)")
            && v4_ext.contains("egress_lpm_wildcard_deny_v4(anc, addr4, now_ns)")
            && v4_ext.contains("if (r)"),
        "R12-H-02: egress_skb_lpm_lookup_v4 ext_overflow must check ancestors and wildcard proto 0"
    );
    let exact = fn_body(BPF_C, "egress_pkt_exact(");
    assert!(
        exact.contains("key.protocol = 0;"),
        "R12-M-01: egress_pkt_exact ext_overflow must check wildcard protocol 0"
    );
}

#[test]
fn wave3_egress_pkt_parse_fails_closed_on_header_errors() {
    let body = fn_body(BPF_C, "if (eth_proto == ETH_P_IP) {");
    let end = body.find("} else {").unwrap_or(body.len());
    let v4_branch = &body[..end];
    assert!(
        !v4_branch.contains("return EGRESS_PKT_ALLOW;"),
        "R7-M-02: egress_pkt_parse IPv4 branch must not unconditionally return EGRESS_PKT_ALLOW on parse errors"
    );
}

#[test]
fn wave3_mount_walk_truncation_and_umount_mountpoint_guarded() {
    let walk = fn_body(BPF_C, "guard_mount_dentry(struct dentry *dentry)");
    let end = walk.find("SEC(\"lsm/sb_mount\")").unwrap_or(walk.len());
    assert!(
        walk[..end].contains("return enforce_armed() ? -EPERM : 0;"),
        "R13-M-01: guard_mount_dentry must fail closed when 16-level walk truncates"
    );
    let umount = fn_body(BPF_C, "BPF_PROG(warden_guard_sb_umount,");
    let end = umount.find("SEC(\"lsm/sb_pivotroot\")").unwrap_or(umount.len());
    assert!(
        umount[..end].contains("mnt_mountpoint"),
        "R16-M-05: warden_guard_sb_umount must inspect mnt_mountpoint as well as mnt_root"
    );
}

#[test]
fn wave3_netlink_fails_closed_on_malformed_and_nonlinear_skb() {
    let nl = fn_body(BPF_C, "warden_netlink_msg_has_xdp(");
    let end = nl.find("SEC(\"lsm/netlink_send\")").unwrap_or(nl.len());
    assert!(
        nl[..end].contains("if (malformed)\n\t\treturn true;"),
        "R12-M-02: warden_netlink_msg_has_xdp must return true on malformed messages"
    );
    let send = fn_body(BPF_C, "BPF_PROG(warden_guard_netlink_send,");
    let end = send.find("W8-HI-04").unwrap_or(send.len());
    assert!(
        send[..end].contains("data_len"),
        "R12-M-02: warden_guard_netlink_send must inspect skb->data_len for nonlinear payloads"
    );
}

#[test]
fn wave3_on_exit_reaps_task_taint_before_cfg_exec_emit_gate() {
    let exit_fn = fn_body(BPF_C, "warden_on_exit(");
    let taint_pos = exit_fn
        .find("bpf_map_delete_elem(&guard_task_taint, &tgid)")
        .expect("guard_task_taint delete must exist");
    let emit_pos = exit_fn
        .find("if (!sensor_emitting(CFG_EXEC_EMIT))")
        .expect("CFG_EXEC_EMIT gate must exist");
    assert!(
        taint_pos < emit_pos,
        "R12-M-03: guard_task_taint must be reaped BEFORE the CFG_EXEC_EMIT early return"
    );
}

#[test]
fn r17_t1_02_leaf_allow_does_not_bypass_ancestor_deny_or_ext_overflow() {
    for fn_name in ["egress_skb_lpm_lookup_v4(", "egress_skb_lpm_lookup_v6("] {
        let raw = fn_body(BPF_C, fn_name);
        let end = raw.find("return best_allow;").expect("must end with return best_allow;");
        let body = &raw[..end];
        assert!(
            body.contains("best_allow"),
            "R17-T1-02: {fn_name} must track best_allow instead of returning early on leaf ALLOW"
        );
        assert!(
            !body.contains("IPPROTO_TCP") && !body.contains("IPPROTO_UDP"),
            "R17-T1-02: {fn_name} must not repeat redundant TCP/UDP ext_overflow probes"
        );
    }
}

#[test]
fn r17_t1_03_umount_guards_core_field_exists_and_uses_scalar_offset() {
    let umount = fn_body(BPF_C, "BPF_PROG(warden_guard_sb_umount,");
    assert!(
        umount.contains("bpf_core_field_exists(((struct mount *)0)->mnt)"),
        "R17-T1-03: warden_guard_sb_umount must guard struct mount.mnt with bpf_core_field_exists"
    );
    assert!(
        umount.contains("unsigned long mnt_addr = (unsigned long)mnt;"),
        "R17-T1-03: warden_guard_sb_umount must use scalar unsigned long offset arithmetic"
    );
}

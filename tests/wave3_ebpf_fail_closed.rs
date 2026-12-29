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
    let count = body.matches("return enforce_armed() ? -EPERM : 0;").count();
    assert!(
        count >= 3,
        "R11-H-01: FICLONERANGE src_fd, FIDEDUPERANGE hdr, and dest_fd loop must all fail closed (found {count})"
    );
}

#[test]
fn wave3_lpm_probe_walks_multiple_prefix_steps() {
    // Linux 5.14/5.15 has no bpf_loop helper and rejects stack/pointer args to
    // BPF-to-BPF subprograms. Each cgroup lookup is a bounded scalar loop that
    // scans the LPM trie directly from its full coverage prefix down to /0 and
    // evaluates each hit with the scalar noinline rule helper.
    assert!(
        !BPF_C.contains("bpf_loop("),
        "R30-T1-01: LPM walks must not depend on bpf_loop (unavailable on 5.15)"
    );
    let v4 = fn_body(BPF_C, "egress_lpm_probe_v4(");
    assert!(
        BPF_C.contains("R30-T1-01 / R42-T1-01")
            && v4.contains("for (int idx = 0; idx < 33; idx++)")
            && v4.contains("k.prefixlen = 96u - (__u32)idx;")
            && v4.contains("bpf_map_lookup_elem(&egress_lpm_v4, &k)")
            && v4.contains("if (!r)\n\t\t\tbreak;")
            && v4.contains("egress_rule_eval(r->expires_ns, now_ns, w16, dg, q)")
            && v4.contains("egress_state_update(state, e)"),
        "R30-T1-01: egress_lpm_probe_v4 must scan egress_lpm_v4 /32../0 and track deny-wins state"
    );
    let v6 = fn_body(BPF_C, "egress_lpm_probe_v6(");
    assert!(
        BPF_C.contains("R30-T1-01 / R42-T1-01")
            && v6.contains("for (int idx = 0; idx < 129; idx++)")
            && v6.contains("k.prefixlen = 192u - (__u32)idx;")
            && v6.contains("bpf_map_lookup_elem(&egress_lpm_v6, &k)")
            && v6.contains("if (!r)\n\t\t\tbreak;")
            && v6.contains("egress_rule_eval(r->expires_ns, now_ns, w16, dg, q)")
            && v6.contains("egress_state_update(state, e)"),
        "R30-T1-01: egress_lpm_probe_v6 must scan egress_lpm_v6 /128../0 and track deny-wins state"
    );
    assert!(
        !BPF_C.contains("egress_cov_rule_v4(")
            && !BPF_C.contains("egress_cov_rule_v6(")
            && !BPF_C.contains("lpm_allow_result("),
        "R30-T1-01: egress LPM walks must not use obsolete companion-map scans or allow helpers"
    );
}

#[test]
fn wave3_umount_uses_core_field_offset_and_l4_parse_fails_closed() {
    let umount = fn_body(BPF_C, "BPF_PROG(warden_guard_sb_umount,");
    let end = umount
        .find(r#"SEC("lsm/sb_pivotroot")"#)
        .unwrap_or(umount.len());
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
    assert!(
        v4.contains("R17-T1-02")
            && v4.contains("for (int idx = 0; idx < 9; idx++)")
            && v4.contains("if (idx == 8) anc = 0;")
            && v4.contains("bpf_skb_ancestor_cgroup_id(skb, 8u - (__u32)idx)")
            && v4.contains("egress_state_merge(st,")
            && v4.contains("egress_lpm_probe_v4(anc, addr, proto_ext, now_ns)")
            && v4.contains("return egress_state_result(st);")
            && !v4.contains("bpf_loop("),
        "R12-H-02: egress_skb_lpm_lookup_v4 must merge ancestors and carry ext_overflow into rule evaluation"
    );
    assert!(
        BPF_C.contains("R12-H-02:")
            && BPF_C.contains("wm = lpm_o32(ext & den & not_exp);")
            && BPF_C
                .contains("__u64 proto_ext = (((__u64)ext_overflow) << 32) | (__u64)proto_port;"),
        "R12-H-02: ext_overflow must enable wildcard DENY matching for unexpired rules"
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
    let end = umount
        .find("SEC(\"lsm/sb_pivotroot\")")
        .unwrap_or(umount.len());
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
        let end = raw
            .find("return egress_state_result(st);")
            .expect("must end with return egress_state_result(st);");
        let body = &raw[..end];
        assert!(
            BPF_C.contains("R17-T1-02")
                && body.contains("for (int idx = 0; idx < 9; idx++)")
                && body.contains("if (idx == 8) anc = 0;")
                && body.contains("egress_state_merge(st,")
                && body.contains("egress_lpm_probe_v")
                && !body.contains("if (r)"),
            "R17-T1-02: {fn_name} must keep scanning ancestors and merge state under deny-wins"
        );
        assert!(
            !body.contains("IPPROTO_TCP") && !body.contains("IPPROTO_UDP"),
            "R17-T1-02: {fn_name} must not repeat redundant TCP/UDP ext_overflow probes"
        );
    }
    assert!(
        BPF_C.contains("wm = lpm_o32(ext & den & not_exp);"),
        "R17-T1-02: ext_overflow wildcard DENY must be folded into deny-wins rule evaluation"
    );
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

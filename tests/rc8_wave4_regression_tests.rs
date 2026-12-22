//! RC8 Wave 4 Post-Audit Regression Tests

#[path = "support/source_scan.rs"]
mod source_scan;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use warden::cis_audit::{AgentRuntimeContext, CisAuditEngine, CisStatus};
use warden::containment::validate_lifeline_cidr_policy;
use warden::remote_control::verify_cgroup_has_no_protected_pids;
use warden::taint::{TaintSource, TaintTracker};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("warden_rc8_w4_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

#[test]
fn rc8_w4_bpf_anon_taint_xdp_shun_and_4096_buckets() {
    let bpf_c = std::fs::read_to_string("bpf/warden.bpf.c").expect("read bpf/warden.bpf.c");
    assert!(
        bpf_c.contains("W4-H06: Anonymous executable mappings (RWX) taint via kprobe"),
        "W4-H06: anonymous mmap_file RWX must taint guard_task_taint via kprobe"
    );
    assert!(
        bpf_c.contains("W4-H06: Anonymous RW -> RX mprotect() transitions taint via kprobe/fentry"),
        "W4-H06: anonymous mprotect EXEC must taint guard_task_taint via kprobe/fentry"
    );
    assert!(
        bpf_c.contains("__uint(max_entries, 4096);\n\t__type(key, __u32);\n\t__type(value, struct warden_xdp_miss_win);"),
        "W4-M01: xdp_rl_miss_window must have 4096 buckets"
    );
    assert!(
        bpf_c.contains("xdp_shun_v4_match(&lpm4, now_ns)")
            && bpf_c.contains("xdp_shun_v6_match(&lpm6, now_ns)")
            && !bpf_c.contains("const __u32 s4_lens[5]")
            && !bpf_c.contains("const __u32 s6_lens[5]"),
        "W4-H04 / H-03: XDP shun fallback must walk stored per-entry prefix lengths, not a fixed ladder"
    );
}

#[test]
fn rc8_w4_containment_rejects_broad_v4_mapped_v6() {
    for bad in ["::ffff:0.0.0.0/95", "::/1", "0.0.0.0/7", "8000::/1"] {
        assert!(
            validate_lifeline_cidr_policy(bad).is_err(),
            "W4-H05: broad/v4-mapped-overlapping CIDR {bad} must be refused"
        );
    }
    assert!(validate_lifeline_cidr_policy("10.0.0.0/8").is_ok());
    assert!(validate_lifeline_cidr_policy("2001:db8::/32").is_ok());
}

#[test]
fn rc8_w4_taint_pending_priority_eviction() {
    let mut t = TaintTracker::new();
    for i in 0..128u32 {
        let pid = 10_000 + i;
        t.mark_tainted_anchored(
            pid,
            Some(u64::from(i) + 1),
            "rwx",
            TaintSource::InMemoryRwxStaging,
            "low".into(),
            1000 + u64::from(i),
        );
        t.on_connect_anchored(
            pid,
            Some(u64::from(i) + 1),
            1000,
            "rwx",
            "198.51.100.1:443",
            2000 + u64::from(i),
        );
    }
    // Queue is now saturated at 128 low-priority alerts.
    t.mark_tainted_anchored(
        20_000,
        Some(999),
        "inj",
        TaintSource::PtraceInjection,
        "crit".into(),
        3000,
    );
    t.on_connect_anchored(20_000, Some(999), 1000, "inj", "198.51.100.2:443", 4000);
    let alerts = t.drain();
    assert_eq!(alerts.len(), 128);
    assert!(
        alerts
            .iter()
            .any(|a| a.source == TaintSource::PtraceInjection),
        "W4-M06: PtraceInjection alert must displace lower-priority pending alert"
    );
    assert_eq!(t.pending_dropped_total(), 1);
}

#[test]
fn rc8_w4_cis_shadow_missing_reports_unknown() {
    let root = fresh_temp_dir("cis_shadow");
    let etc = root.join("etc");
    let proc_dir = root.join("proc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&proc_dir).unwrap();
    // Intentionally omit /etc/shadow (NotFound, not PermissionDenied).
    std::fs::write(etc.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();

    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &proc_dir, &AgentRuntimeContext::default());
    let auth1 = eval.checks.iter().find(|c| c.id == "CIS-AUTH-1").unwrap();
    assert_eq!(
        auth1.status,
        CisStatus::Unknown,
        "W4-M08: missing /etc/shadow must report Unknown rather than Pass"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w4_freeze_refuses_self_pid_in_cgroup_procs() {
    let root = fresh_temp_dir("cg_freeze");
    let app = root.join("system.slice/app.service");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    let prot = warden::procscan::Protected::default();
    let res =
        verify_cgroup_has_no_protected_pids("system.slice/app.service", &prot, None, Some(&root));
    assert!(
        res.is_err(),
        "W4-H07: freezing a cgroup containing Warden's own PID must be refused"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w4_source_guards_priority_spool_and_fail_closed_host_root() {
    let deliver = std::fs::read_to_string("src/deliver.rs").unwrap();
    assert!(
        deliver.contains("priority_spool_tx") && deliver.contains("prio_need.min(self.max_bytes)"),
        "W4-H09/H10: deliver.rs must isolate priority_spool_tx and cap evict target"
    );
    let detect = source_scan::module_source("src/detect.rs");
    assert!(
        detect.contains("W4-H01: Fail closed when kernel exe (dev, ino) is unavailable"),
        "W4-H01: is_verified_host_root_binary must fail closed when kernel_inode is None"
    );
}

#[test]
fn rc8_w4_freeze_refuses_self_pid_in_descendant_cgroup() {
    let root = fresh_temp_dir("cg_descendant");
    let parent = root.join("system.slice/parent.service");
    let child = parent.join("child.scope");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(parent.join("cgroup.procs"), "").unwrap();
    std::fs::write(
        child.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    let prot = warden::procscan::Protected::default();
    let res = verify_cgroup_has_no_protected_pids(
        "system.slice/parent.service",
        &prot,
        None,
        Some(&root),
    );
    assert!(
        res.is_err(),
        "W4-H07 + RC8 integration: freezing a parent cgroup must refuse when a descendant cgroup contains Warden's own PID"
    );
    let _ = std::fs::remove_dir_all(&root);
}

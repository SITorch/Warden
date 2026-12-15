//! Privileged live qualification for the cgroup v2 freezer path that backs the
//! `freeze_cgroup` / `thaw_cgroup` remote actions (`remote_control::set_cgroup_freeze`).
//!
//! The unit tests in `src/remote_control.rs` only cover target validation. This
//! test proves the shipped code path against a real kernel freezer: a workload in
//! a disposable cgroup2 leaf stops making progress while frozen and resumes after
//! the thaw, and the symlink guard refuses to follow a link out of cgroupfs.
//!
//! Run ONLY inside a disposable privileged VM via `scripts/test-privileged.sh`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use warden::remote_control::set_cgroup_freeze;

struct CgroupGuard(PathBuf);
impl Drop for CgroupGuard {
    fn drop(&mut self) {
        // A frozen workload cannot be reaped until it thaws; always thaw first.
        let _ = set_cgroup_freeze(&leaf_name(&self.0), false, None);
        for pid in fs::read_to_string(self.0.join("cgroup.procs"))
            .unwrap_or_default()
            .split_whitespace()
        {
            let _ = fs::write("/sys/fs/cgroup/cgroup.procs", pid);
        }
        let _ = fs::remove_dir(&self.0);
    }
}

/// Tears the workload down in the only safe order: a SIGKILL sent at a
/// cgroup-frozen task is not delivered until the group thaws, so `wait()` would
/// block forever if a mid-test assertion panicked while the group was frozen.
struct ChildGuard {
    child: Child,
    cg: PathBuf,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = set_cgroup_freeze(&leaf_name(&self.cg), false, None);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn leaf_name(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

fn counter(path: &Path) -> u64 {
    fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(0)
}

#[test]
fn the_privileged_freezer_test_is_excluded_from_the_default_suite() {
    let src = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/freeze_thaw_privileged.rs"
    ));
    assert!(
        src.contains("#[ignore"),
        "the live freezer qualification must stay #[ignore]d so an unprivileged `cargo test` cannot count it as executed"
    );
}

#[test]
#[ignore = "privileged cgroup v2 freezer qualification: run via scripts/test-privileged.sh"]
fn freeze_stops_and_thaw_resumes_a_real_cgroup_workload() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "the live freezer test must run as root"
    );
    assert!(
        Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        "cgroup v2 unified hierarchy is required"
    );

    let cg = PathBuf::from(format!("/sys/fs/cgroup/warden_frz_{}", std::process::id()));
    let _ = fs::remove_dir(&cg);
    fs::create_dir(&cg).expect("create disposable cgroup2 leaf");
    let _guard = CgroupGuard(cg.clone());

    let counter_file =
        std::env::temp_dir().join(format!("warden_frz_{}.count", std::process::id()));
    let _ = fs::remove_file(&counter_file);
    let child = ChildGuard {
        child: Command::new("sh")
            .arg("-c")
            .arg(format!(
                "i=0; while :; do i=$((i+1)); echo $i > {}; done",
                counter_file.display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn workload"),
        cg: cg.clone(),
    };
    fs::write(cg.join("cgroup.procs"), child.child.id().to_string())
        .expect("move workload into the disposable cgroup");

    // The workload must be making progress before the freeze can mean anything.
    let progress_deadline = Instant::now() + Duration::from_secs(5);
    while counter(&counter_file) < 100 {
        assert!(
            progress_deadline > Instant::now(),
            "workload never advanced; the progress check itself is invalid"
        );
        sleep(Duration::from_millis(20));
    }

    let frozen = set_cgroup_freeze(&leaf_name(&cg), true, None).expect("freeze via product code");
    assert!(
        frozen.contains("cgroup.freeze=1"),
        "freeze readback did not confirm the kernel state: {frozen}"
    );
    assert_eq!(
        fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim(),
        "1"
    );

    sleep(Duration::from_millis(200));
    let at_freeze = counter(&counter_file);
    sleep(Duration::from_millis(600));
    let while_frozen = counter(&counter_file);
    assert_eq!(
        at_freeze, while_frozen,
        "a frozen workload kept writing ({at_freeze} -> {while_frozen}); the freezer did not take effect"
    );

    let thawed = set_cgroup_freeze(&leaf_name(&cg), false, None).expect("thaw via product code");
    assert!(
        thawed.contains("cgroup.freeze=0"),
        "thaw readback did not confirm the kernel state: {thawed}"
    );
    let after_thaw = counter(&counter_file);
    let resume_deadline = Instant::now() + Duration::from_secs(5);
    while counter(&counter_file) <= after_thaw {
        assert!(
            resume_deadline > Instant::now(),
            "workload did not resume after the thaw (stuck at {after_thaw})"
        );
        sleep(Duration::from_millis(20));
    }

    // The shipped guard must refuse a symlinked component instead of following it.
    let fake_root = std::env::temp_dir().join(format!("warden_frz_root_{}", std::process::id()));
    let _ = fs::remove_dir_all(&fake_root);
    fs::create_dir_all(fake_root.join("real")).unwrap();
    std::os::unix::fs::symlink(fake_root.join("real"), fake_root.join("link")).unwrap();
    let err = set_cgroup_freeze("link", true, Some(&fake_root))
        .expect_err("a symlinked cgroup component must be refused");
    assert!(
        err.to_string().contains("not a real directory"),
        "unexpected refusal message: {err}"
    );
    let _ = fs::remove_dir_all(&fake_root);
    let _ = fs::remove_file(&counter_file);

    // A refusal must not have touched kernel state.
    assert_eq!(
        fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim(),
        "0",
        "the refused call changed cgroup.freeze"
    );
}

//! remote_control.rs — Phase 1 Deep Cloud Control Executors.
//!
//! Implements strictly validated, non-shell defensive actions:
//!   - Targeted interactive session severing (used with `ContainHost`)
//!   - Anchored single-process termination (`KillProcess`)
//!   - Cgroup v2 workload freeze / thaw (`FreezeCgroup` / `ThawCgroup`)
//!   - Secure file quarantine (`QuarantineFile` with `O_NOFOLLOW`, SHA-256, `0000`)
//!   - Bounded live host forensic snapshot (`FetchForensics`)

use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::config::Protect;
use crate::events::{cgroup_of, exe_of, starttime_of};
use crate::hmac::sha256;
use crate::priv_broker::PrivBrokerClient;
use crate::procscan::Protected;
use crate::respond::{signal_pid_anchored_with_broker, Action};
use crate::secure_fs::{ensure_secure_parent_dir, rename_no_replace_in_dir, TrustPolicy};

const PROTECTED_QUARANTINE_PREFIXES: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/libexec",
    "/usr/local",
    "/var/lib/dpkg",
    "/var/lib/rpm",
    "/etc/apparmor",
    "/etc/apparmor.d",
    "/etc/selinux",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/var/lib/warden",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/root/.ssh",
    "/etc/warden",
    "/etc/systemd",
    "/etc/ssh",
    "/etc/pam.d",
    "/etc/security",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.preload",
    "/etc/fstab",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/ssl",
    "/etc/pki",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/sudoers.d",
];

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Collect parent PIDs of Warden itself (`ppid` chain up to PID 1) so
/// neither `KillProcess` nor session severing can terminate our supervisor.
pub fn self_ancestor_pids() -> HashSet<u32> {
    let mut set = HashSet::new();
    let mut cur = std::process::id();
    for _ in 0..32 {
        let Some(ppid) = read_proc_ppid(cur) else {
            break;
        };
        if ppid <= 1 || !set.insert(ppid) {
            break;
        }
        cur = ppid;
    }
    set
}

fn read_proc_ppid(pid: u32) -> Option<u32> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

fn read_proc_comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim_end().to_string())
        .unwrap_or_else(|_| "?".to_string())
}

fn read_proc_uid(pid: u32) -> Option<u32> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn is_kernel_thread(pid: u32) -> bool {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(rparen) = raw.rfind(')') else {
        return false;
    };
    let rest = &raw[rparen + 2..];
    // Field 9 (0-based 6 after comm+state? wait: field 3=state, 4=ppid, ..., 9=flags).
    // If exe symlink is missing AND cmdline is empty, kernel threads also have PPID 2 (kthreadd) or PID 2.
    if pid == 2 {
        return true;
    }
    let mut it = rest.split_whitespace();
    let _state = it.next();
    let ppid = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    ppid == 2
}

/// Kill one process safely using `pidfd_open` + `start_time` + `[protect]` immunity.
pub fn execute_kill_process(
    pid: u32,
    start_time: Option<u64>,
    signal_name: &str,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    priv_broker: Option<&PrivBrokerClient>,
) -> (bool, String) {
    if pid <= 1 || pid == std::process::id() {
        return (false, format!("refused pid {pid}: init or self"));
    }
    if is_kernel_thread(pid) {
        return (false, format!("refused pid {pid}: kernel thread"));
    }
    let sig = match signal_name.trim().to_ascii_lowercase().as_str() {
        "" | "kill" | "sigkill" => libc::SIGKILL,
        "term" | "sigterm" => libc::SIGTERM,
        "stop" | "sigstop" => libc::SIGSTOP,
        other => return (false, format!("unsupported signal {other:?}")),
    };
    let ancestors = self_ancestor_pids();
    // R37-T1-01: Require starttime anchor on remote kill actions.
    let (action, detail) = signal_pid_anchored_with_broker(
        pid,
        start_time,
        sig,
        protected,
        protect_cfg,
        &ancestors,
        true,
        priv_broker,
    );
    let ok = matches!(action, Action::Killed | Action::Frozen);
    (ok, format!("{}: {detail}", action.as_str()))
}

/// Sever active interactive PTY / SSH login session worker processes during
/// `ContainHost`, leaving PID 1, `warden`, `[protect]`, and `warden` ancestors intact.
pub fn sever_interactive_sessions(
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    priv_broker: Option<&PrivBrokerClient>,
) -> (usize, usize) {
    let ancestors = self_ancestor_pids();
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return (0, 0);
    };

    let mut targets: Vec<(u32, Option<u64>)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid <= 2 || pid == self_pid || ancestors.contains(&pid) || is_kernel_thread(pid) {
            continue;
        }
        let st = starttime_of(pid);
        if protected.immune(pid, st) {
            continue;
        }
        let has_pts_tty = ["/proc/stdin", "0", "1"]
            .iter()
            .skip(1)
            .filter_map(|fd| fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok())
            .any(|p| p.to_string_lossy().starts_with("/dev/pts/"));

        let in_login_scope =
            cgroup_of(pid).is_some_and(|cg| cg.contains("session-") && cg.ends_with(".scope"));
        let comm = read_proc_comm(pid);
        let ppid = read_proc_ppid(pid).unwrap_or(1);
        let is_sshd_session_worker = (comm == "sshd" || comm == "sshd-session") && ppid > 1;

        if has_pts_tty || in_login_scope || is_sshd_session_worker {
            targets.push((pid, st));
        }
    }

    let attempted = targets.len();
    let mut killed = 0usize;
    for (pid, st) in targets {
        let (act, _) = signal_pid_anchored_with_broker(
            pid,
            st,
            libc::SIGKILL,
            protected,
            protect_cfg,
            &ancestors,
            true,
            priv_broker,
        );
        if act == Action::Killed {
            killed += 1;
        }
    }
    (killed, attempted)
}

fn cgroup2_root() -> PathBuf {
    if let Ok(text) = fs::read_to_string("/proc/self/mountinfo") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if let Some(sep) = fields.iter().position(|f| *f == "-") {
                if fields.get(sep + 1) == Some(&"cgroup2") && fields.len() >= 5 {
                    return PathBuf::from(fields[4]);
                }
            }
        }
    }
    PathBuf::from("/sys/fs/cgroup")
}

fn self_cgroup_rel() -> Option<String> {
    let raw = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().trim_start_matches('/').to_string());
        }
    }
    None
}

/// Validate a relative cgroup v2 path and refuse self/ancestor/root/init.scope.
pub fn validate_cgroup_target(raw: &str, self_cg: Option<&str>) -> Result<String> {
    let clean = raw.trim().trim_start_matches('/').trim_end_matches('/');
    if clean.is_empty() || clean == "." || clean == "init.scope" || clean.contains('\0') {
        bail!("refusing empty, root, or init.scope cgroup target");
    }
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(_) => {}
            _ => bail!("invalid component in cgroup path {raw:?}"),
        }
    }
    if let Some(mine) = self_cg.map(|s| s.trim_start_matches('/').trim_end_matches('/')) {
        if !mine.is_empty() && (mine == clean || mine.starts_with(&format!("{clean}/"))) {
            bail!("refusing to freeze warden's own or ancestor cgroup ({clean})");
        }
    }
    Ok(clean.to_string())
}

/// W4-H07: Refuse freezing any cgroup that currently contains a `[protect]`-immune
/// process, a live-protected process, or one of Warden's own supervisor ancestors.
#[allow(dead_code)] // default local wrapper; daemon calls the `_with` variant
pub fn verify_cgroup_has_no_protected_pids(
    cgroup_rel: &str,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    root_override: Option<&Path>,
) -> Result<()> {
    let reader = crate::proc_reader::ProcReader::local();
    verify_cgroup_has_no_protected_pids_with(
        &reader,
        cgroup_rel,
        protected,
        protect_cfg,
        root_override,
    )
}

/// M-01: open the cgroup root itself without following a symlink. Every later
/// component and control file is opened relative to this descriptor so a
/// concurrent rename/symlink swap cannot redirect the freeze to another cgroup.
fn open_cgroup_root(root: &Path) -> Result<File> {
    let c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("NUL in cgroup root path"))?;
    // SAFETY: `c` is a NUL-terminated path; the flags are scalar; `open` does
    // not retain the pointer.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening cgroup root {}", root.display()));
    }
    // SAFETY: `fd` is a fresh descriptor owned by this function.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// M-01: open one cgroup subdirectory relative to its parent descriptor with
/// `O_NOFOLLOW|O_DIRECTORY`. A symlink or non-directory component is refused
/// with the historical "not a real directory" wording; a missing component is
/// reported as "cgroup path not found".
fn openat_cgroup_dir(dir: &File, name: &OsStr, display: &Path) -> Result<File> {
    let c = CString::new(name.as_bytes())
        .map_err(|_| anyhow::anyhow!("NUL in cgroup path component"))?;
    // SAFETY: `dir` is a live directory descriptor, `c` is NUL-terminated, and
    // `openat` does not retain the path pointer.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOENT) => bail!("cgroup path not found: {}", display.display()),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                bail!(
                    "cgroup component {} is not a real directory",
                    display.display()
                )
            }
            _ => {
                return Err(err)
                    .with_context(|| format!("opening cgroup directory {}", display.display()))
            }
        }
    }
    // SAFETY: `fd` is a fresh descriptor owned by this function.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open one cgroup control file relative to the already-anchored directory
/// descriptor, refusing symlinks and non-regular files.
fn openat_cgroup_control(
    dir: &File,
    name: &str,
    flags: libc::c_int,
    display: &Path,
) -> Result<File> {
    let c = CString::new(name).map_err(|_| anyhow::anyhow!("NUL in cgroup control name"))?;
    // SAFETY: `dir` is a live directory descriptor, `c` is NUL-terminated, and
    // `openat` does not retain the path pointer.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) && name == "cgroup.freeze" {
            bail!(
                "{} not present (cgroup v2 freezer unavailable)",
                display.display()
            );
        }
        return Err(err).with_context(|| format!("opening {}", display.display()));
    }
    // SAFETY: `fd` is a fresh descriptor owned by this function.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", display.display()))?;
    if !meta.file_type().is_file() {
        bail!("{} is not a regular cgroup control file", display.display());
    }
    Ok(file)
}

/// Resolve a validated relative cgroup path to an open directory descriptor.
fn open_cgroup_dir_chain(root: &Path, rel: &str) -> Result<File> {
    let mut dir = open_cgroup_root(root)?;
    let mut display = root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(name) => {
                display.push(name);
                dir = openat_cgroup_dir(&dir, name, &display)?;
            }
            _ => bail!("invalid component in cgroup path {rel:?}"),
        }
    }
    Ok(dir)
}

fn read_cgroup_procs(dir: &File, rel: &str) -> Result<String> {
    let display = Path::new(rel).join("cgroup.procs");
    let mut file = openat_cgroup_control(dir, "cgroup.procs", libc::O_RDONLY, &display)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("reading {}", display.display()))?;
    Ok(raw)
}

/// Shared protected-pid check for a `cgroup.procs` payload. Any non-numeric
/// line is treated as malformed and fails closed; cgroupfs only ever emits
/// decimal pids here.
fn check_procs_no_protected_pids(
    reader: &crate::proc_reader::ProcReader,
    raw: &str,
    rel: &str,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    ancestors: &HashSet<u32>,
) -> Result<()> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pid = trimmed
            .parse::<u32>()
            .with_context(|| format!("malformed cgroup.procs entry in {rel}: {trimmed:?}"))?;
        if pid <= 1 || pid == std::process::id() || ancestors.contains(&pid) {
            bail!("cgroup {rel} contains init/self/supervisor pid {pid}");
        }
        if protected.immune(pid, crate::events::starttime_of(pid)) {
            bail!("cgroup {rel} contains protected pid {pid}");
        }
        if let Some(cfg) = protect_cfg {
            if crate::procscan::is_pid_protected_live_with(reader, cfg, pid) {
                bail!("cgroup {rel} contains live-protected pid {pid}");
            }
        }
    }
    Ok(())
}

/// Broker-aware variant of [`verify_cgroup_has_no_protected_pids`]. The live
/// protection check reads through `reader`, so a `warden-priv`-backed core with
/// no `CAP_SYS_PTRACE` still refuses to freeze a cgroup holding a protected
/// process (and fails closed while the broker cannot answer).
pub fn verify_cgroup_has_no_protected_pids_with(
    reader: &crate::proc_reader::ProcReader,
    cgroup_rel: &str,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    root_override: Option<&Path>,
) -> Result<()> {
    let self_cg = self_cgroup_rel();
    let rel = validate_cgroup_target(cgroup_rel, self_cg.as_deref())?;
    let root = root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(cgroup2_root);
    // M-01: anchor the target cgroup by descriptor instead of re-walking a
    // pathname, then walk the subtree relative to that descriptor.
    let dir = open_cgroup_dir_chain(&root, &rel)?;
    let ancestors = self_ancestor_pids();
    verify_cgroup_tree_dir_no_protected_pids(
        reader,
        &dir,
        rel.as_str(),
        protected,
        protect_cfg,
        &ancestors,
        0,
    )
}

/// Walk `dir` and every descendant cgroup relative to the open directory
/// descriptor. Freezing a parent cgroup freezes the entire subtree, so a
/// protected, init, supervisor, or live-protected process in any child cgroup
/// must block the freeze just as one in `dir` does. Symlinks are never
/// followed; the tree walk is depth-bounded.
fn verify_cgroup_tree_dir_no_protected_pids(
    reader: &crate::proc_reader::ProcReader,
    dir: &File,
    rel: &str,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
    ancestors: &HashSet<u32>,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        bail!("cgroup {rel} exceeds maximum nesting depth while verifying protected pids");
    }
    let raw = read_cgroup_procs(dir, rel)?;
    check_procs_no_protected_pids(reader, &raw, rel, protected, protect_cfg, ancestors)?;

    // `read_dir` through /proc/self/fd/N follows only the magic fd link, not a
    // pathname; child directories are opened relative to `dir` with O_NOFOLLOW.
    let fd_path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let entries = fs::read_dir(&fd_path)
        .with_context(|| format!("reading cgroup directory {rel} via {fd_path}"))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in cgroup {rel}"))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("stat entry in cgroup {rel}"))?;
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let child_rel = format!("{rel}/{name_str}");
        let child_display = Path::new(rel).join(&name);
        let child = openat_cgroup_dir(dir, &name, &child_display)?;
        verify_cgroup_tree_dir_no_protected_pids(
            reader,
            &child,
            &child_rel,
            protected,
            protect_cfg,
            ancestors,
            depth + 1,
        )?;
    }
    Ok(())
}

fn thaw_after_failed_post_check(freeze_file: &mut File, rel: &str) {
    let _ = freeze_file.seek(SeekFrom::Start(0));
    let _ = freeze_file.write_all(b"0");
    let _ = freeze_file.flush();
    log::warn!("M-01: thawed cgroup {rel} after a failed post-freeze verification");
}

fn set_cgroup_freeze_inner(
    cgroup_rel: &str,
    freeze: bool,
    root_override: Option<&Path>,
    post_check: Option<(
        &crate::proc_reader::ProcReader,
        &Protected,
        Option<&Protect>,
    )>,
) -> Result<String> {
    let self_cg = self_cgroup_rel();
    if freeze && self_cg.is_none() {
        bail!("refusing to freeze cgroup: unable to determine warden's own /proc/self/cgroup");
    }
    let rel = validate_cgroup_target(cgroup_rel, self_cg.as_deref())?;
    let root = root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(cgroup2_root);

    // M-01: descriptor-anchored traversal. Each component is opened relative to
    // its parent with O_NOFOLLOW|O_DIRECTORY, so a rename or symlink swap in any
    // intermediate path component cannot redirect this operation.
    let dir = open_cgroup_dir_chain(&root, &rel)?;
    let freeze_display = Path::new(&rel).join("cgroup.freeze");
    let mut freeze_file =
        openat_cgroup_control(&dir, "cgroup.freeze", libc::O_RDWR, &freeze_display)?;

    let desired = if freeze { "1" } else { "0" };
    freeze_file.write_all(desired.as_bytes())?;
    freeze_file.flush()?;

    if freeze {
        // M-01: close the migration race by re-reading cgroup.procs through the
        // same anchored descriptor after writing "1". If a protected pid is now
        // present (or the tree cannot be verified), thaw immediately and fail.
        let check = || -> Result<()> {
            match post_check {
                Some((reader, protected, protect_cfg)) => {
                    let ancestors = self_ancestor_pids();
                    verify_cgroup_tree_dir_no_protected_pids(
                        reader,
                        &dir,
                        &rel,
                        protected,
                        protect_cfg,
                        &ancestors,
                        0,
                    )
                }
                None => {
                    let raw = read_cgroup_procs(&dir, &rel)?;
                    for line in raw.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        trimmed.parse::<u32>().with_context(|| {
                            format!("malformed cgroup.procs entry in {rel}: {trimmed:?}")
                        })?;
                    }
                    Ok(())
                }
            }
        };
        if let Err(e) = check() {
            thaw_after_failed_post_check(&mut freeze_file, &rel);
            return Err(e).with_context(|| {
                format!("post-freeze verification failed for cgroup {rel}; cgroup was thawed")
            });
        }
    }

    // Read back through the same descriptor; do not re-open the pathname.
    freeze_file.seek(SeekFrom::Start(0))?;
    let mut readback = String::new();
    freeze_file.read_to_string(&mut readback)?;
    Ok(format!(
        "cgroup={} action={} cgroup.freeze={}",
        rel,
        if freeze { "freeze" } else { "thaw" },
        readback.trim()
    ))
}

/// Freeze (`freeze = true`) or thaw (`freeze = false`) a cgroup v2 workload.
pub fn set_cgroup_freeze(
    cgroup_rel: &str,
    freeze: bool,
    root_override: Option<&Path>,
) -> Result<String> {
    set_cgroup_freeze_inner(cgroup_rel, freeze, root_override, None)
}

/// M-01: freeze with a post-write protected-pid verification through the same
/// anchored directory descriptor. On violation the cgroup is thawed before the
/// error is returned, so a failed freeze never leaves protected work stopped.
pub fn set_cgroup_freeze_checked(
    cgroup_rel: &str,
    freeze: bool,
    root_override: Option<&Path>,
    reader: &crate::proc_reader::ProcReader,
    protected: &Protected,
    protect_cfg: Option<&Protect>,
) -> Result<String> {
    set_cgroup_freeze_inner(
        cgroup_rel,
        freeze,
        root_override,
        Some((reader, protected, protect_cfg)),
    )
}

#[derive(Debug, Serialize)]
struct QuarantineMetadata {
    original_path: String,
    sha256: String,
    size_bytes: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    quarantined_at_unix: i64,
}

/// Open `abs_path` without following symlinks at ANY directory or leaf component,
/// returning `(parent_dir_fd, leaf_name, regular_file)` so callers can atomically
/// stage the opened inode with a directory-anchored `renameat2`.
fn open_regular_nofollow_components(abs_path: &Path) -> Result<(File, String, File)> {
    if !abs_path.is_absolute() {
        bail!(
            "quarantine_file path must be absolute: {}",
            abs_path.display()
        );
    }
    let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
    for c in abs_path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(s) => comps.push(s),
            Component::CurDir => {
                bail!(
                    "quarantine_file path must not contain '.' components: {}",
                    abs_path.display()
                );
            }
            Component::ParentDir => {
                bail!(
                    "quarantine_file path must not contain '..' components: {}",
                    abs_path.display()
                );
            }
            Component::Prefix(_) => {
                bail!(
                    "quarantine_file path has an unsupported prefix: {}",
                    abs_path.display()
                );
            }
        }
    }
    if comps.is_empty() {
        bail!("quarantine_file cannot target root directory");
    }
    let root_c = c"/";
    let mut dir_fd = unsafe {
        let fd = libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("opening /");
        }
        File::from_raw_fd(fd)
    };

    for comp in &comps[..comps.len() - 1] {
        let c = CString::new(comp.as_bytes()).map_err(|_| anyhow::anyhow!("NUL in path"))?;
        let next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("traversing {:?} with O_NOFOLLOW", comp));
        }
        dir_fd = unsafe { File::from_raw_fd(next_fd) };
    }

    let leaf_name = comps[comps.len() - 1]
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("leaf name is not valid UTF-8"))?
        .to_string();
    let leaf_c =
        CString::new(leaf_name.as_bytes()).map_err(|_| anyhow::anyhow!("NUL in leaf name"))?;
    let leaf_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if leaf_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening {} with O_NOFOLLOW", abs_path.display()));
    }
    let file = unsafe { File::from_raw_fd(leaf_fd) };
    Ok((dir_fd, leaf_name, file))
}

/// Unique single-component staging name for the atomic quarantine rename.
/// The name is generated from the process id, monotonic-ish wall time, and
/// kernel randomness when available; `RENAME_NOREPLACE` still refuses any
/// collision, so this is uniqueness hygiene rather than trust.
fn quarantine_stage_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut nonce = [0u8; 8];
    let nonce_ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .is_ok();
    let n = if nonce_ok {
        u64::from_le_bytes(nonce)
    } else {
        (nanos as u64) ^ (u64::from(std::process::id()) << 32)
    };
    format!(
        ".warden-quarantine-{}-{nanos:x}-{n:016x}.stage",
        std::process::id()
    )
}

fn remove_quarantine_artifact(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_file(path);
}

/// Clean both artifacts and restore the staged original after a post-staging
/// quarantine failure. Both recovery actions are attempted even if one fails.
fn abort_quarantine(
    parent_dir: &File,
    staged_name: &str,
    leaf_name: &str,
    trimmed: &str,
    payload_dest: &Path,
    meta_dest: &Path,
    cause: anyhow::Error,
) -> anyhow::Error {
    remove_quarantine_artifact(payload_dest);
    remove_quarantine_artifact(meta_dest);
    match rename_no_replace_in_dir(parent_dir, staged_name, leaf_name) {
        Ok(()) => cause,
        Err(restore_err) => anyhow::anyhow!(
            "{cause:#}; quarantine rollback also failed to restore {trimmed} from {staged_name}: {restore_err:#}"
        ),
    }
}

/// Quarantine a regular non-protected file safely into `quarantine_dir` (`0000`)
/// without following symlinks at any path component and computing SHA-256 over the
/// exact opened descriptor.
pub fn execute_quarantine_file(raw_path: &str, quarantine_dir: &Path) -> Result<String> {
    execute_quarantine_file_inner(raw_path, quarantine_dir, None)
}

fn execute_quarantine_file_inner(
    raw_path: &str,
    quarantine_dir: &Path,
    seq_override: Option<u64>,
) -> Result<String> {
    let trimmed = raw_path.trim();
    if !trimmed.starts_with('/') || trimmed.contains('\0') || trimmed.len() > 1024 {
        bail!("quarantine_file requires a valid absolute path");
    }
    let path = Path::new(trimmed);
    if trimmed.contains("//") {
        bail!("quarantine_file refuses non-canonical duplicate slashes in path {trimmed}");
    }
    // Reject raw `.`/`..` segments before `Path::components()` can silently
    // normalize interior `/./` away or collapse a traversal component. The
    // policy check and the O_NOFOLLOW walk must see the same path the operator
    // supplied, not a normalized interpretation of it.
    if trimmed
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        bail!("quarantine_file refuses '.' or '..' path traversal");
    }
    let mut normalized = PathBuf::from("/");
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                bail!("quarantine_file refuses '.' or '..' path traversal");
            }
        }
    }
    let norm_str = normalized.to_string_lossy();
    for prefix in PROTECTED_QUARANTINE_PREFIXES {
        if *prefix == "/dev"
            && normalized.starts_with("/dev/shm")
            && normalized != Path::new("/dev/shm")
        {
            continue;
        }
        if normalized == Path::new(prefix) || normalized.starts_with(prefix) {
            bail!("quarantine_file refuses protected OS/warden path {norm_str}");
        }
    }
    if normalized.starts_with(quarantine_dir) {
        bail!("file is already inside quarantine directory");
    }
    // R36-T3-03: Refuse quarantining the running warden binary itself.
    if let Ok(self_exe) = std::env::current_exe() {
        if normalized == self_exe {
            bail!("quarantine_file refuses running warden binary {norm_str}");
        }
    }

    // RASA-007: Walk ALL path components with O_NOFOLLOW so parent symlinks like
    // `/tmp/sym/etc/shadow` cannot bypass PROTECTED_QUARANTINE_PREFIXES, and read
    // strictly bounded bytes (64 MiB + 1) to eliminate pre-check-to-read TOCTOU OOM.
    const MAX_QUARANTINE_BYTES: usize = 64 * 1024 * 1024;
    let (parent_dir, leaf_name, src) = open_regular_nofollow_components(path)?;
    // RC7-250: Refuse remote/FUSE filesystems whose page-cache reads can hang the event loop.
    let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(src.as_raw_fd(), &mut stfs) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fstatfs failed for {trimmed}"));
    }
    let ftype = stfs.f_type as i64;
    if matches!(
        ftype,
        0x6573_5546 /* FUSE_SUPER_MAGIC */
            | 0x6573_5543 /* FUSE_CTL_SUPER_MAGIC */
            | 0x6969 /* NFS_SUPER_MAGIC */
            | 0xfe53_4d42 /* SMB2_SUPER_MAGIC */
            | 0xff53_4d42 /* CIFS_SUPER_MAGIC */
            | 0x0187 /* AUTOFS_SUPER_MAGIC */
            | 0x0102_1997 /* V9FS_MAGIC */
            | 0x00c3_6400 /* CEPH_SUPER_MAGIC */
    ) {
        bail!("refusing to quarantine file on remote/FUSE filesystem (fs_type={ftype:#x})");
    }
    let meta = src.metadata()?;
    if !meta.file_type().is_file() {
        bail!("refusing to quarantine non-regular file {trimmed}");
    }
    // R28-T2-04: Refuse multi-hardlinked files so quarantining a hardlink cannot
    // tamper with or unlink a protected system file sharing the same inode.
    if meta.nlink() > 1 {
        bail!(
            "refusing to quarantine hardlinked file {trimmed} (nlink={})",
            meta.nlink()
        );
    }
    let size = meta.len();
    if size > MAX_QUARANTINE_BYTES as u64 {
        bail!("refusing to quarantine file > 64 MiB ({size} bytes)");
    }

    let src_dev = meta.dev();
    let src_ino = meta.ino();

    static QUARANTINE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let seq = seq_override
        .unwrap_or_else(|| QUARANTINE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));

    // R28-T2-05: Stream copy + incremental SHA-256 in 64 KiB chunks into an
    // O_NOFOLLOW temp file inside quarantine_dir instead of buffering up to 64 MiB on heap.
    let tmp_payload_name = format!(".qtmp_{}_{}_{}.bin", ts, std::process::id(), seq);
    let tmp_payload = quarantine_dir.join(&tmp_payload_name);
    let q_dir_fd = ensure_secure_parent_dir(&tmp_payload, TrustPolicy::spool())?;
    let _ = fs::set_permissions(quarantine_dir, fs::Permissions::from_mode(0o700));
    struct TempPayloadGuard(Option<PathBuf>);
    impl Drop for TempPayloadGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut tmp_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_payload)
        .with_context(|| {
            format!(
                "creating temporary quarantine file {}",
                tmp_payload.display()
            )
        })?;
    // R32-T1-02: Ensure `.qtmp_*.bin` is always unlinked on any early error path
    // (including staging/fstatat/inode-mismatch failures) and disarmed only after rename.
    let mut tmp_payload_guard = TempPayloadGuard(Some(tmp_payload.clone()));
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: usize = 0;
    let mut src_reader = src;
    loop {
        let n = match src_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_payload);
                return Err(e).with_context(|| format!("reading {trimmed} for quarantine"));
            }
        };
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > MAX_QUARANTINE_BYTES {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_payload);
            bail!("refusing to quarantine file that grew beyond 64 MiB while reading");
        }
        hasher.update(&buf[..n]);
        if let Err(e) = std::io::Write::write_all(&mut tmp_file, &buf[..n]) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_payload);
            return Err(e)
                .with_context(|| format!("writing quarantine temp payload for {trimmed}"));
        }
    }
    if let Err(e) = tmp_file.sync_all() {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_payload);
        return Err(e).with_context(|| format!("syncing quarantine temp payload for {trimmed}"));
    }
    let digest_val = hasher.finish();
    let digest = hex_lower(digest_val.as_ref());
    let q_name = format!("{}_{}_{:04}_{}", ts, std::process::id(), seq, &digest[..16]);
    let payload_dest_name = format!("{q_name}.bin");
    let payload_dest = quarantine_dir.join(&payload_dest_name);
    let meta_dest = quarantine_dir.join(format!("{q_name}.meta.json"));
    // R36-T3-05: Lock down temp payload to 0o000 via fchmod BEFORE closing and publishing.
    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o000) } != 0 {
        let e = std::io::Error::last_os_error();
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_payload);
        return Err(e)
            .with_context(|| format!("fchmod 0000 quarantine temp payload for {trimmed}"));
    }
    drop(tmp_file);

    // Atomically move the leaf out of its original name with RENAME_NOREPLACE,
    // then verify the staged inode is exactly the descriptor we read/hashed.
    // This removes the old fstatat(leaf) -> unlinkat(leaf) swap window. On any
    // mismatch or later failure the staged leaf is restored to its name.
    let staged_name = quarantine_stage_name();
    if let Err(e) = rename_no_replace_in_dir(&parent_dir, &leaf_name, &staged_name) {
        return Err(e)
            .with_context(|| format!("staging {trimmed} for quarantine in its parent directory"));
    }
    let staged_c = match CString::new(staged_name.as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            return Err(abort_quarantine(
                &parent_dir,
                &staged_name,
                &leaf_name,
                trimmed,
                &payload_dest,
                &meta_dest,
                anyhow::anyhow!("staged quarantine name contains a NUL byte"),
            ));
        }
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let fstat_rc = unsafe {
        libc::fstatat(
            parent_dir.as_raw_fd(),
            staged_c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if fstat_rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::anyhow!(err).context(format!("fstatat staged quarantine copy of {trimmed}")),
        ));
    }
    if st.st_dev != src_dev || st.st_ino != src_ino {
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::anyhow!("quarantine aborted: {trimmed} changed on disk before staging"),
        ));
    }

    // R36-T3-05: Publish already-0000 temp payload exclusively via RENAME_NOREPLACE inside q_dir_fd.
    if let Err(e) = rename_no_replace_in_dir(&q_dir_fd, &tmp_payload_name, &payload_dest_name) {
        let _ = fs::remove_file(&tmp_payload);
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::anyhow!("finalizing quarantine payload: {e}"),
        ));
    }
    tmp_payload_guard.0 = None;
    if let Err(e) = fs::set_permissions(&payload_dest, fs::Permissions::from_mode(0o000)) {
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::Error::new(e).context("securing quarantine payload permissions"),
        ));
    }

    let meta_doc = QuarantineMetadata {
        original_path: trimmed.to_string(),
        sha256: digest.clone(),
        size_bytes: total_bytes as u64,
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        quarantined_at_unix: ts,
    };
    let meta_bytes = match serde_json::to_vec_pretty(&meta_doc) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Err(abort_quarantine(
                &parent_dir,
                &staged_name,
                &leaf_name,
                trimmed,
                &payload_dest,
                &meta_dest,
                anyhow::Error::new(e).context("serializing quarantine metadata"),
            ));
        }
    };
    if let Err(e) = crate::blind_spots::atomic_write_0600_nofollow_strict(&meta_dest, &meta_bytes) {
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::anyhow!("writing quarantine metadata: {e}"),
        ));
    }

    let unlink_rc = unsafe { libc::unlinkat(parent_dir.as_raw_fd(), staged_c.as_ptr(), 0) };
    if unlink_rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(abort_quarantine(
            &parent_dir,
            &staged_name,
            &leaf_name,
            trimmed,
            &payload_dest,
            &meta_dest,
            anyhow::anyhow!(err)
                .context(format!("unlinking staged quarantined original {trimmed}")),
        ));
    }

    Ok(format!(
        "quarantined {trimmed} -> {} (sha256={digest}, bytes={})",
        payload_dest.display(),
        total_bytes
    ))
}

#[derive(Debug, Serialize)]
struct ForensicProcess {
    pid: u32,
    ppid: u32,
    uid: u32,
    start_time: u64,
    comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup: Option<String>,
    suspicious: bool,
}

#[derive(Debug, Serialize)]
struct ForensicSocket {
    proto: &'static str,
    local: String,
}

/// Collect a bounded JSON forensic snapshot (<= 3800 bytes) for `FetchForensics`.
pub fn collect_forensics_snapshot(
    focus_pid: Option<u32>,
    include_sockets: bool,
    containment_status: &str,
    posture_mode: &str,
) -> String {
    let mut procs: Vec<ForensicProcess> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        let mut pids: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok()?.parse::<u32>().ok())
            .filter(|&p| p > 1 && !is_kernel_thread(p))
            .collect();
        pids.sort_unstable_by(|a, b| b.cmp(a));

        if let Some(fp) = focus_pid {
            if let Some(pos) = pids.iter().position(|&p| p == fp) {
                pids.remove(pos);
                pids.insert(0, fp);
            }
        }

        for pid in pids.into_iter().take(48) {
            let comm = read_proc_comm(pid);
            let ppid = read_proc_ppid(pid).unwrap_or(0);
            let uid = read_proc_uid(pid).unwrap_or(0);
            let st = starttime_of(pid).unwrap_or(0);
            let exe = exe_of(pid);
            let cg = cgroup_of(pid);
            let suspicious = exe.as_deref().is_some_and(|p| {
                p.contains("(deleted)")
                    || p.starts_with("/tmp/")
                    || p.starts_with("/dev/shm/")
                    || p.starts_with("/memfd:")
            });
            if focus_pid == Some(pid) || suspicious || procs.len() < 16 {
                procs.push(ForensicProcess {
                    pid,
                    ppid,
                    uid,
                    start_time: st,
                    comm,
                    exe,
                    cgroup: cg,
                    suspicious,
                });
            }
            if procs.len() >= 24 {
                break;
            }
        }
    }

    let sockets = if include_sockets {
        collect_listening_sockets(24)
    } else {
        Vec::new()
    };

    let doc = serde_json::json!({
        "posture": posture_mode,
        "containment": containment_status,
        "process_count": procs.len(),
        "processes": procs,
        "listening_sockets": sockets,
    });
    let s = serde_json::to_string(&doc).unwrap_or_else(|_| "{\"error\":\"serialize\"}".into());
    if s.len() <= 3800 {
        s
    } else {
        for limit in [8usize, 4, 2, 0] {
            let candidate = serde_json::json!({
                "posture": posture_mode,
                "containment": containment_status,
                "process_count": procs.len(),
                "processes": &procs[..procs.len().min(limit)],
                "listening_sockets": &sockets[..sockets.len().min(limit)],
                "truncated": true,
            })
            .to_string();
            if candidate.len() <= 3800 {
                return candidate;
            }
        }
        serde_json::json!({
            "posture": posture_mode,
            "containment": containment_status,
            "process_count": procs.len(),
            "truncated": true,
        })
        .to_string()
    }
}

fn collect_listening_sockets(limit: usize) -> Vec<ForensicSocket> {
    let mut out = Vec::new();
    for (proto, path) in [
        ("tcp", "/proc/net/tcp"),
        ("tcp6", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp6", "/proc/net/udp6"),
    ] {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            // TCP LISTEN = 0A; UDP/UDP6 listening = 07 (unconnected bound socket).
            let st = cols[3];
            let is_listener = if proto.starts_with("tcp") {
                st == "0A"
            } else {
                st == "07"
            };
            if is_listener {
                if let Some(addr) = decode_proc_net_addr(cols[1], proto.ends_with('6')) {
                    out.push(ForensicSocket { proto, local: addr });
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn decode_proc_net_addr(hex_addr_port: &str, v6: bool) -> Option<String> {
    let (ip_hex, port_hex) = hex_addr_port.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !v6 && ip_hex.len() == 8 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = std::net::Ipv4Addr::from(raw.to_be());
        return Some(format!("{ip}:{port}"));
    }
    if v6 && ip_hex.len() == 32 {
        let mut words = [0u32; 4];
        for i in 0..4 {
            let w = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            words[i] = w.to_be();
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            octets[i * 4..(i + 1) * 4].copy_from_slice(&words[i].to_be_bytes());
        }
        let ip = std::net::Ipv6Addr::from(octets);
        return Some(format!("[{ip}]:{port}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_cgroup_target_refuses_traversal_root_and_self_ancestors() {
        assert!(validate_cgroup_target("", Some("system.slice/warden.service")).is_err());
        assert!(validate_cgroup_target("/", Some("system.slice/warden.service")).is_err());
        assert!(validate_cgroup_target("init.scope", Some("system.slice/warden.service")).is_err());
        assert!(validate_cgroup_target("../etc", Some("system.slice/warden.service")).is_err());
        assert!(
            validate_cgroup_target("system.slice", Some("system.slice/warden.service")).is_err()
        );
        assert!(validate_cgroup_target(
            "system.slice/warden.service",
            Some("system.slice/warden.service")
        )
        .is_err());
        assert_eq!(
            validate_cgroup_target(
                "/system.slice/evil.service/",
                Some("system.slice/warden.service")
            )
            .unwrap(),
            "system.slice/evil.service"
        );
    }

    #[test]
    fn l4_04_open_regular_nofollow_components_rejects_dot_parent_and_relative() {
        assert!(open_regular_nofollow_components(Path::new("relative/file")).is_err());
        assert!(open_regular_nofollow_components(Path::new("./file")).is_err());
        let err = open_regular_nofollow_components(Path::new("/tmp/../etc/passwd"))
            .expect_err("'..' must be rejected, not silently skipped");
        assert!(err.to_string().contains(".."), "{err}");
        let err = open_regular_nofollow_components(Path::new("/"))
            .expect_err("root directory must be rejected");
        assert!(err.to_string().contains("root directory"), "{err}");

        let dir = std::env::temp_dir().join(format!(
            "warden_open_nofollow_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("payload.bin");
        fs::write(&file, b"payload").unwrap();
        let (_parent, leaf, mut opened) =
            open_regular_nofollow_components(&file).expect("regular absolute path opens");
        assert_eq!(leaf, "payload.bin");
        let mut buf = String::new();
        use std::io::Read as _;
        opened.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "payload");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_file_refuses_symlinks_and_protected_paths_and_isolates_regular_file() {
        let dir = std::env::temp_dir().join(format!(
            "warden_qfile_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let work = dir.join("work");
        let qdir = dir.join("quarantine");
        fs::create_dir_all(&work).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();

        // Protected OS path must fail cleanly before touching disk.
        assert!(execute_quarantine_file("/etc/warden/warden.toml", &qdir).is_err());
        assert!(execute_quarantine_file("/tmp/../etc/passwd", &qdir).is_err());
        // Raw interior `/./` must be rejected too: Path::components() would
        // otherwise drop it and let a non-canonical path look canonical.
        assert!(execute_quarantine_file("/tmp/./etc/passwd", &qdir).is_err());
        assert!(execute_quarantine_file("/tmp/../../etc/passwd", &qdir).is_err());

        let sample = work.join("payload.elf");
        fs::write(&sample, b"MALWARE_TEST_PAYLOAD").unwrap();
        let sym = work.join("link.elf");
        std::os::unix::fs::symlink(&sample, &sym).unwrap();

        // Symlink must be refused cleanly via O_NOFOLLOW without quarantining target.
        assert!(execute_quarantine_file(sym.to_str().unwrap(), &qdir).is_err());
        assert!(sample.exists());

        // Real regular file is quarantined atomically, original removed, quarantined mode=0000.
        let summary =
            execute_quarantine_file(sample.to_str().unwrap(), &qdir).expect("quarantine ok");
        assert!(summary.contains("quarantined"));
        assert!(!sample.exists());
        let bins: Vec<_> = fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".bin"))
            .collect();
        assert_eq!(bins.len(), 1);
        let qmode = bins[0].metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(qmode, 0o000);
        let metas = fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".meta.json"))
            .count();
        assert_eq!(metas, 1, "quarantine must write the metadata sidecar");
        let staged_leftovers = fs::read_dir(&work)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".stage"))
            .count();
        assert_eq!(
            staged_leftovers, 0,
            "successful quarantine must leave no staged original behind"
        );

        let _ = fs::set_permissions(bins[0].path(), fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_post_staging_failure_restores_original_and_cleans_artifacts() {
        let dir = std::env::temp_dir().join(format!(
            "warden_qrollback_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let work = dir.join("work");
        let qdir = dir.join("quarantine");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&qdir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&qdir, fs::Permissions::from_mode(0o700)).unwrap();

        let content = b"ROLLBACK_PAYLOAD";
        let sample = work.join("payload.elf");
        fs::write(&sample, content).unwrap();
        let digest = hex_lower(&sha256(content));
        // Collide with the deterministic payload name for every plausible second
        // so the post-staging payload publish fails and exercises rollback.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut collisions = Vec::new();
        for ts in now..now + 5 {
            let p = qdir.join(format!(
                "{ts}_{}_0000_{}.bin",
                std::process::id(),
                &digest[..16]
            ));
            fs::create_dir_all(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            collisions.push(p);
        }
        let err = execute_quarantine_file_inner(sample.to_str().unwrap(), &qdir, Some(0))
            .expect_err("colliding directory at payload destination must fail quarantine");
        assert!(!format!("{err:#}").is_empty());

        // Original must be restored byte-for-byte and no staged name left.
        assert_eq!(fs::read(&sample).unwrap(), content);
        let staged_leftovers = fs::read_dir(&work)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".stage"))
            .count();
        assert_eq!(staged_leftovers, 0, "rollback must not leave a staged file");
        let meta_leftovers = fs::read_dir(&qdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".meta.json"))
            .count();
        assert_eq!(meta_leftovers, 0, "rollback must not leave metadata behind");
        for p in collisions {
            let _ = fs::remove_dir(&p);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cgroup_freeze_and_thaw_round_trip_on_mock_cgroupfs() {
        let dir = std::env::temp_dir().join(format!(
            "warden_cg_freeze_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("system.slice/rogue.service");
        fs::create_dir_all(&target).unwrap();
        let freeze_ctl = target.join("cgroup.freeze");
        fs::write(&freeze_ctl, b"0\n").unwrap();
        // M-01 reads cgroup.procs after the freeze; a real cgroup always has it.
        fs::write(target.join("cgroup.procs"), b"").unwrap();

        let res_f = set_cgroup_freeze("system.slice/rogue.service", true, Some(&dir)).unwrap();
        assert!(res_f.contains("cgroup.freeze=1"));
        assert_eq!(fs::read_to_string(&freeze_ctl).unwrap().trim(), "1");

        let res_t = set_cgroup_freeze("system.slice/rogue.service", false, Some(&dir)).unwrap();
        assert!(res_t.contains("cgroup.freeze=0"));
        assert_eq!(fs::read_to_string(&freeze_ctl).unwrap().trim(), "0");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn freeze_post_check_thaws_when_a_protected_pid_is_present() {
        let dir = std::env::temp_dir().join(format!(
            "warden_cg_race_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("system.slice/race.service");
        fs::create_dir_all(&target).unwrap();
        let freeze_ctl = target.join("cgroup.freeze");
        fs::write(&freeze_ctl, b"0\n").unwrap();
        // PID 1 is always refused by the post-freeze check; the cgroup must be
        // thawed before the error is returned.
        fs::write(target.join("cgroup.procs"), b"1\n").unwrap();

        let reader = crate::proc_reader::ProcReader::local();
        let err = set_cgroup_freeze_checked(
            "system.slice/race.service",
            true,
            Some(&dir),
            &reader,
            &Protected::default(),
            None,
        )
        .expect_err("post-freeze protected pid must fail");
        assert!(err.to_string().contains("thawed"), "{err}");
        assert_eq!(fs::read_to_string(&freeze_ctl).unwrap().trim(), "0");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn freeze_without_cgroup_procs_fails_closed_and_thaws() {
        let dir = std::env::temp_dir().join(format!(
            "warden_cg_noprocs_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("system.slice/noprocs.service");
        fs::create_dir_all(&target).unwrap();
        let freeze_ctl = target.join("cgroup.freeze");
        fs::write(&freeze_ctl, b"0\n").unwrap();

        let err = set_cgroup_freeze("system.slice/noprocs.service", true, Some(&dir))
            .expect_err("missing cgroup.procs must fail closed");
        assert!(err.to_string().contains("thawed"), "{err}");
        assert_eq!(fs::read_to_string(&freeze_ctl).unwrap().trim(), "0");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forensics_snapshot_stays_bounded_and_parses_json() {
        let raw = collect_forensics_snapshot(Some(std::process::id()), true, "normal", "Observe");
        assert!(raw.len() <= 3800);
        let val: serde_json::Value = serde_json::from_str(&raw).expect("valid forensic json");
        assert_eq!(val["posture"], "Observe");
        assert_eq!(val["containment"], "normal");
    }

    #[test]
    fn rasa_007_quarantine_rejects_parent_symlink_traversal() {
        let dir = std::env::temp_dir().join(format!(
            "warden_q_sym_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let target_dir = dir.join("real_target");
        let qdir = dir.join("quarantine");
        fs::create_dir_all(&target_dir).unwrap();
        let real_file = target_dir.join("victim.bin");
        fs::write(&real_file, b"keep-me").unwrap();
        let sym_parent = dir.join("sym_parent");
        std::os::unix::fs::symlink(&target_dir, &sym_parent).unwrap();
        let via_sym = sym_parent.join("victim.bin");

        let err = execute_quarantine_file(via_sym.to_str().unwrap(), &qdir)
            .expect_err("parent directory symlink must be rejected");
        assert!(
            format!("{err:#}").contains("O_NOFOLLOW") || format!("{err:#}").contains("Loop"),
            "unexpected error: {err:#}"
        );
        assert!(real_file.exists(), "target file must remain untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_kill_uses_priv_broker_and_fails_closed_when_missing() {
        use std::os::unix::process::ExitStatusExt;

        let broker = crate::priv_broker::TestPrivBroker::start("remote");
        let socket_path = broker.path().to_path_buf();
        let broker_uid = broker.uid();
        let broker_gid = broker.gid();
        let client = broker.client();

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let start = crate::events::starttime_of(pid).expect("starttime");
        let (ok, outcome) = execute_kill_process(
            pid,
            Some(start),
            "kill",
            &Protected::default(),
            None,
            Some(&client),
        );
        assert!(ok, "broker-routed remote kill failed: {outcome}");
        let status = child.wait().expect("reap child");
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "priv broker did not deliver the remote SIGKILL: {status:?}"
        );
        broker.stop().expect("priv broker fixture stopped cleanly");

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let start = crate::events::starttime_of(pid).expect("starttime");
        let missing = PrivBrokerClient::new(socket_path, broker_uid, broker_gid);
        let (ok, outcome) = execute_kill_process(
            pid,
            Some(start),
            "kill",
            &Protected::default(),
            None,
            Some(&missing),
        );
        assert!(
            !ok,
            "missing priv broker must fail the remote action: {outcome}"
        );
        assert_eq!(
            child.try_wait().expect("poll child"),
            None,
            "remote kill must not fall back to a local signal when the broker is missing"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}

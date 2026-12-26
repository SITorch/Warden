//! Descriptor-aware, integrity-checked file access for WARDEN's own files.
//!
//! This module exists because two independent paths had the same weakness:
//! `Config::load()` re-resolved its path with `std::fs::read_to_string`, and the
//! delivery spool reopened/rewrote its path with plain `OpenOptions`. Both are
//! security-relevant files (policy and durable evidence), both run as the
//! privileged agent, and both were vulnerable to a final-component symlink
//! swap or to an unsafe-mode file left behind by another actor.
//!
//! The contract implemented here is deliberately small:
//!
//! * resolve the parent once and keep its descriptor open;
//! * open the final component with `O_NOFOLLOW`, through `openat2()` when the
//!   kernel supports it and `openat()` otherwise;
//! * validate the *opened* file's metadata (type, owner, mode), not a separate
//!   path lookup;
//! * publish rewrites with `renameat()` from an exclusive, unpredictable
//!   temporary name in the same directory, after `fsync` of both file and
//!   directory.
//!
//! `RESOLVE_NO_SYMLINKS` is intentionally not used: distribution layouts can
//! legitimately symlink a parent directory, and the man page warns against
//! indiscriminate use. `RESOLVE_NO_MAGICLINKS` plus `O_NOFOLLOW` on the final
//! component is the compatibility-preserving subset.

use anyhow::{anyhow, bail, Context, Result};
#[cfg(test)]
use std::cell::RefCell;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Precise result of a publication attempt. A generic `Err` cannot describe the
/// state after `renameat()` succeeded: the new inode is already visible, so a
/// caller that retries the whole write can duplicate a spool or migration
/// record. `PublishedUnconfirmed` is therefore a SUCCESS with an explicit
/// durability caveat, not a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The rename did not happen; the destination was not touched. The exact
    /// syscall error is the `Err` value of `atomic_write`, so this variant is a
    /// documented state of the model rather than a returned value.
    #[allow(dead_code)]
    NotPublished,
    /// Rename and both file and parent-directory syncs completed.
    PublishedDurable,
    /// Rename completed, but the parent-directory `fsync` failed. The namespace
    /// update may or may not survive a crash; do not replay the write blindly.
    PublishedUnconfirmed,
}

impl WriteOutcome {
    pub fn is_published(self) -> bool {
        matches!(self, Self::PublishedDurable | Self::PublishedUnconfirmed)
    }
}

/// Deterministic fault-injection seams. Production builds never consult this:
/// the values are compiled out, and no live syscall behavior is altered. Tests
/// set a thread-local fault before calling the real syscall wrappers, so the
/// failure paths are exercised without destructive host operations.
#[cfg(test)]
#[derive(Default, Clone, Copy)]
struct Faults {
    stat_errno: Option<i32>,
    read_errno: Option<i32>,
    /// Allow exactly this many bytes through a bounded read, then report EIO.
    /// Models a partial read followed by a hard I/O failure.
    read_fail_after: Option<u64>,
    /// Append this many bytes after a bounded read but before the re-stat that
    /// detects concurrent modification. Test-only model of a racing writer.
    read_append_before_restat: Option<u64>,
    write_fail: bool,
    fchmod_fail: bool,
    file_sync_fail: bool,
    rename_fail: bool,
    rename_noreplace_unavailable: bool,
    dir_sync_fail: bool,
    /// Number of opening attempts that report EEXIST without touching the
    /// colliding inode. Models a hostile pre-created temporary name.
    temp_collisions_left: u8,
}

#[cfg(test)]
thread_local! {
    static FAULTS: RefCell<Faults> = const {
        RefCell::new(Faults {
            stat_errno: None,
            read_errno: None,
            read_fail_after: None,
            read_append_before_restat: None,
            write_fail: false,
            fchmod_fail: false,
            file_sync_fail: false,
            rename_fail: false,
            rename_noreplace_unavailable: false,
            dir_sync_fail: false,
            temp_collisions_left: 0,
        })
    };
}

#[cfg(test)]
fn with_faults<R>(f: impl FnOnce(&mut Faults) -> R) -> R {
    FAULTS.with(|slot| f(&mut slot.borrow_mut()))
}

/// Test-only view of the writer fault seams, used by callers that need to
/// exercise their rollback path through the real `atomic_write` implementation.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TestWriteFault {
    TempCreate,
    TempWrite,
    TempPermissions,
    TempSync,
    Rename,
}

/// Install a deterministic read fault for the current test thread. The next
/// bounded read consumes it: `errno` fails before any byte is returned, while
/// `fail_after` returns that many bytes and then fails. `None` clears both.
#[cfg(test)]
pub(crate) fn set_test_read_fault(errno: Option<i32>, fail_after: Option<u64>) {
    with_faults(|f| {
        f.read_errno = errno;
        f.read_fail_after = fail_after;
    });
}

/// Test-only model of a writer racing a bounded read: append this many bytes
/// after the read finishes but before the verifying re-stat.
#[cfg(test)]
pub(crate) fn set_test_read_growth(bytes: Option<u64>) {
    with_faults(|f| f.read_append_before_restat = bytes);
}

/// Install exactly one writer fault for the current test thread, or clear all
/// faults with `None`. The next `atomic_write()` consumes and reports it.
#[cfg(test)]
pub(crate) fn set_test_write_fault(fault: Option<TestWriteFault>) {
    with_faults(|f| {
        *f = Faults::default();
        match fault {
            Some(TestWriteFault::TempCreate) => {
                f.temp_collisions_left = MAX_TEMP_ATTEMPTS;
            }
            Some(TestWriteFault::TempWrite) => f.write_fail = true,
            Some(TestWriteFault::TempPermissions) => f.fchmod_fail = true,
            Some(TestWriteFault::TempSync) => f.file_sync_fail = true,
            Some(TestWriteFault::Rename) => f.rename_fail = true,
            None => {}
        }
    });
}

/// Policy applied to a file WARDEN trusts. Defaults are the strictest policy
/// compatible with a root-owned daemon reading root-owned installation files
/// and test fixtures owned by the invoking user.
#[derive(Debug, Clone, Copy)]
pub struct TrustPolicy {
    pub label: &'static str,
    /// Require the opened inode's uid to equal the agent's effective uid.
    pub require_owned_by_agent: bool,
    /// Reject group/world-writable files and directories.
    pub forbid_group_world_write: bool,
    /// W8-M76: Allow root-owned (`uid == 0`) config/audit files and directories
    /// when non-writable by group/world and matching the agent's primary group
    /// (`0750/0640 root:warden` under `User=warden`).
    pub allow_root_owned: bool,
    /// Allow a root-owned *file* whose group is not the agent's primary group,
    /// provided it is not group/world-writable. Only root can replace such a
    /// file, and its parent directory has already been checked. Used for TLS
    /// PEMs, which are commonly installed `root:root 0644` under `/etc/ssl` or
    /// `/opt/.../tls` while the daemon runs as `User=warden`; without this the
    /// descriptor-relative open would refuse a public CA certificate the
    /// previous path-based check accepted.
    pub allow_root_owned_any_group: bool,
    /// Refuse an inode with more than one hardlink. Kept for every policy that
    /// writes or re-publishes the inode it just vetted (a second name could be
    /// the vector for a swap). The TLS PEM reader only ever *reads*, and its
    /// previous shape never refused hardlinks, so `TrustPolicy::tls()` turns this
    /// off rather than turning a legitimate `ln`'d CA bundle into a fatal
    /// startup error.
    pub forbid_hardlinks: bool,
    /// Repair a loose mode through the descriptor instead of refusing it.
    /// Used only for the spool, whose historical behavior tightened inherited
    /// files; policy files never get this escape hatch.
    pub repair_mode: Option<u32>,
}

impl TrustPolicy {
    pub const fn config() -> Self {
        Self {
            label: "configuration",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: true,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            repair_mode: None,
        }
    }

    /// TLS PEMs (certificates and private keys). Keeps the descriptor-relative
    /// open and its ancestor checks, but accepts a root-owned file in any group
    /// as long as it is not group/world-writable — the acceptance the previous
    /// full-path check gave. Private keys are additionally required to be
    /// `0600`/`0400` by `tls::read_validated_pem_file`. The reader never writes
    /// or re-publishes the inode, and its previous shape never refused a
    /// hardlinked PEM, so `forbid_hardlinks` is off here.
    pub const fn tls() -> Self {
        Self {
            label: "TLS PEM",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: true,
            allow_root_owned_any_group: true,
            forbid_hardlinks: false,
            repair_mode: None,
        }
    }

    #[cfg(test)]
    pub const fn evidence() -> Self {
        Self {
            label: "evidence",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: false,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            repair_mode: None,
        }
    }

    pub const fn spool() -> Self {
        Self {
            label: "spool",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: false,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            repair_mode: Some(0o600),
        }
    }

    pub const fn quarantine() -> Self {
        Self {
            label: "quarantine",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: false,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            // Historical builds chmodded the dead-letter file by path. Keep
            // that tightening behavior, but do it through the opened descriptor
            // so there is no path-based chmod/replace window.
            repair_mode: Some(0o600),
        }
    }

    /// Descriptor-aware open for an AUDIT path. The validator must see the
    /// same inode the daemon would load, but it must REPORT a loose mode as a
    /// diagnostic rather than refuse to read the file. Symlinks, wrong owners
    /// and non-regular files are still rejected there: a validator that can be
    /// pointed at a different inode is worse than no validator.
    pub const fn audit() -> Self {
        Self {
            label: "configuration audit",
            require_owned_by_agent: true,
            forbid_group_world_write: false,
            allow_root_owned: true,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            repair_mode: None,
        }
    }
}

/// W8-M76: Check whether `(uid, gid, mode)` satisfies the ownership policy.
/// Accepts `uid == geteuid()` always; when `policy.allow_root_owned` is set,
/// also accepts `uid == 0` if non-group/world-writable (when enforced) and
/// either `gid == getegid()` (e.g. `0750/0640 root:warden`) or, for a parent
/// directory, a root-owned world-traversable system directory like `/etc`.
/// `allow_root_owned_any_group` additionally accepts root-owned *files* in any
/// group (TLS PEMs installed `root:root 0644`).
pub fn is_trusted_owner_for_policy(
    uid: u32,
    gid: u32,
    mode: u32,
    is_dir: bool,
    policy: TrustPolicy,
) -> bool {
    if !policy.require_owned_by_agent {
        return true;
    }
    let euid = unsafe { libc::geteuid() };
    if uid == euid {
        return true;
    }
    if policy.allow_root_owned && uid == 0 {
        if policy.forbid_group_world_write && (mode & 0o022) != 0 {
            return false;
        }
        let egid = unsafe { libc::getegid() };
        if gid == egid {
            return true;
        }
        if is_dir && (mode & 0o005) == 0o005 {
            return true;
        }
        // TLS PEMs: a root-owned file in any group is safe to trust when it is
        // not group/world-writable — only root can replace it — and every
        // ancestor has already passed its own check.
        if policy.allow_root_owned_any_group && !is_dir {
            return true;
        }
    }
    false
}

#[allow(dead_code)]
fn parent_and_name(path: &Path) -> Result<(File, CString)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = File::open(parent).with_context(|| {
        format!(
            "opening directory {} for {}",
            parent.display(),
            path.display()
        )
    })?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no final component", path.display()))?;
    let name = CString::new(name.as_bytes())
        .map_err(|_| anyhow!("{} contains an embedded NUL", path.display()))?;
    Ok((dir, name))
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn secure_parent_path(path: &Path) -> Result<PathBuf> {
    let raw_parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if raw_parent.is_absolute() {
        return Ok(raw_parent.to_path_buf());
    }
    Ok(std::env::current_dir()
        .context("resolving the working directory for a trusted path")?
        .join(raw_parent))
}

/// Open an EXISTING parent component by component with `O_NOFOLLOW`. Used for
/// operator-supplied policy paths: unlike `parent_and_name`, a symlink in any
/// ancestor is refused instead of redirecting the load to another inode.
pub fn open_secure_parent(path: &Path, policy: TrustPolicy) -> Result<File> {
    let parent = secure_parent_path(path)?;
    open_secure_directory(&parent, policy).map_err(|err| {
        let msg = format!("{err:#}");
        if msg.contains("target state is UNKNOWN") {
            err.context(format!(
                "opening trusted directory {} (target state is UNKNOWN; unreadable target is NOT absent)",
                parent.display()
            ))
        } else {
            err.context(format!("opening trusted directory {}", parent.display()))
        }
    })
}

/// Create a private parent if needed, then open it component by component with
/// `O_NOFOLLOW`. Creation is path-based by necessity; every subsequent use of
/// the directory is descriptor-relative, so a symlink swapped into the path
/// between the two cannot redirect the open.
pub fn ensure_secure_parent_dir(path: &Path, policy: TrustPolicy) -> Result<File> {
    let parent = secure_parent_path(path)?;
    if !parent.is_absolute() {
        bail!(
            "secure parent directory {} must be an absolute path",
            parent.display()
        );
    }
    // W8-L28: Create and traverse every directory component via `mkdirat` +
    // `openat(..., O_NOFOLLOW | O_DIRECTORY)` so no intermediate symlink can
    // redirect directory creation, and verify ownership/mode at each ancestor.
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = unsafe { libc::open(c"/".as_ptr(), flags) };
    if root < 0 {
        return Err(last_error()).context("opening / for secure parent creation");
    }
    let mut current = unsafe { File::from_raw_fd(root) };
    for component in parent.components().skip(1) {
        let name = match component {
            Component::Normal(part) => part,
            _ => bail!(
                "secure directory {} contains a traversal or alias component",
                parent.display()
            ),
        };
        let cname = CString::new(name.as_bytes())
            .map_err(|_| anyhow!("secure directory component contains a NUL byte"))?;
        match stat_in_dir(current.as_raw_fd(), &cname) {
            Ok(Some(st)) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => bail!(
                "opening trusted directory {} at {:?}; a symlink component is refused",
                parent.display(),
                cname
            ),
            Ok(_) => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "stating trusted directory {} at {:?}; target state is UNKNOWN",
                        parent.display(),
                        cname
                    )
                });
            }
        }
        let mut next = unsafe { libc::openat(current.as_raw_fd(), cname.as_ptr(), flags, 0) };
        if next < 0 {
            let err = last_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let rc = unsafe { libc::mkdirat(current.as_raw_fd(), cname.as_ptr(), 0o700) };
                if rc < 0 {
                    let merr = last_error();
                    if merr.raw_os_error() != Some(libc::EEXIST) {
                        return Err(merr).with_context(|| {
                            format!(
                                "creating private directory {} at {:?}",
                                parent.display(),
                                cname
                            )
                        });
                    }
                }
                next = unsafe { libc::openat(current.as_raw_fd(), cname.as_ptr(), flags, 0) };
                if next < 0 {
                    return Err(last_error()).with_context(|| {
                        format!(
                            "opening newly created directory {} at {:?}",
                            parent.display(),
                            cname
                        )
                    });
                }
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "opening trusted directory {} at {:?}",
                        parent.display(),
                        cname
                    )
                });
            }
        }
        current = unsafe { File::from_raw_fd(next) };
        verify_intermediate_ancestor(&current, &parent, policy)?;
    }
    verify_directory(&current, &parent, policy)?;
    Ok(current)
}

/// W8-L28: Verify ownership and non-writable permissions on intermediate
/// directory ancestors walked by `open_secure_directory` / `ensure_secure_parent_dir`.
/// Root-owned sticky directories (e.g. `/tmp`, `/var/tmp` with mode `0o1777`) are
/// permitted as traversal ancestors because the sticky bit prevents unprivileged
/// replacement of subdirectories owned by another UID.
fn verify_intermediate_ancestor(dir: &File, path: &Path, policy: TrustPolicy) -> Result<()> {
    let meta = dir
        .metadata()
        .with_context(|| format!("stat intermediate ancestor of {}", path.display()))?;
    if !meta.is_dir() {
        bail!(
            "{}: intermediate ancestor is not a directory",
            path.display()
        );
    }
    let is_sticky_root_dir = meta.uid() == 0 && (meta.mode() & 0o1000) != 0;
    if is_sticky_root_dir {
        return Ok(());
    }
    if meta.mode() & 0o002 != 0 {
        bail!(
            "{}: intermediate ancestor directory mode {:04o} is world writable",
            path.display(),
            meta.mode() & 0o7777
        );
    }
    if policy.forbid_group_world_write && meta.mode() & 0o020 != 0 {
        bail!(
            "{}: intermediate ancestor directory mode {:04o} is group writable",
            path.display(),
            meta.mode() & 0o7777
        );
    }
    if !is_trusted_owner_for_policy(meta.uid(), meta.gid(), meta.mode(), true, policy) {
        bail!(
            "{}: intermediate ancestor uid {} (gid {}) does not match trusted ownership",
            path.display(),
            meta.uid(),
            meta.gid()
        );
    }
    Ok(())
}

/// `openat2()` where available, with a directory-FD `openat()` fallback.
///
/// Only `RESOLVE_NO_MAGICLINKS` is requested. A kernel that does not implement
/// `openat2()` (or rejects this structure) gets the equivalent descriptor-relative
/// open; `ELOOP` from `O_NOFOLLOW` is never swallowed by the fallback.
fn openat_trusted(dirfd: RawFd, name: &CString, flags: i32, mode: libc::mode_t) -> Result<File> {
    unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = (flags as u64) | (libc::O_CLOEXEC as u64);
        how.mode = mode as u64;
        // M-06: Enforce RESOLVE_BENEATH alongside RESOLVE_NO_MAGICLINKS so
        // single-component opens can never escape the pinned directory fd, and
        // never silently downgrade on EPERM (which may be a security denial).
        how.resolve = libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_BENEATH;
        let fd = libc::syscall(
            libc::SYS_openat2,
            dirfd,
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        );
        if fd >= 0 {
            return Ok(File::from_raw_fd(fd as i32));
        }
        let err = last_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => {
                let fd = libc::openat(dirfd, name.as_ptr(), flags | libc::O_CLOEXEC, mode);
                if fd < 0 {
                    Err(last_error())
                        .with_context(|| "openat fallback after openat2 was unavailable")
                } else {
                    Ok(File::from_raw_fd(fd))
                }
            }
            _ => Err(err).with_context(|| "openat2 rejected the trusted open"),
        }
    }
}

fn verify_directory(dir: &File, path: &Path, policy: TrustPolicy) -> Result<()> {
    let meta = dir
        .metadata()
        .with_context(|| format!("stat directory of {}", path.display()))?;
    if !meta.is_dir() {
        bail!("{}: parent is not a directory", path.display());
    }
    // World-writable parents are never acceptable. Group-writable parents are
    // accepted only when owned by the agent (checked below) because common
    // developer/CI layouts use umask 0002; the final-component O_NOFOLLOW and
    // held directory descriptor still prevent symlink substitution. Deployment
    // guidance remains 0750/0755 for WARDEN's own directories.
    // WRD-24: Reject world-writable (0o002) parents unconditionally, and reject
    // group-writable (0o020) parents when forbid_group_world_write is enforced.
    if meta.mode() & 0o002 != 0 {
        bail!(
            "{}: parent directory mode {:04o} is world writable; {} will not read a policy \
             file from a directory another actor can replace",
            path.display(),
            meta.mode() & 0o7777,
            policy.label
        );
    }
    if policy.forbid_group_world_write && meta.mode() & 0o020 != 0 {
        bail!(
            "{}: parent directory mode {:04o} is group writable; {} will not read a policy \
             file from a directory another actor can replace",
            path.display(),
            meta.mode() & 0o7777,
            policy.label
        );
    }
    if !is_trusted_owner_for_policy(meta.uid(), meta.gid(), meta.mode(), true, policy) {
        bail!(
            "{}: parent directory uid {} (gid {}) does not match trusted ownership for agent uid {} (gid {})",
            path.display(),
            meta.uid(),
            meta.gid(),
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() }
        );
    }
    Ok(())
}

fn verify_opened(file: &File, meta: &Metadata, path: &Path, policy: TrustPolicy) -> Result<()> {
    if !meta.file_type().is_file() {
        bail!("{}: {} is not a regular file", path.display(), policy.label);
    }
    if policy.require_owned_by_agent {
        if !is_trusted_owner_for_policy(meta.uid(), meta.gid(), meta.mode(), false, policy) {
            bail!(
                "{}: {} uid {} (gid {}) does not match trusted ownership for agent uid {} (gid {})",
                path.display(),
                policy.label,
                meta.uid(),
                meta.gid(),
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() }
            );
        }
        // A hardlink to an agent-owned file is a second name the agent (or anyone
        // who can write the link's directory) can use to mutate the inode we just
        // vetted, so it is refused. A ROOT-owned file is different: on a stock
        // kernel only root (or CAP_FOWNER) can create a hardlink to it
        // (`fs.protected_hardlinks=1`), so an extra name does not widen who can
        // replace the contents. The TLS policy accepts root-owned PEMs installed in
        // any group, and `ln`-ing a CA bundle into a key directory is ordinary
        // operator practice; refusing it there would turn a legitimate install
        // into a fatal startup error for no gain. `forbid_hardlinks` is off for
        // that reader, so the refusal is scoped to the policies that write,
        // rename, or consume the inode as a mutable artifact.
        if policy.forbid_hardlinks && meta.nlink() > 1 {
            bail!(
                "{}: {} has {} hardlinks (refusing hardlinked agent-owned file)",
                path.display(),
                policy.label,
                meta.nlink()
            );
        }
    }
    if let Some(target) = policy.repair_mode {
        if (meta.mode() & 0o777) & !target != 0 {
            log::warn!(
                "{}: {} was mode {:04o}; tightening through the descriptor to {:04o}",
                path.display(),
                policy.label,
                meta.mode() & 0o7777,
                target
            );
            if unsafe { libc::fchmod(file.as_raw_fd(), target as libc::mode_t) } != 0 {
                return Err(last_error()).context("repairing loose file mode");
            }
        }
    } else if policy.forbid_group_world_write && meta.mode() & 0o022 != 0 {
        bail!(
            "{}: {} mode {:04o} is group/world writable; refusing to trust it",
            path.display(),
            policy.label,
            meta.mode() & 0o7777
        );
    }
    Ok(())
}

/// Open a WARDEN-owned file for reading without re-resolving its final name
/// after the security decision has been made.
pub fn open_trusted_read(path: &Path, policy: TrustPolicy) -> Result<File> {
    // WRD-24: Walk every ancestor directory component with O_NOFOLLOW via
    // open_secure_parent so symlinked parent directories cannot redirect reads.
    let dir = open_secure_parent(path, policy)?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no final component", path.display()))?;
    let name = CString::new(name.as_bytes())
        .map_err(|_| anyhow!("{} contains an embedded NUL", path.display()))?;
    verify_directory(&dir, path, policy)?;
    // Pre-check with AT_SYMLINK_NOFOLLOW so a FIFO or device cannot block the
    // open itself; the opened inode is still re-validated below (TOCTOU is
    // bounded by the held directory descriptor and O_NOFOLLOW).
    if let Some(st) = stat_in_dir(dir.as_raw_fd(), &name).with_context(|| {
        format!(
            "statting {} before trusted read (target state is UNKNOWN)",
            path.display()
        )
    })? {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            bail!(
                "{}: refusing to read through a final-component symlink",
                path.display()
            );
        }
        if kind != libc::S_IFREG {
            bail!("{}: {} is not a regular file", path.display(), policy.label);
        }
    }
    // `None` is confirmed absence; the descriptor-aware open reports ENOENT.
    let file = openat_trusted(
        dir.as_raw_fd(),
        &name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )
    .with_context(|| {
        format!(
            "opening {} without following its final link",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating opened {}", path.display()))?;
    verify_opened(&file, &meta, path, policy)?;
    Ok(file)
}

/// Open a WARDEN-owned directory one component at a time with `O_NOFOLLOW` on
/// every link. Unlike `parent_and_name`, this refuses intermediate symlinks as
/// well as a symlinked final component. It is used for directories whose names
/// are fixed evidence paths, not for arbitrary operator-supplied config trees.
pub fn open_secure_directory(path: &Path, policy: TrustPolicy) -> Result<File> {
    if !path.is_absolute() {
        bail!(
            "secure directory {} must be an absolute path",
            path.display()
        );
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = unsafe { libc::open(c"/".as_ptr(), flags) };
    if root < 0 {
        return Err(last_error()).context("opening / for a trusted directory walk");
    }
    let mut current = unsafe { File::from_raw_fd(root) };
    for component in path.components().skip(1) {
        let name = match component {
            Component::Normal(part) => part,
            _ => bail!(
                "secure directory {} contains a traversal or alias component",
                path.display()
            ),
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| anyhow!("secure directory component contains a NUL byte"))?;
        // Name symlinks explicitly before the open. O_NOFOLLOW still refuses a
        // link swapped in after this check, but O_DIRECTORY can report ENOTDIR
        // instead of ELOOP, which would otherwise look like an unknown path.
        match stat_in_dir(current.as_raw_fd(), &name) {
            Ok(Some(st)) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => bail!(
                "opening trusted directory {} at {:?}; a symlink component is refused",
                path.display(),
                name
            ),
            Ok(_) => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "stating trusted directory {} at {:?}; target state is UNKNOWN",
                        path.display(),
                        name
                    )
                })
            }
        }
        let next = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags, 0) };
        if next < 0 {
            let err = last_error();
            let detail = match err.raw_os_error() {
                Some(libc::ELOOP) => "a symlink component is refused",
                Some(libc::ENOENT) => "a missing component is refused",
                Some(code) if code == libc::EACCES || code == libc::EPERM => {
                    "permission to open a trusted directory component was refused"
                }
                Some(libc::ENOTDIR) => "a non-directory component is refused",
                _ => "trusted directory component could not be opened",
            };
            return Err(err).with_context(|| {
                format!(
                    "opening trusted directory {} at {:?}; {detail}",
                    path.display(),
                    name
                )
            });
        }
        current = unsafe { File::from_raw_fd(next) };
        verify_intermediate_ancestor(&current, path, policy)?;
    }
    verify_directory(&current, path, policy)?;
    Ok(current)
}

fn final_component(path: &Path) -> Result<CString> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no final component", path.display()))?;
    CString::new(name.as_bytes())
        .map_err(|_| anyhow!("{} contains an embedded NUL", path.display()))
}

/// Read through an already-trusted directory descriptor. Used for operator
/// replay: the dead-letter path is opened once, checked, and never re-resolved
/// by path before the archive rename.
pub fn open_trusted_read_in(dir: &File, path: &Path, policy: TrustPolicy) -> Result<File> {
    let name = final_component(path)?;
    verify_directory(dir, path, policy)?;
    if let Some(st) = stat_in_dir(dir.as_raw_fd(), &name).with_context(|| {
        format!(
            "statting {} before trusted replay read (target state is UNKNOWN)",
            path.display()
        )
    })? {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            bail!(
                "{}: refusing to read through a final-component symlink",
                path.display()
            );
        }
        if kind != libc::S_IFREG {
            bail!("{}: replay source is not a regular file", path.display());
        }
    }
    let file = openat_trusted(
        dir.as_raw_fd(),
        &name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )
    .with_context(|| {
        format!(
            "opening {} without following its final link",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating opened {}", path.display()))?;
    verify_opened(&file, &meta, path, policy)?;
    Ok(file)
}

/// Append through an already-trusted directory descriptor. The directory is
/// never re-resolved by path, which closes the parent-directory symlink and
/// replacement window between validation and the final open.
pub fn open_trusted_append_in(dir: &File, path: &Path, policy: TrustPolicy) -> Result<File> {
    let name = final_component(path)?;
    verify_directory(dir, path, policy)?;
    if let Some(st) = stat_in_dir(dir.as_raw_fd(), &name)? {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            bail!(
                "{}: refusing to append through a final-component symlink",
                path.display()
            );
        }
        if kind != libc::S_IFREG {
            bail!("{}: append target is not a regular file", path.display());
        }
    }
    let mode = policy.repair_mode.unwrap_or(0o600);
    let file = openat_trusted(
        dir.as_raw_fd(),
        &name,
        libc::O_RDWR | libc::O_APPEND | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        mode as libc::mode_t,
    )
    .with_context(|| {
        format!(
            "opening {} without following its final link",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating opened {}", path.display()))?;
    verify_opened(&file, &meta, path, policy)?;
    Ok(file)
}

/// Rename `from` to `to` inside one trusted directory without overwriting an
/// existing archive. `renameat2(RENAME_NOREPLACE)` is used when the kernel
/// provides it; the fallback checks with `AT_SYMLINK_NOFOLLOW` and is documented
/// as narrower than the atomic guarantee.
pub fn rename_no_replace_in_dir(dir: &File, from: &str, to: &str) -> Result<()> {
    for (label, seg) in [("rename source", from), ("rename target", to)] {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') {
            bail!("{label} {seg:?} must be a single path component");
        }
    }
    let from_name =
        CString::new(from.as_bytes()).map_err(|_| anyhow!("rename source contains a NUL byte"))?;
    let to_name =
        CString::new(to.as_bytes()).map_err(|_| anyhow!("rename target contains a NUL byte"))?;
    let dirfd = dir.as_raw_fd();

    #[cfg(test)]
    let unavailable = with_faults(|f| f.rename_noreplace_unavailable);
    #[cfg(not(test))]
    let unavailable = false;

    let rc = if unavailable {
        -1
    } else {
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dirfd,
                from_name.as_ptr(),
                dirfd,
                to_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            ) as libc::c_int
        }
    };
    if rc == 0 {
        return Ok(());
    }
    let err = last_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => {}
        _ => {
            return Err(err)
                .with_context(|| format!("renaming {from} to {to} without replacement"));
        }
    }
    // Fallback: confirmed absence followed by renameat. This is not atomic, but
    // it still refuses a symlink or any other existing inode as the destination.
    if stat_in_dir(dirfd, &to_name)?.is_some() {
        bail!("archive collision: {to} already exists; refusing to overwrite it");
    }
    let rc = unsafe { libc::renameat(dirfd, from_name.as_ptr(), dirfd, to_name.as_ptr()) };
    if rc != 0 {
        return Err(last_error()).with_context(|| format!("renaming {from} to {to}"));
    }
    Ok(())
}

/// Sync a trusted directory after a namespace change. A failed sync is returned
/// to the caller, which must describe the publication as durability-unconfirmed
/// rather than silently retrying it.
/// V9-L06: Atomically rename `from` to `to` within one already-validated parent
/// directory fd (`renameat`), eliminating path-rebind TOCTOU during log rotation.
pub fn rename_in_dir(dir: &File, from: &str, to: &str) -> Result<()> {
    for (label, seg) in [("rename source", from), ("rename target", to)] {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') {
            bail!("{label} {seg:?} must be a single path component");
        }
    }
    let from_name =
        CString::new(from.as_bytes()).map_err(|_| anyhow!("rename source contains a NUL byte"))?;
    let to_name =
        CString::new(to.as_bytes()).map_err(|_| anyhow!("rename target contains a NUL byte"))?;
    let dirfd = dir.as_raw_fd();
    // SAFETY: `dirfd` is a live directory fd owned by `dir`; `from_name` and `to_name`
    // are NUL-terminated single-component filenames.
    let rc = unsafe { libc::renameat(dirfd, from_name.as_ptr(), dirfd, to_name.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_error()).with_context(|| format!("renaming {from} to {to} in trusted directory"))
    }
}

pub fn sync_directory(dir: &File) -> Result<()> {
    #[cfg(test)]
    let injected = with_faults(|f| f.dir_sync_fail);
    #[cfg(not(test))]
    let injected = false;
    if injected || unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
        return Err(last_error()).context("syncing trusted parent directory");
    }
    Ok(())
}

/// Read a WARDEN-owned UTF-8 file through the trusted descriptor and also
/// return the metadata of the *opened* inode. Callers that need to report a
/// mode (the validator) must not re-stat the path after the read: that would
/// reintroduce the swap this module exists to prevent.
const MAX_TRUSTED_TEXT_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded_utf8_file(file: File, path: &Path) -> Result<String> {
    let mut text = String::new();
    let n = std::io::Read::take(file, MAX_TRUSTED_TEXT_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    if n as u64 > MAX_TRUSTED_TEXT_BYTES {
        bail!(
            "{}: exceeds {MAX_TRUSTED_TEXT_BYTES}-byte trusted text read cap",
            path.display()
        );
    }
    Ok(text)
}

pub fn read_trusted_text_with_metadata(
    path: &Path,
    policy: TrustPolicy,
) -> Result<(String, Metadata)> {
    let file = open_trusted_read(path, policy)?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating opened {}", path.display()))?;
    let text = read_bounded_utf8_file(file, path)?;
    Ok((text, meta))
}

/// Read a WARDEN-owned UTF-8 file through an already-trusted directory fd.
pub fn read_trusted_text_in(dir: &File, path: &Path, policy: TrustPolicy) -> Result<String> {
    let file = open_trusted_read_in(dir, path, policy)?;
    read_bounded_utf8_file(file, path)
}

/// Read a WARDEN-owned UTF-8 file through the trusted descriptor. Kept for the
/// unit tests that exercise the path-based primitive directly; production
/// loads now hold a validated parent descriptor across the whole read.
#[cfg(test)]
pub fn read_trusted_text(path: &Path, policy: TrustPolicy) -> Result<String> {
    read_trusted_text_with_metadata(path, policy).map(|(text, _)| text)
}

/// Read at most `max_bytes` through an already-validated directory descriptor.
///
/// This is the only replay/deduplication read primitive. It enforces the limit
/// in three places because a file can change between any two of them:
///
/// 1. the opened inode's metadata is rejected when it is already over the cap;
/// 2. the reader itself refuses to consume more than `max_bytes + 1` bytes, so
///    a file that grows after the metadata check cannot allocate without bound;
/// 3. the inode is stated again after the read, so a growth or truncation
///    observed during the read is an error rather than a partial success.
///
/// A short read is never treated as a shorter file. Every failure preserves the
/// source inode; the caller decides whether to retry or report.
pub fn read_bounded_in(
    dir: &File,
    path: &Path,
    policy: TrustPolicy,
    max_bytes: u64,
) -> Result<(Vec<u8>, Metadata)> {
    let mut file = open_trusted_read_in(dir, path, policy)?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating opened {}", path.display()))?;
    if meta.len() > max_bytes {
        bail!(
            "{}: {}-byte file exceeds the {} byte limit",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let limit = max_bytes.saturating_add(1);
    let capacity = usize::try_from(meta.len().min(limit)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);

    #[cfg(test)]
    let (injected_errno, injected_after) =
        with_faults(|f| (f.read_errno.take(), f.read_fail_after.take()));
    #[cfg(not(test))]
    let (injected_errno, injected_after): (Option<i32>, Option<u64>) = (None, None);

    if let Some(errno) = injected_errno {
        return Err(io::Error::from_raw_os_error(errno))
            .with_context(|| format!("reading {}", path.display()));
    }

    let mut remaining_fault = injected_after;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let room = limit.saturating_sub(bytes.len() as u64);
        if room == 0 {
            break;
        }
        let want = usize::try_from(room).unwrap_or(buf.len()).min(buf.len());
        if remaining_fault == Some(0) {
            return Err(io::Error::from_raw_os_error(libc::EIO))
                .with_context(|| format!("reading {}", path.display()));
        }
        let read = match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", path.display()));
            }
        };
        if let Some(left) = remaining_fault.as_mut() {
            let n = read as u64;
            if n >= *left {
                bytes.extend_from_slice(&buf[..usize::try_from(*left).unwrap_or(0)]);
                return Err(io::Error::from_raw_os_error(libc::EIO))
                    .with_context(|| format!("reading {}", path.display()));
            }
            *left -= n;
        }
        bytes.extend_from_slice(&buf[..read]);
    }

    if bytes.len() as u64 > max_bytes {
        bail!(
            "{}: file grew past the {} byte limit while it was being read",
            path.display(),
            max_bytes
        );
    }

    #[cfg(test)]
    if let Some(extra) = with_faults(|f| f.read_append_before_restat.take()) {
        let name = final_component(path)?;
        let mut writer = openat_trusted(
            dir.as_raw_fd(),
            &name,
            libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW,
            0,
        )?;
        let zeros = vec![0u8; usize::try_from(extra).unwrap_or(0)];
        writer.write_all(&zeros)?;
        writer.sync_data()?;
    }

    let after = file
        .metadata()
        .with_context(|| format!("restating opened {}", path.display()))?;
    if after.len() > max_bytes {
        bail!(
            "{}: {}-byte file exceeds the {} byte limit after reading",
            path.display(),
            after.len(),
            max_bytes
        );
    }
    if after.len() != bytes.len() as u64 {
        bail!(
            "{}: file changed while it was being read ({} bytes stated, {} read)",
            path.display(),
            after.len(),
            bytes.len()
        );
    }
    Ok((bytes, meta))
}

/// [`read_bounded_in`] for a UTF-8 file. Invalid UTF-8 is an error, never a
/// lossy replacement: a quarantine record whose bytes were substituted is not
/// the record that was written.
pub fn read_bounded_text_in(
    dir: &File,
    path: &Path,
    policy: TrustPolicy,
    max_bytes: u64,
) -> Result<(String, Metadata)> {
    let (bytes, meta) = read_bounded_in(dir, path, policy, max_bytes)?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("{}: file is not valid UTF-8", path.display()))?;
    Ok((text, meta))
}

/// Confirmed absence is `Ok(None)`; every other answer is either a measured
/// inode or the exact syscall error. In particular `EACCES`, `ENOTDIR`, `EIO`
/// and `EBADF` are NEVER collapsed into "the file does not exist".
fn stat_in_dir(dirfd: RawFd, name: &CString) -> io::Result<Option<libc::stat>> {
    #[cfg(test)]
    if let Some(errno) = with_faults(|f| f.stat_errno) {
        return Err(io::Error::from_raw_os_error(errno));
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dirfd,
            name.as_ptr(),
            &mut stat as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(stat));
    }
    let err = last_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(err)
    }
}

fn check_replacement_target(
    dirfd: RawFd,
    name: &CString,
    path: &Path,
    policy: TrustPolicy,
    new_mode: u32,
) -> Result<()> {
    let st = match stat_in_dir(dirfd, name).with_context(|| {
        format!(
            "statting replacement target {} (an unreadable target is NOT absent)",
            path.display()
        )
    })? {
        Some(st) => st,
        None => return Ok(()), // confirmed ENOENT: this is a creation
    };
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFLNK {
        bail!("{}: refusing to replace a symlink", path.display());
    }
    if kind != libc::S_IFREG {
        bail!(
            "{}: replacement target is not a regular file",
            path.display()
        );
    }
    if !is_trusted_owner_for_policy(st.st_uid, st.st_gid, st.st_mode, false, policy) {
        bail!(
            "{}: replacement target uid {} (gid {}) does not match trusted ownership for agent uid {} (gid {})",
            path.display(),
            st.st_uid,
            st.st_gid,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() }
        );
    }
    if policy.forbid_group_world_write && st.st_mode & 0o022 != 0 {
        // Replacing a loose file is allowed ONLY when the published file will
        // be strict. That lets migration/rollback tighten a legacy 0664 config
        // without ever republishing the unsafe mode.
        if new_mode & 0o022 != 0 {
            bail!(
                "{}: would republish a group/world-writable mode {:04o}",
                path.display(),
                new_mode
            );
        }
        log::warn!(
            "{}: replacing group/world-writable mode {:04o} with {:04o}",
            path.display(),
            st.st_mode & 0o7777,
            new_mode & 0o7777
        );
    }
    Ok(())
}

/// Bounded retries when an attacker (or another WARDEN process) pre-creates the
/// chosen temporary name. A collision is never cleaned up: it is somebody
/// else's inode.
const MAX_TEMP_ATTEMPTS: u8 = 4;

/// Atomically publish `bytes` at `path` through an exclusive temporary inode.
///
/// Ordering: verify the parent; verify the destination state; create an
/// exclusive temp; write bytes; apply metadata through the OPEN descriptor;
/// sync the file; rename; sync the parent. Metadata is part of the durable
/// result, so it is applied before the final file sync — never after it.
///
/// The returned [`WriteOutcome`] distinguishes "not published" (`Err`) from a
/// rename that landed but whose namespace update was not confirmed durable.
/// Callers must not treat the latter as a failed write and replay it.
pub fn atomic_write(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    policy: TrustPolicy,
) -> Result<WriteOutcome> {
    atomic_write_slices(path, std::iter::once(bytes), mode, policy)
}

/// RASA-047: Streaming equivalent of [`atomic_write`] that writes an iterator of
/// slices straight into the exclusive temp descriptor without allocating one
/// monolithic contiguous buffer in RAM.
pub fn atomic_write_slices<'a, I>(
    path: &Path,
    slices: I,
    mode: u32,
    policy: TrustPolicy,
) -> Result<WriteOutcome>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    atomic_write_slices_inner(path, slices, mode, policy, true)
}

/// Non-fsyncing equivalent of [`atomic_write`] for high-frequency state files
/// (such as the audit chain tip head) that intentionally trade power-loss
/// durability for bounded event-loop latency while still enforcing strict parent
/// trust, `O_NOFOLLOW`, `0600` clamping, and atomic `renameat`.
pub fn atomic_write_nosync(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    policy: TrustPolicy,
) -> Result<WriteOutcome> {
    atomic_write_slices_inner(path, std::iter::once(bytes), mode, policy, false)
}

fn atomic_write_slices_inner<'a, I>(
    path: &Path,
    slices: I,
    mode: u32,
    policy: TrustPolicy,
    sync_disk: bool,
) -> Result<WriteOutcome>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    if policy.forbid_group_world_write && mode & 0o022 != 0 {
        bail!(
            "{}: refusing to create a group/world-writable file",
            path.display()
        );
    }
    // W8-M78: Never publish world-readable/executable config or state files.
    // Clamp `other` bits (0o007) so persisted files are at most 0640 / 0600.
    let mode = if policy.forbid_group_world_write && mode & 0o007 != 0 {
        let clamped = mode & !0o007;
        log::warn!(
            "{}: clamping world-accessible mode {:04o} to {:04o} on atomic_write",
            path.display(),
            mode & 0o7777,
            clamped & 0o7777
        );
        clamped
    } else {
        mode
    };
    // WRD-24: Walk ancestor components with O_NOFOLLOW so parent symlinks are refused.
    let dir = open_secure_parent(path, policy)?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no final component", path.display()))?;
    let name = CString::new(name.as_bytes())
        .map_err(|_| anyhow!("{} contains an embedded NUL", path.display()))?;
    verify_directory(&dir, path, policy)?;
    // An unreadable target is an ERROR, not a confirmed creation path.
    check_replacement_target(dir.as_raw_fd(), &name, path, policy, mode)?;

    let mut temp_created = false;
    let mut published = false;
    let mut temp_name: Option<CString> = None;
    let result = (|| -> Result<WriteOutcome> {
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let tmp_os = format!(".warden-tmp-{}-{}-{seq}", std::process::id(), stamp);
            let tmp = CString::new(tmp_os.as_bytes())
                .map_err(|_| anyhow!("temporary name contains NUL"))?;
            #[cfg(test)]
            if with_faults(|f| {
                if f.temp_collisions_left > 0 {
                    f.temp_collisions_left -= 1;
                    true
                } else {
                    false
                }
            }) {
                continue;
            }
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    tmp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode as libc::mode_t,
                )
            };
            if fd < 0 {
                let err = last_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    // Another inode owns this name. Do NOT unlink it; choose a
                    // fresh exclusive name instead.
                    continue;
                }
                return Err(err)
                    .with_context(|| format!("creating temporary file for {}", path.display()));
            }
            temp_created = true;
            temp_name = Some(tmp.clone());
            let mut file = unsafe { File::from_raw_fd(fd) };

            #[cfg(test)]
            if with_faults(|f| {
                let hit = f.write_fail;
                f.write_fail = false;
                hit
            }) {
                return Err(io::Error::other("injected write failure"))
                    .with_context(|| format!("writing temporary file for {}", path.display()));
            }
            for chunk in slices {
                file.write_all(chunk)
                    .with_context(|| format!("writing temporary file for {}", path.display()))?;
            }

            // Metadata is part of what we promise to persist. Apply it through
            // the descriptor BEFORE the sync that is supposed to make it durable.
            #[cfg(test)]
            if with_faults(|f| {
                let hit = f.fchmod_fail;
                f.fchmod_fail = false;
                hit
            }) {
                return Err(io::Error::from_raw_os_error(libc::EIO))
                    .context("fchmod temporary file");
            }
            if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                return Err(last_error()).context("fchmod temporary file");
            }

            if sync_disk {
                #[cfg(test)]
                if with_faults(|f| {
                    let hit = f.file_sync_fail;
                    f.file_sync_fail = false;
                    hit
                }) {
                    return Err(io::Error::from_raw_os_error(libc::EIO))
                        .context("fsync temporary file");
                }
                file.sync_all()
                    .context("fsync temporary file (data + metadata)")?;
            }
            drop(file);

            #[cfg(test)]
            if with_faults(|f| {
                let hit = f.rename_fail;
                f.rename_fail = false;
                hit
            }) {
                return Err(io::Error::from_raw_os_error(libc::EIO))
                    .with_context(|| format!("renaming temporary file over {}", path.display()));
            }
            let rc = unsafe {
                libc::renameat(
                    dir.as_raw_fd(),
                    tmp.as_ptr(),
                    dir.as_raw_fd(),
                    name.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(last_error())
                    .with_context(|| format!("renaming temporary file over {}", path.display()));
            }
            // The temp inode was consumed by the rename. It is no longer ours
            // to clean up, even if the directory sync below fails.
            published = true;
            temp_created = false;
            temp_name = None;

            if !sync_disk {
                return Ok(WriteOutcome::PublishedUnconfirmed);
            }

            #[cfg(test)]
            let dir_sync_failed = with_faults(|f| {
                let hit = f.dir_sync_fail;
                f.dir_sync_fail = false;
                hit
            });
            #[cfg(not(test))]
            let dir_sync_failed = false;
            let rc = if dir_sync_failed {
                -1
            } else {
                unsafe { libc::fsync(dir.as_raw_fd()) }
            };
            if rc != 0 {
                let err = if dir_sync_failed {
                    io::Error::from_raw_os_error(libc::EIO)
                } else {
                    last_error()
                };
                log::error!(
                    "{}: rename published the new inode but the parent directory fsync failed \
                     ({err}); durability is UNCONFIRMED. The write is NOT being replayed.",
                    path.display()
                );
                return Ok(WriteOutcome::PublishedUnconfirmed);
            }
            return Ok(WriteOutcome::PublishedDurable);
        }
        Err(anyhow!(
            "{}: all {} temporary names were occupied; nothing was published",
            path.display(),
            MAX_TEMP_ATTEMPTS
        ))
    })();

    // Only remove a temp inode we actually created and did not rename away.
    if temp_created && !published {
        if let Some(tmp) = temp_name.as_ref() {
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0);
            }
        }
    }
    result
}

/// Atomically unlink `path` via its validated parent directory descriptor (`O_NOFOLLOW`
/// semantics relative to the pinned parent fd) and `fsync` the parent directory when removed.
pub fn remove_file_strict(path: &Path, policy: TrustPolicy) -> Result<()> {
    // R28-T3-09: Never create parent directories on a removal path, and verify
    // the target entry is a trusted regular file (not a symlink/FIFO/foreign file)
    // before unlinking.
    let dir = match open_secure_parent(path, policy) {
        Ok(d) => d,
        Err(e) => {
            if e.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
            }) {
                return Ok(());
            }
            return Err(e);
        }
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(anyhow!("{}: missing file name to remove", path.display()));
    };
    let c_name = CString::new(name)
        .map_err(|_| anyhow!("{}: file name contains interior NUL", path.display()))?;
    // R37-T1-07: Enforce strict parent-directory immutability preconditions
    // (non-group/world-writable, trusted owner) on the held parent dirfd so
    // `remove_file_strict` is never used in shared/group-writable directories.
    let mut pst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut pst) } != 0 {
        return Err(anyhow!(
            "fstat parent dir of {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (pst.st_mode & 0o022) != 0 {
        return Err(anyhow!(
            "{}: refusing remove_file_strict in group/world-writable parent directory (mode={:#o})",
            path.display(),
            pst.st_mode & 0o7777
        ));
    }
    if !is_trusted_owner_for_policy(pst.st_uid, pst.st_gid, pst.st_mode, true, policy) {
        return Err(anyhow!(
            "{}: refusing remove_file_strict in untrusted parent directory (uid={} gid={} mode={:#o})",
            path.display(),
            pst.st_uid,
            pst.st_gid,
            pst.st_mode & 0o7777
        ));
    }
    let Some(st) = stat_in_dir(dir.as_raw_fd(), &c_name)
        .with_context(|| format!("fstatat {} before removal", path.display()))?
    else {
        return Ok(());
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(anyhow!(
            "{}: refusing to remove non-regular file (mode={:#o})",
            path.display(),
            st.st_mode
        ));
    }
    if !is_trusted_owner_for_policy(st.st_uid, st.st_gid, st.st_mode, false, policy) {
        return Err(anyhow!(
            "{}: refusing to remove file failing trust policy (uid={} gid={} mode={:#o})",
            path.display(),
            st.st_uid,
            st.st_gid,
            st.st_mode & 0o7777
        ));
    }
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(anyhow!("unlinking {}: {err}", path.display()));
        }
        return Ok(());
    }
    dir.sync_all()
        .map_err(|e| anyhow!("syncing parent dir of {}: {e}", path.display()))?;
    Ok(())
}

/// R38-T1-01: Open `<lock_path>` safely under `policy` and acquire a non-blocking
/// exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`). Returns the open `File`
/// holding the lock for its lifetime, or an error if another process holds it.
pub(crate) fn acquire_exclusive_lock(
    lock_path: &Path,
    policy: TrustPolicy,
) -> Result<File> {
    let dir = ensure_secure_parent_dir(lock_path, policy)?;
    let lock_file = open_trusted_append_in(&dir, lock_path, policy)?;
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        bail!(
            "exclusive lock {} is held by another warden process",
            lock_path.display()
        );
    }
    Ok(lock_file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "warden-secure-fs-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn a_final_component_symlink_is_rejected_for_reads() {
        let d = dir("read-link");
        let real = d.join("real.toml");
        std::fs::write(&real, b"schema_version = 5\n").unwrap();
        let link = d.join("warden.toml");
        symlink(&real, &link).unwrap();
        let err = read_trusted_text(&link, TrustPolicy::config()).unwrap_err();
        assert!(
            err.to_string().contains("final-component symlink"),
            "{err:?}"
        );
    }

    #[test]
    fn unsafe_modes_and_wrong_types_are_rejected() {
        let d = dir("modes");
        let loose = d.join("loose.toml");
        std::fs::write(&loose, b"x").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_trusted_text(&loose, TrustPolicy::config()).is_err());

        let fifo = d.join("fifo.toml");
        unsafe {
            assert_eq!(
                libc::mkfifo(
                    CString::new(fifo.as_os_str().as_bytes()).unwrap().as_ptr(),
                    0o600
                ),
                0
            );
        }
        let err = read_trusted_text(&fifo, TrustPolicy::config()).unwrap_err();
        assert!(err.to_string().contains("regular file"), "{err:?}");
    }

    #[test]
    fn atomic_write_is_exclusive_crash_safe_and_rejects_symlinks() {
        let d = dir("atomic");
        let path = d.join("spool.jsonl");
        atomic_write(&path, b"first\n", 0o600, TrustPolicy::evidence()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // No predictable temp file survives a successful publish.
        assert_eq!(
            std::fs::read_dir(&d).unwrap().filter(|e| e.is_ok()).count(),
            1
        );

        let link = d.join("linked.jsonl");
        symlink(&path, &link).unwrap();
        assert!(atomic_write(&link, b"bad\n", 0o600, TrustPolicy::evidence()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
    }

    #[test]
    fn audit_policy_reports_a_loose_mode_but_never_follows_a_final_symlink() {
        let d = dir("audit");
        let loose = d.join("audit.toml");
        std::fs::write(&loose, b"schema_version = 5\n").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (text, meta) = read_trusted_text_with_metadata(&loose, TrustPolicy::audit()).unwrap();
        assert_eq!(text, "schema_version = 5\n");
        assert_eq!(meta.permissions().mode() & 0o777, 0o666);
        assert!(read_trusted_text(&loose, TrustPolicy::config()).is_err());

        let link = d.join("linked.toml");
        symlink(&loose, &link).unwrap();
        assert!(read_trusted_text_with_metadata(&link, TrustPolicy::audit()).is_err());
    }

    struct FaultGuard;
    impl Drop for FaultGuard {
        fn drop(&mut self) {
            with_faults(|f| *f = Faults::default());
        }
    }

    #[test]
    fn stat_errors_are_not_confused_with_confirmed_absence() {
        let _guard = FaultGuard;
        let d = dir("stat-errors");
        let path = d.join("absent.toml");
        for errno in [
            libc::EACCES,
            libc::EPERM,
            libc::EIO,
            libc::ENOTDIR,
            libc::EBADF,
        ] {
            with_faults(|f| f.stat_errno = Some(errno));
            let err = read_trusted_text(&path, TrustPolicy::config()).unwrap_err();
            assert!(
                err.to_string().contains("target state is UNKNOWN"),
                "errno {errno} was treated as absence: {err:?}"
            );
            let err = atomic_write(&path, b"x", 0o600, TrustPolicy::config()).unwrap_err();
            assert!(
                err.to_string().contains("unreadable target is NOT absent"),
                "errno {errno} authorized creation: {err:?}"
            );
            assert!(!path.exists(), "no file may be published on stat failure");
        }
        with_faults(|f| f.stat_errno = None);
        // Confirmed ENOENT still permits a creation.
        assert_eq!(
            atomic_write(&path, b"x", 0o600, TrustPolicy::config()).unwrap(),
            WriteOutcome::PublishedDurable
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
    }

    #[test]
    fn pre_write_failures_are_not_published_and_leave_no_temp() {
        let _guard = FaultGuard;
        type FaultCase = (&'static str, fn(&mut Faults));
        let cases: [FaultCase; 4] = [
            ("write", |f: &mut Faults| f.write_fail = true),
            ("fchmod", |f: &mut Faults| f.fchmod_fail = true),
            ("file-fsync", |f: &mut Faults| f.file_sync_fail = true),
            ("rename", |f: &mut Faults| f.rename_fail = true),
        ];
        for (label, inject) in cases {
            let d = dir(label);
            let path = d.join("target.jsonl");
            std::fs::write(&path, b"original\n").unwrap();
            with_faults(inject);
            let err =
                atomic_write(&path, b"replacement\n", 0o600, TrustPolicy::evidence()).unwrap_err();
            assert!(!err.to_string().is_empty());
            with_faults(|f| *f = Faults::default());
            assert_eq!(
                std::fs::read(&path).unwrap(),
                b"original\n",
                "{label} failure changed the destination"
            );
            assert_eq!(
                std::fs::read_dir(&d).unwrap().filter(|e| e.is_ok()).count(),
                1,
                "{label} failure left a temporary inode"
            );
        }
    }

    #[test]
    fn a_directory_sync_failure_after_rename_is_published_but_unconfirmed() {
        let _guard = FaultGuard;
        let d = dir("dirsync");
        let path = d.join("spool.jsonl");
        assert_eq!(
            atomic_write(&path, b"first\n", 0o600, TrustPolicy::evidence()).unwrap(),
            WriteOutcome::PublishedDurable
        );
        with_faults(|f| f.dir_sync_fail = true);
        let outcome = atomic_write(&path, b"second\n", 0o600, TrustPolicy::evidence()).unwrap();
        assert_eq!(outcome, WriteOutcome::PublishedUnconfirmed);
        assert!(outcome.is_published());
        assert_eq!(std::fs::read(&path).unwrap(), b"second\n");
        // The caller sees a published file and does not replay the write.
        with_faults(|f| *f = Faults::default());
        assert_eq!(
            atomic_write(&path, b"second\n", 0o600, TrustPolicy::evidence()).unwrap(),
            WriteOutcome::PublishedDurable
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"second\n");
    }

    #[test]
    fn temporary_name_collision_never_unlinks_an_unrelated_inode() {
        let _guard = FaultGuard;
        let d = dir("collision");
        let path = d.join("target.jsonl");
        with_faults(|f| f.temp_collisions_left = 2);
        assert_eq!(
            atomic_write(&path, b"published\n", 0o600, TrustPolicy::evidence()).unwrap(),
            WriteOutcome::PublishedDurable
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"published\n");
        // All retry names were injected; no unrelated inode existed to remove.
        with_faults(|f| f.temp_collisions_left = MAX_TEMP_ATTEMPTS);
        let other = d.join("other.jsonl");
        std::fs::write(&other, b"not ours\n").unwrap();
        let err = atomic_write(&path, b"never\n", 0o600, TrustPolicy::evidence()).unwrap_err();
        assert!(err.to_string().contains("temporary names were occupied"));
        assert_eq!(std::fs::read(&other).unwrap(), b"not ours\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"published\n");
    }

    #[test]
    fn symlink_and_fifo_replacement_targets_are_rejected_before_any_temp_file() {
        let d = dir("target-types");
        let real = d.join("real.jsonl");
        std::fs::write(&real, b"x\n").unwrap();
        let link = d.join("link.jsonl");
        symlink(&real, &link).unwrap();
        assert!(atomic_write(&link, b"bad\n", 0o600, TrustPolicy::evidence()).is_err());
        assert_eq!(std::fs::read(&real).unwrap(), b"x\n");

        let fifo = d.join("fifo.jsonl");
        unsafe {
            assert_eq!(
                libc::mkfifo(
                    CString::new(fifo.as_os_str().as_bytes()).unwrap().as_ptr(),
                    0o600
                ),
                0
            );
        }
        assert!(atomic_write(&fifo, b"bad\n", 0o600, TrustPolicy::evidence()).is_err());
        assert_eq!(
            std::fs::read_dir(&d).unwrap().filter(|e| e.is_ok()).count(),
            3,
            "no temporary inode may be created for a rejected target"
        );
    }

    #[test]
    fn concurrent_writers_leave_one_complete_file() {
        let d = dir("concurrent");
        let path = d.join("spool.jsonl");
        let threads: Vec<_> = (0..4)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    atomic_write(
                        &path,
                        format!("row-{i}\n").as_bytes(),
                        0o600,
                        TrustPolicy::evidence(),
                    )
                    .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body.lines().count(), 1);
        assert!(body.starts_with("row-"));
    }

    #[test]
    fn a_symlinked_parent_directory_is_refused_by_the_secure_walk() {
        let d = dir("parent-link");
        let real = d.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = d.join("linked");
        symlink(&real, &link).unwrap();
        let target = link.join("dead.jsonl");
        let err = ensure_secure_parent_dir(&target, TrustPolicy::evidence()).unwrap_err();
        assert!(
            format!("{err:?}").contains("symlink"),
            "the parent symlink must be named as the reason: {err:?}"
        );
    }

    #[test]
    fn a_missing_parent_component_is_not_reported_as_a_symlink() {
        let d = dir("parent-missing");
        let target = d.join("absent").join("spool.jsonl");
        let err = open_secure_parent(&target, TrustPolicy::evidence()).unwrap_err();
        let text = format!("{err:?}");
        assert!(
            text.contains("missing component"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("symlink"),
            "a missing directory is not a symlink: {text}"
        );
    }

    #[test]
    fn descriptor_relative_append_creates_a_private_file_in_the_held_directory() {
        let d = dir("append-in");
        let held = open_secure_directory(&d, TrustPolicy::evidence()).unwrap();
        let path = d.join("spool.jsonl");
        {
            let mut file = open_trusted_append_in(&held, &path, TrustPolicy::evidence()).unwrap();
            file.write_all(b"one\n").unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"one\n");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = d.join("linked.jsonl");
        symlink(&path, &link).unwrap();
        let err = open_trusted_append_in(&held, &link, TrustPolicy::evidence()).unwrap_err();
        assert!(
            err.to_string().contains("final-component symlink"),
            "{err:?}"
        );
    }

    #[test]
    fn a_loose_inherited_dead_letter_is_tightened_through_the_opened_inode() {
        let d = dir("quarantine-mode");
        let held = open_secure_directory(&d, TrustPolicy::quarantine()).unwrap();
        let path = d.join("bridge_quarantine.jsonl");
        std::fs::write(&path, b"older build\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let _file = open_trusted_append_in(&held, &path, TrustPolicy::quarantine()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "a path-based chmod race must not be needed to tighten the mode"
        );
    }

    #[test]
    fn read_in_refuses_a_final_component_symlink() {
        let d = dir("read-in");
        let held = open_secure_directory(&d, TrustPolicy::quarantine()).unwrap();
        let real = d.join("real.jsonl");
        std::fs::write(&real, b"x").unwrap();
        let link = d.join("dead.jsonl");
        symlink(&real, &link).unwrap();
        let err = open_trusted_read_in(&held, &link, TrustPolicy::quarantine()).unwrap_err();
        assert!(
            err.to_string().contains("final-component symlink"),
            "{err:?}"
        );
    }

    #[test]
    fn archive_rename_never_overwrites_an_existing_inode() {
        let d = dir("archive");
        let held = open_secure_directory(&d, TrustPolicy::quarantine()).unwrap();
        std::fs::write(d.join("from.jsonl"), b"new\n").unwrap();
        std::fs::write(d.join("to.jsonl"), b"keep\n").unwrap();

        let native = rename_no_replace_in_dir(&held, "from.jsonl", "to.jsonl");
        assert!(native.is_err());
        assert_eq!(std::fs::read(d.join("to.jsonl")).unwrap(), b"keep\n");

        // The fallback path is narrower than the atomic syscall; test it too.
        with_faults(|f| f.rename_noreplace_unavailable = true);
        let fallback = rename_no_replace_in_dir(&held, "from.jsonl", "to.jsonl");
        assert!(fallback.is_err());
        assert_eq!(std::fs::read(d.join("to.jsonl")).unwrap(), b"keep\n");
        assert!(std::fs::metadata(d.join("from.jsonl")).is_ok());
    }

    #[test]
    fn a_directory_sync_failure_is_not_silently_published_as_durable() {
        let d = dir("dir-sync");
        let held = open_secure_directory(&d, TrustPolicy::quarantine()).unwrap();
        with_faults(|f| f.dir_sync_fail = true);
        let err = sync_directory(&held).unwrap_err();
        assert!(
            err.to_string().contains("syncing trusted parent directory"),
            "{err:?}"
        );
    }

    #[test]
    fn sec_m06_hardlinked_agent_file_and_rename_traversal_are_rejected() {
        let dir = std::env::temp_dir().join(format!("warden-sec-m06-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orig = dir.join("state.dat");
        let link = dir.join("state.hardlink");
        std::fs::write(&orig, b"secret").unwrap();
        std::fs::hard_link(&orig, &link).unwrap();

        let policy = TrustPolicy {
            label: "private state",
            require_owned_by_agent: true,
            forbid_group_world_write: true,
            allow_root_owned: false,
            allow_root_owned_any_group: false,
            forbid_hardlinks: true,
            repair_mode: Some(0o600),
        };
        let err = open_trusted_read(&orig, policy)
            .expect_err("hardlinked agent-owned file must be rejected");
        assert!(err.to_string().contains("hardlink"), "{err}");

        let dir_fd = File::open(&dir).unwrap();
        assert!(rename_no_replace_in_dir(&dir_fd, "../escape", "ok").is_err());
        assert!(rename_no_replace_in_dir(&dir_fd, "ok", "sub/escape").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The TLS policy must accept the root-owned public PEMs the previous
    /// path-based check accepted (`root:root 0644`) while still refusing a PEM
    /// any non-root group could modify — and it must not widen the rule to
    /// directories, where a group-writable ancestor would defeat the open.
    ///
    /// The predicate is only half the guarantee: this also drives the real
    /// `open_trusted_read` path over a live file, so a future change that splits
    /// the fast path from `is_trusted_owner_for_policy` still trips here.
    #[test]
    fn tls_policy_accepts_root_owned_files_but_not_group_writable_ones() {
        let tls = TrustPolicy::tls();
        let is_root = unsafe { libc::geteuid() } == 0;
        // As root, `uid == euid` accepts every root-owned inode before the
        // root-owned branch is ever consulted, so these predicate assertions are
        // only meaningful for the unprivileged daemon they describe.
        if !is_root {
            assert!(is_trusted_owner_for_policy(0, 0, 0o644, false, tls));
            assert!(
                !is_trusted_owner_for_policy(0, 0, 0o664, false, tls),
                "group-writable PEM must be refused"
            );
            assert!(
                !is_trusted_owner_for_policy(0, 0, 0o646, false, tls),
                "world-writable PEM must be refused"
            );
            // A root-owned directory that is neither in our group nor
            // world-traversable is still refused: the any-group allowance is a
            // file rule, not a directory rule.
            assert!(!is_trusted_owner_for_policy(0, 0, 0o750, true, tls));
        }

        let d = dir("tls-policy");
        let pem = d.join("ca.pem");
        std::fs::write(&pem, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A user-owned 0600 PEM in a user-owned 0700 directory: the shape an
        // operator's own `tls_ca_file` has in a non-system install. It must open.
        open_trusted_read(&pem, tls).expect("agent-owned 0600 PEM must open through the policy");

        // A group-writable PEM, even user-owned, must not open: this assertion
        // runs through the real descriptor path and holds whether or not the
        // test suite itself is running as root.
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o620)).unwrap();
        let err = open_trusted_read(&pem, tls)
            .expect_err("a group-writable PEM must be refused by the open path");
        assert!(
            format!("{err:#}").contains("group/world writable"),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `forbid_hardlinks` is a per-policy decision, not a global one. A PEM that
    /// an operator `ln`'d into a second location (a CA bundle shared between the
    /// uplink and the local listener directory) must still open under the TLS
    /// policy — the previous full-path check never refused it, and refusing it
    /// now would turn a legitimate install into a startup failure. A policy that
    /// writes or re-publishes its inode must still refuse the same shape. This
    /// pins both halves so neither can silently flip.
    #[test]
    fn hardlinks_are_refused_for_state_files_but_not_for_read_only_tls_pems() {
        let d = dir("hardlink-policy");
        let pem = d.join("ca.pem");
        let pem_link = d.join("ca.pem.link");
        std::fs::write(&pem, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&pem, &pem_link).unwrap();
        open_trusted_read(&pem, TrustPolicy::tls())
            .expect("a hardlinked PEM must still open under the read-only TLS policy");

        std::fs::write(&pem, b"state").unwrap();
        let err = open_trusted_read(&pem, TrustPolicy::config())
            .expect_err("a hardlinked policy file must still be refused");
        assert!(format!("{err:#}").contains("hardlink"), "{err:#}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

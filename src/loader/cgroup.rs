//! cgroup.rs - validated cgroup v2 target opening for Warden BPF attachment.
//!
//! Every cgroup path is opened one component at a time with `O_NOFOLLOW` and
//! checked against the visible cgroup2 mounts so a symlink, namespace root or
//! bind alias cannot redirect the hooks. The returned fd is the object that was
//! validated and the one used for attach (no path re-open TOCTOU).

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// Decode the handful of escapes mountinfo uses in path fields. A mount point
/// with a space is unusual but legal; treating the escaped spelling as a
/// different path would make the root comparison silently weaker.
fn unescape_mountinfo_path(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// All cgroup2 mount points visible in this process's mount namespace. The
/// mount point — not the textual `/sys/fs/cgroup` default — is the effective
/// root in a cgroup or mount namespace; comparing the opened target's identity
/// against it is what rejects namespace-local roots and bind-mounted aliases.
fn cgroup2_mount_points() -> anyhow::Result<Vec<PathBuf>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| anyhow::anyhow!("cannot read /proc/self/mountinfo: {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = fields.iter().position(|f| *f == "-") else {
            continue;
        };
        if sep + 1 >= fields.len() || fields[sep + 1] != "cgroup2" {
            continue;
        }
        if fields.len() < 5 {
            continue;
        }
        out.push(PathBuf::from(unescape_mountinfo_path(fields[4])));
    }
    Ok(out)
}

fn path_has_prefix(path: &Path, prefix: &Path) -> bool {
    let path_parts: Vec<_> = path.components().collect();
    let prefix_parts: Vec<_> = prefix.components().collect();
    path_parts.len() >= prefix_parts.len()
        && path_parts
            .iter()
            .zip(prefix_parts.iter())
            .all(|(p, q)| p == q)
}

/// Open a directory one component at a time with `O_NOFOLLOW` on every link.
/// This refuses both a final symlink and an intermediate symlink alias before
/// any BPF attach happens, and returns an fd that is the object we validated.
fn open_directory_nofollow(path: &Path) -> anyhow::Result<File> {
    if !path.is_absolute() {
        anyhow::bail!("cgroup path must be absolute");
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = unsafe { libc::open(c"/".as_ptr(), flags) };
    if root < 0 {
        return Err(anyhow::anyhow!(
            "cannot open / while resolving cgroup path {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut current = unsafe { OwnedFd::from_raw_fd(root) };
    for component in path.components().skip(1) {
        let name = match component {
            Component::Normal(part) => part,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                anyhow::bail!(
                    "cgroup path {} contains a traversal or non-normal component",
                    path.display()
                )
            }
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("cgroup path component contains a NUL byte"))?;
        let next = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if next < 0 {
            return Err(anyhow::anyhow!(
                "cannot open cgroup path {} at {:?}: {}",
                path.display(),
                name,
                std::io::Error::last_os_error()
            ));
        }
        current = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(unsafe { File::from_raw_fd(current.into_raw_fd()) })
}

fn ensure_cgroup2_fs(file: &File, path: &Path) -> anyhow::Result<()> {
    if !file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot stat {}: {e}", path.display()))?
        .is_dir()
    {
        anyhow::bail!("cgroup path {} is not a directory", path.display());
    }
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut info) } != 0 {
        return Err(anyhow::anyhow!(
            "cannot fstatfs {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if info.f_type as u64 != CGROUP2_SUPER_MAGIC {
        anyhow::bail!(
            "cgroup path {} is not on cgroup2 (f_type=0x{:x}); a normal directory is not a cgroup",
            path.display(),
            info.f_type as u64
        );
    }
    Ok(())
}

pub(super) fn file_identity(file: &File) -> anyhow::Result<(u64, u64)> {
    let meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("cannot stat validated cgroup fd: {e}"))?;
    Ok((meta.dev(), meta.ino()))
}

/// Validate a cgroup v2 destination and return the SAME opened fd that was
/// checked. Config validation calls this to fail early; the loader calls it
/// again and attaches from the returned fd, so a path swapped after validation
/// cannot redirect the hooks.
pub fn open_validated_cgroup(path: &Path) -> anyhow::Result<File> {
    if !path.is_absolute() || path.as_os_str().is_empty() {
        anyhow::bail!("egress.cgroup_path must be an absolute path");
    }
    for component in path.components() {
        if matches!(
            component,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        ) {
            anyhow::bail!(
                "egress.cgroup_path {} contains a traversal or alias component; name the \
                 isolated cgroup directly",
                path.display()
            );
        }
    }
    let file = open_directory_nofollow(path)?;
    ensure_cgroup2_fs(&file, path)?;

    let mounts = cgroup2_mount_points()?;
    let matching: Vec<&PathBuf> = mounts
        .iter()
        .filter(|mount| path_has_prefix(path, mount))
        .collect();
    if matching.is_empty() {
        anyhow::bail!(
            "egress.cgroup_path {} is not under any cgroup2 mount visible in this mount namespace",
            path.display()
        );
    }
    if matching.len() > 1 {
        anyhow::bail!(
            "egress.cgroup_path {} is ambiguous: {} cgroup2 mounts could own it; refusing to \
             guess which root it aliases",
            path.display(),
            matching.len()
        );
    }
    let root_path = matching[0];
    let root_file = open_directory_nofollow(root_path)?;
    ensure_cgroup2_fs(&root_file, root_path)?;
    if file_identity(&file)? == file_identity(&root_file)? {
        anyhow::bail!(
            "egress.cgroup_path {} is the cgroup root (or an alias of it): attaching there \
             would affect every process in this cgroup namespace. Name an isolated child cgroup.",
            path.display()
        );
    }
    Ok(file)
}

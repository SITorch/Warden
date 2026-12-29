//! guard.rs — the userspace half of the enforcing layer.
//!
//! The kernel's BPF-LSM programs decide "deny or allow" against a map keyed by
//! the one file identity that survives renames, hardlinks, and bind mounts: the
//! resolved (device, inode number). They never see a path — a path check
//! in-kernel is both expensive (a string walk) and bypassable (symlink, hardlink,
//! `..`, bind mount). This module is what turns the operator's path-based policy
//! (`[[enforce.guarded_files]]` in warden.toml) into that inode-keyed map: it
//! stat()s each configured path, resolves it to (dev, ino), and builds the desired
//! kernel map contents. `loader.rs` reconciles the result into the live map.
//!
//! Because the map is keyed on the resolved inode, a guarded file rewritten in
//! place gets a NEW inode — so protection would silently follow the old, now-
//! unlinked inode. That is why `resolve` is re-run on every refresh tick and on
//! SIGHUP (see main.rs): each pass re-stats the paths, so the policy tracks the
//! file's CURRENT inode within one tick of it changing.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::linux::fs::MetadataExt;
use std::sync::{Mutex, MutexGuard, OnceLock};

const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;

use crate::config::{GuardedFile, SensitiveFile, WARDEN_GUARD_ALLOW_ROOT};

pub const WARDEN_GUARD_REQUIRE_EXE: u32 = 0x2;
/// WARDEN-V6-03: Wire-identical to `WARDEN_GUARD_DIR_NO_RENAME` in `bpf/warden.h`.
pub const WARDEN_GUARD_DIR_NO_RENAME: u32 = 0x4;
/// W7-01: Wire-identical to `WARDEN_GUARD_ALLOW_INIT` in `bpf/warden.h`.
/// Permits host PID 1 (`systemd`/init) and Warden itself while denying all other
/// writers (including uid 0) on Warden's own cgroup control files.
pub const WARDEN_GUARD_ALLOW_INIT: u32 = 0x8;

/// Open `path` without following a final-component symlink (`O_NOFOLLOW`),
/// without blocking on FIFOs (`O_NONBLOCK`), and verify via `fstat` that it is
/// a regular file. Eliminates symlink-hijack and FIFO-hang hazards on the 10s
/// refresh tick.
/// WARDEN-V6-03: Collect `(dev, ino)` of every non-root ancestor directory of an
/// absolute path using component-by-component `openat(O_PATH | O_NOFOLLOW | O_DIRECTORY)`.
/// Collect open O_PATH handles + `(dev, ino)` for every non-root ancestor directory.
/// R19-T1-01 / R19-T1-02 / R19-T1-08: Collect `(canonical_path, (dev, ino), fd)`
/// for every non-root ancestor directory of an absolute path, filtering `.` and
/// rejecting `..` components.
pub fn open_ancestor_dirs_with_paths_nofollow(path: &str) -> Vec<(String, (u64, u64), File)> {
    let mut out = Vec::new();
    if !path.starts_with('/') {
        return out;
    }
    let mut components: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return out;
        }
        components.push(comp);
    }
    if components.len() <= 1 {
        return out;
    }
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return out;
    }
    let mut dir_file = unsafe { File::from_raw_fd(root_fd) };
    let mut cur_path = String::new();
    for comp in &components[..components.len() - 1] {
        cur_path.push('/');
        cur_path.push_str(comp);
        let Ok(c_comp) = CString::new(*comp) else {
            break;
        };
        let next_fd = unsafe {
            libc::openat(
                dir_file.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            break;
        }
        let next_file = unsafe { File::from_raw_fd(next_fd) };
        if let Ok(m) = next_file.metadata() {
            use std::os::unix::fs::MetadataExt as _;
            let dev_ino = (to_kernel_dev(m.dev()), m.ino());
            // Reopen a fresh O_PATH handle for caller ownership while keeping traversal dir_file.
            let dup_fd = unsafe { libc::fcntl(next_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup_fd >= 0 {
                let dup_file = unsafe { File::from_raw_fd(dup_fd) };
                out.push((cur_path.clone(), dev_ino, dup_file));
            }
        }
        dir_file = next_file;
    }
    out
}

pub fn open_ancestor_dirs_nofollow(path: &str) -> Vec<((u64, u64), File)> {
    open_ancestor_dirs_with_paths_nofollow(path)
        .into_iter()
        .map(|(_, dev_ino, fd)| (dev_ino, fd))
        .collect()
}

fn stat_ancestor_dirs_nofollow(path: &str) -> Vec<(u64, u64)> {
    open_ancestor_dirs_nofollow(path)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

/// RC7-091: Unescape `/proc/self/mountinfo` octal sequences (`\040`, `\134`, etc.).
fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split OverlayFS `lowerdir=` / `datadir=` lists honoring `\:` and `\\` escapes.
fn split_overlay_dirs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            } else {
                cur.push(ch);
            }
        } else if ch == ':' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// RC7-091: Return backing file paths from OverlayFS `upperdir=`/`lowerdir=`/`datadir=` mount
/// options in `/proc/self/mountinfo` when `path` resides on an overlay mount.
pub fn overlay_backing_paths(path: &str, mountinfo: &str) -> Vec<String> {
    if !path.starts_with('/') {
        return Vec::new();
    }
    let mut best_mp = String::new();
    let mut best_opts = String::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.len() < 3 {
            continue;
        }
        if right_fields[0] != "overlay" {
            continue;
        }
        let mp = unescape_mountinfo_field(left_fields[4]);
        let matches = path == mp
            || mp == "/"
            || path
                .strip_prefix(mp.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && mp.len() >= best_mp.len() {
            best_mp = mp;
            best_opts = unescape_mountinfo_field(right_fields[2]);
        }
    }
    if best_mp.is_empty() || best_opts.is_empty() {
        return Vec::new();
    }
    let rel = if best_mp == "/" {
        path.trim_start_matches('/')
    } else {
        path.strip_prefix(best_mp.as_str())
            .unwrap_or("")
            .trim_start_matches('/')
    };
    let join_rel = |base: &str| -> String {
        if rel.is_empty() {
            base.to_string()
        } else {
            format!("{}/{}", base.trim_end_matches('/'), rel)
        }
    };
    let mut out = Vec::new();
    for opt in best_opts.split(',') {
        if let Some(upper) = opt.strip_prefix("upperdir=") {
            out.push(join_rel(upper));
        } else if let Some(lowers) = opt
            .strip_prefix("lowerdir=")
            .or_else(|| opt.strip_prefix("datadir="))
        {
            for lower in split_overlay_dirs(lowers) {
                out.push(join_rel(&lower));
            }
        }
    }
    out
}

/// RC7-091: Open a directory safely via component-by-component `O_PATH | O_NOFOLLOW | O_DIRECTORY`.
pub fn open_dir_nofollow_fd(path: &str) -> std::io::Result<File> {
    if path.as_bytes().contains(&0) || !path.starts_with('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid directory path",
        ));
    }
    let components: Vec<&str> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if components.contains(&"..") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "directory path traversal rejected",
        ));
    }
    let root_c = CString::new("/").expect("static root"); // ALLOW-EXPECT: compile-time NUL-free literal
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut dir_file = unsafe { File::from_raw_fd(root_fd) };
    for comp in components {
        let c_comp = CString::new(comp).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
        })?;
        let next_fd = unsafe {
            libc::openat(
                dir_file.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        dir_file = unsafe { File::from_raw_fd(next_fd) };
    }
    Ok(dir_file)
}

/// RC7-091: Open a regular file safely via component-by-component `O_NOFOLLOW`.
pub fn open_regular_nofollow_fd(path: &str) -> std::io::Result<(File, Metadata)> {
    let meta_file = open_regular_nofollow_raw(path)?;
    let meta = meta_file.metadata()?;
    Ok((meta_file, meta))
}

/// Return the `fstatfs(2)` superblock magic of an opened descriptor, or `None`
/// when the query fails. Callers compare it with the target filesystem magic
/// so a bind-mounted or substituted file cannot pass as kernel metadata.
pub fn fd_fs_magic(fd: &File) -> Option<i64> {
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) };
    if rc == 0 {
        Some(st.f_type as i64)
    } else {
        None
    }
}

/// One active device-mapper target returned by `DM_TABLE_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmTargetStatus {
    pub target_type: String,
    /// First character of the target's status arguments. For a genuine verity
    /// target this is `V` (valid) or `C` (corrupted).
    pub status: Option<char>,
}

/// Why `DM_TABLE_STATUS` on `/dev/mapper/control` produced no target list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmStatusError {
    /// The control node could not be opened or the ioctl was refused.
    PermissionDenied,
    NotFound,
    /// The kernel does not implement device-mapper table status here.
    Unsupported,
    Other,
}

const DM_IOCTL_TYPE: u32 = 0xfd;
const DM_TABLE_STATUS_CMD: u32 = 12;
const DM_VERSION_MAJOR: u32 = 4;
/// `struct dm_ioctl` including its `data[7]` padding (40 + 8 + 128 + 129 + 7).
const DM_IOCTL_HEADER_BYTES: usize = 312;
const DM_NAME_LEN: usize = 128;
const DM_NAME_OFFSET: usize = 48;
const DM_TARGET_SPEC_BYTES: usize = 40;
const DM_STATUS_BUFFER_BYTES: usize = 16 * 1024;
const DM_STATUS_RETRY_BUFFER_BYTES: usize = 64 * 1024;
const DM_MAX_TARGETS: u32 = 64;
const DM_FLAGS_OFFSET: usize = 28;
/// Kernel `DM_BUFFER_FULL_FLAG`: `DM_TABLE_STATUS` succeeded but the supplied
/// data buffer was too small and no complete target list was returned.
const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DmTableStatusResponse {
    BufferFull,
    Targets(Vec<DmTargetStatus>),
}

/// `_IOWR(DM_IOCTL, DM_TABLE_STATUS_CMD, struct dm_ioctl)` computed from the
/// Linux `_IOC` bit layout so no C macro binding is needed.
fn dm_table_status_request() -> libc::c_ulong {
    const IOC_NRBITS: u32 = 8;
    const IOC_TYPEBITS: u32 = 8;
    const IOC_SIZEBITS: u32 = 14;
    const IOC_TYPESHIFT: u32 = IOC_NRBITS;
    const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
    const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;
    let request = ((IOC_READ | IOC_WRITE) << IOC_DIRSHIFT)
        | ((DM_IOCTL_HEADER_BYTES as u32) << IOC_SIZESHIFT)
        | (DM_IOCTL_TYPE << IOC_TYPESHIFT)
        | DM_TABLE_STATUS_CMD;
    request as libc::c_ulong
}

fn classify_dm_io_error(err: &std::io::Error) -> DmStatusError {
    match err.raw_os_error() {
        Some(libc::EACCES) | Some(libc::EPERM) => DmStatusError::PermissionDenied,
        Some(libc::ENOENT) | Some(libc::ENODEV) => DmStatusError::NotFound,
        Some(libc::ENOTTY) | Some(libc::EINVAL) | Some(libc::ENOSYS) => DmStatusError::Unsupported,
        _ => match err.kind() {
            std::io::ErrorKind::PermissionDenied => DmStatusError::PermissionDenied,
            std::io::ErrorKind::NotFound => DmStatusError::NotFound,
            _ => DmStatusError::Other,
        },
    }
}

fn dm_read_u32_ne(buf: &[u8], offset: usize) -> Result<u32, DmStatusError> {
    let end = offset.checked_add(4).ok_or(DmStatusError::Other)?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .ok_or(DmStatusError::Other)?
        .try_into()
        .map_err(|_| DmStatusError::Other)?;
    Ok(u32::from_ne_bytes(bytes))
}

fn parse_dm_table_status_response(buf: &[u8]) -> Result<DmTableStatusResponse, DmStatusError> {
    let total = buf.len();
    let flags = dm_read_u32_ne(buf, DM_FLAGS_OFFSET)?;
    if flags & DM_BUFFER_FULL_FLAG != 0 {
        return Ok(DmTableStatusResponse::BufferFull);
    }
    let data_start = dm_read_u32_ne(buf, 16)? as usize;
    let target_count = dm_read_u32_ne(buf, 20)?;
    if data_start < DM_IOCTL_HEADER_BYTES || data_start >= total || target_count > DM_MAX_TARGETS {
        return Err(DmStatusError::Other);
    }

    let mut targets = Vec::with_capacity(target_count as usize);
    let mut pos = data_start;
    for _ in 0..target_count {
        let spec_end = pos
            .checked_add(DM_TARGET_SPEC_BYTES)
            .filter(|end| *end <= total)
            .ok_or(DmStatusError::Other)?;
        let next = dm_read_u32_ne(buf, pos + 20)? as usize;
        let raw_type = &buf[pos + 24..pos + 40];
        let type_end = raw_type
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_type.len());
        let target_type = std::str::from_utf8(&raw_type[..type_end])
            .map_err(|_| DmStatusError::Other)?
            .to_string();
        let args_start = spec_end;
        let args_end = buf[args_start..]
            .iter()
            .position(|&b| b == 0)
            .map(|offset| args_start + offset)
            .unwrap_or(total);
        let status = buf
            .get(args_start..args_end)
            .and_then(|args| args.first().copied())
            .filter(|byte| byte.is_ascii_graphic())
            .map(char::from);
        targets.push(DmTargetStatus {
            target_type,
            status,
        });
        if next == 0 {
            break;
        }
        let next_pos = data_start.checked_add(next).ok_or(DmStatusError::Other)?;
        if next_pos <= pos || next_pos >= total {
            return Err(DmStatusError::Other);
        }
        pos = next_pos;
    }
    Ok(DmTableStatusResponse::Targets(targets))
}

fn dm_table_status_once(
    file: &File,
    name: &str,
    status_buffer_bytes: usize,
) -> Result<DmTableStatusResponse, DmStatusError> {
    if name.is_empty() || name.len() >= DM_NAME_LEN || name.as_bytes().contains(&0) {
        return Err(DmStatusError::Other);
    }
    let total = DM_IOCTL_HEADER_BYTES
        .checked_add(status_buffer_bytes)
        .ok_or(DmStatusError::Other)?;
    let total_u32 = u32::try_from(total).map_err(|_| DmStatusError::Other)?;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&DM_VERSION_MAJOR.to_ne_bytes());
    buf[12..16].copy_from_slice(&total_u32.to_ne_bytes());
    buf[16..20].copy_from_slice(&(DM_IOCTL_HEADER_BYTES as u32).to_ne_bytes());
    let name_bytes = name.as_bytes();
    buf[DM_NAME_OFFSET..DM_NAME_OFFSET + name_bytes.len()].copy_from_slice(name_bytes);

    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            dm_table_status_request(),
            buf.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(classify_dm_io_error(&std::io::Error::last_os_error()));
    }
    parse_dm_table_status_response(&buf)
}

/// Read the active table target type(s) and status character for the
/// device-mapper mapping named `name` through the read-only `DM_TABLE_STATUS`
/// ioctl on `/dev/mapper/control`. This never mutates device-mapper state; an
/// inaccessible control node is reported as an error so callers fail closed to
/// `Unknown` instead of trusting user-supplied `dm/uuid` metadata.
///
/// If the kernel sets `DM_BUFFER_FULL_FLAG`, one retry is made with a larger
/// (64 KiB) buffer; a still-full buffer is an error so callers never mistake
/// an incomplete table for an empty or absent one.
pub fn dm_table_status(name: &str) -> Result<Vec<DmTargetStatus>, DmStatusError> {
    if name.is_empty() || name.len() >= DM_NAME_LEN || name.as_bytes().contains(&0) {
        return Err(DmStatusError::Other);
    }
    let path = c"/dev/mapper/control";
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(classify_dm_io_error(&std::io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_fd(fd) };

    match dm_table_status_once(&file, name, DM_STATUS_BUFFER_BYTES)? {
        DmTableStatusResponse::Targets(targets) => Ok(targets),
        DmTableStatusResponse::BufferFull => {
            match dm_table_status_once(&file, name, DM_STATUS_RETRY_BUFFER_BYTES)? {
                DmTableStatusResponse::Targets(targets) => Ok(targets),
                DmTableStatusResponse::BufferFull => Err(DmStatusError::Other),
            }
        }
    }
}

/// Return true if the opened file descriptor resides on OverlayFS (`OVERLAYFS_SUPER_MAGIC`).
pub fn fd_is_overlayfs(fd: &File) -> bool {
    fd_fs_magic(fd) == Some(OVERLAYFS_SUPER_MAGIC)
}

fn open_regular_nofollow_raw(path: &str) -> std::io::Result<File> {
    if path.as_bytes().contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains NUL byte",
        ));
    }
    // C-02 + WRD-22: Traverse absolute paths component-by-component with
    // `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)` so neither intermediate
    // directories nor the final target can be redirected via a symlink swap,
    // and `O_PATH` never invokes `security_file_open` or blocks on FIFOs.
    let file = if let Some(rest) = path.strip_prefix('/') {
        let components: Vec<&str> = rest
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        if components.is_empty() || components.contains(&"..") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid guarded file path",
            ));
        }
        let root_c = CString::new("/").expect("static root"); // ALLOW-EXPECT: compile-time NUL-free literal
        let root_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut dir_file = unsafe { File::from_raw_fd(root_fd) };
        let last_idx = components.len() - 1;
        for comp in &components[..last_idx] {
            let c_comp = CString::new(*comp).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
            })?;
            let next_fd = unsafe {
                libc::openat(
                    std::os::unix::io::AsRawFd::as_raw_fd(&dir_file),
                    c_comp.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            dir_file = unsafe { File::from_raw_fd(next_fd) };
        }
        let c_leaf = CString::new(components[last_idx]).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
        })?;
        let leaf_fd = unsafe {
            libc::openat(
                std::os::unix::io::AsRawFd::as_raw_fd(&dir_file),
                c_leaf.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if leaf_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        unsafe { File::from_raw_fd(leaf_fd) }
    } else {
        let c_path = CString::new(path).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
        })?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is owned and opened above.
        unsafe { File::from_raw_fd(fd) }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    Ok(file)
}

fn stat_regular_nofollow(path: &str) -> std::io::Result<Metadata> {
    let f = open_regular_nofollow_raw(path)?;
    f.metadata()
}

/// Wire-identical to `struct warden_inode_key` in warden.h: the (dev, ino) the
/// kernel matches an accessed inode against. `#[repr(C)]` + `aya::Pod` let aya
/// copy it into the map byte-for-byte.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
}

// SAFETY: InodeKey is repr(C), fixed-size, all-integer, no padding (two u64s =
// 16 bytes), and every bit pattern is a valid value — the aya::Pod contract.
unsafe impl aya::Pod for InodeKey {}

/// Wire-identical to `struct warden_guard_policy` in warden.h: the per-inode
/// policy the kernel consults. `authorized_uid` / `deny_intents` / `flags` are the
/// unchanged enforcement fields. `observe_intents` is a separate WARDEN_INTENT_*
/// mask that emits metadata-only ACCESS records for ANY actor and NEVER denies:
/// a sensitive-file rule sets only this mask.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardPolicy {
    pub authorized_uid: u32,
    pub deny_intents: u32,
    pub flags: u32,
    pub observe_intents: u32,
    pub authorized_exe_dev: u64,
    pub authorized_exe_ino: u64,
}

// SAFETY: repr(C), fixed-size (four u32s + two u64s = 32 bytes), all-integer, no
// invalid bit patterns — the aya::Pod contract, same as InodeKey.
unsafe impl aya::Pod for GuardPolicy {}

/// Paths already warned about, so the refresh tick does not repeat the same
/// warning every 10 seconds. `resolve` runs on every tick (the inode a path
/// points at can change), and a missing path or an empty deny mask would
/// otherwise log forever — 12 warnings a minute that bury the findings the
/// journal exists for. A path leaves its set the moment its condition clears,
/// so a file that disappears again after being fixed is reported again.
static WARNED_MISSING: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static WARNED_EMPTY_DENY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn warned(
    state: &'static OnceLock<Mutex<HashSet<String>>>,
) -> MutexGuard<'static, HashSet<String>> {
    // A poisoned lock still holds a usable set; recovering beats dropping the
    // dedupe state and flooding the journal after a panic elsewhere.
    state
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Convert a userspace `st_dev` (as `stat(2)` / `MetadataExt::st_dev` report it)
/// into the kernel-internal `dev_t` that a BPF program reads directly from
/// `super_block->s_dev`. These are DIFFERENT encodings, and getting this wrong is
/// the difference between "the guard matches the file" and "the guard silently
/// matches nothing":
///
///   * glibc's `st_dev` packs major/minor as
///     `minor&0xff | major<<8 | (minor&~0xff)<<12 | (major&~0xfff)<<32`
///     (the split-field "gnu_dev" layout).
///   * the kernel stores `s_dev` as the raw kernel `dev_t`: major<<20 | minor
///     (MINORBITS = 20). This is what CO-RE's `BPF_CORE_READ(inode, i_sb, s_dev)`
///     returns — the raw field, NOT the `new_encode_dev` form applied only at the
///     stat(2) copy-out boundary.
///
/// So we decode the true major/minor out of the glibc value and re-encode them the
/// kernel's way. Round-trips for both real block devices (major 8, minor 2 →
/// 0x800002) and anonymous/pseudo-fs devs (major 0, large minor).
pub fn to_kernel_dev(st_dev: u64) -> u64 {
    // Decode the glibc gnu_dev layout → true major/minor.
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfffu64);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xffu64);
    // Re-encode the kernel way: 12-bit major above a 20-bit minor.
    ((major & 0xfff) << 20) | (minor & 0xf_ffff)
}

/// Resolve one configured guarded/sensitive path to its current kernel
/// `(dev, ino)` identity, using the same no-follow opener as `resolve_with`.
/// Returns `None` when the path cannot be stat'ed right now.
pub fn path_identity(path: &str) -> Option<(u64, u64)> {
    let meta = stat_regular_nofollow(path).ok()?;
    Some((to_kernel_dev(meta.st_dev()), meta.st_ino()))
}

/// Resolve the operator's path-based guard list into the inode-keyed policy the
/// kernel map wants. Each path is stat()ed to (dev, ino); a path that cannot be
/// resolved (missing, permission, a dangling symlink) is SKIPPED with a warning —
/// the strictest-safe behaviour is to guard nothing for that entry rather than
/// guess an inode. When two entries resolve to the SAME inode (e.g. a path and a
/// hardlink to it) the later entry wins, which a warning notes.
///
/// Returned map is ordered (BTreeMap) purely for deterministic reconciliation and
/// testable output. The (dev, ino) tuple is the key; `loader.rs` turns it into an
/// `InodeKey` when it writes the kernel map.
#[allow(dead_code)] // legacy entry point kept for callers and tests; main uses resolve_with
pub fn resolve(files: &[GuardedFile]) -> BTreeMap<(u64, u64), GuardPolicy> {
    resolve_with(files, &[])
}

/// Resolve BOTH enforcement policies and metadata-only sensitive-file policies
/// into one kernel map. A sensitive entry with the same `(dev, ino)` as a guarded
/// entry MERGES its observe mask into that entry instead of replacing the deny
/// policy: observation must never weaken or create enforcement.
pub fn resolve_with(
    files: &[GuardedFile],
    sensitive: &[SensitiveFile],
) -> BTreeMap<(u64, u64), GuardPolicy> {
    let mut out: BTreeMap<(u64, u64), GuardPolicy> = BTreeMap::new();
    // R45-T1-03: Capture pass-1 resolved (dev, ino) identities for guarded files
    // and authorized_exe binaries so passes 2 and 3 reuse the exact pass-1 inode
    // instead of re-statting paths by string (eliminating 3-pass TOCTOU).
    let mut resolved_leaves: Vec<(&str, (u64, u64))> = Vec::with_capacity(files.len());
    let mut resolved_exes: Vec<(&str, (u64, u64))> = Vec::new();
    for g in files {
        let meta = match stat_regular_nofollow(&g.path) {
            Ok(m) => {
                // Resolved again: if it was missing on an earlier tick, a later
                // disappearance is a new event worth a new warning.
                warned(&WARNED_MISSING).remove(&format!("enforce:{}", g.path));
                m
            }
            Err(e) => {
                let key = format!("enforce:{}", g.path);
                if warned(&WARNED_MISSING).insert(key) {
                    log::warn!(
                        "enforce: guarded file {:?} could not be resolved ({e}); not guarding it",
                        g.path
                    );
                }
                continue;
            }
        };
        let dev = to_kernel_dev(meta.st_dev());
        let ino = meta.st_ino();
        resolved_leaves.push((g.path.as_str(), (dev, ino)));
        let mut flags = g.flags();
        let (authorized_exe_dev, authorized_exe_ino) = if let Some(ref exe_path) = g.authorized_exe
        {
            flags |= WARDEN_GUARD_REQUIRE_EXE;
            match stat_regular_nofollow(exe_path) {
                Ok(em) => {
                    let cur_dev = to_kernel_dev(em.st_dev());
                    let cur_ino = em.st_ino();
                    resolved_exes.push((exe_path.as_str(), (cur_dev, cur_ino)));
                    // W8-HI-03: Pin initial (dev, ino, sha256) of every authorized_exe.
                    // On periodic refresh ticks, refuse to auto-pin a replaced binary and
                    // fail closed (0, 0) with a Critical self-tamper error.
                    match verify_or_pin_authorized_exe(exe_path, cur_dev, cur_ino) {
                        Ok(()) => (cur_dev, cur_ino),
                        Err(reason) => {
                            log::error!(
                                "endpoint:self_tamper: authorized_exe {:?} for {:?} drifted ({}); refusing re-pin (fail-closed 0,0)",
                                exe_path,
                                g.path,
                                reason
                            );
                            (0u64, 0u64)
                        }
                    }
                }
                Err(e) => {
                    log::error!(
                        "enforce: authorized_exe {:?} for guarded file {:?} could not be resolved ({e}); failing closed (0, 0) so no binary matches",
                        exe_path,
                        g.path
                    );
                    (0u64, 0u64)
                }
            }
        } else {
            (0u64, 0u64)
        };
        let policy = GuardPolicy {
            authorized_uid: g.authorized_uid,
            deny_intents: g.deny_mask(),
            flags,
            observe_intents: 0,
            authorized_exe_dev,
            authorized_exe_ino,
        };
        // A guarded file that denies NOTHING (empty/unknown deny list) can never
        // block and only adds hot-path lookups; warn but still install it so its
        // shadow records surface (an operator may be probing what an access looks
        // like before choosing a deny mask).
        if policy.deny_intents == 0 {
            if warned(&WARNED_EMPTY_DENY).insert(format!("enforce:{}", g.path)) {
                log::warn!(
                    "enforce: guarded file {:?} has an empty deny mask — it will emit \
                     access records but never deny; set `deny = [\"read\",\"write\"]`",
                    g.path
                );
            }
        } else {
            warned(&WARNED_EMPTY_DENY).remove(&format!("enforce:{}", g.path));
        }
        match out.get_mut(&(dev, ino)) {
            Some(existing) => {
                let same_owner = existing.authorized_uid == policy.authorized_uid;
                if !same_owner {
                    // The numeric uids are deliberately not logged here: CodeQL
                    // classifies a uid written to a log as cleartext sensitive
                    // data, and the actionable fact — a duplicate rule pins a
                    // different owner — does not need the values to be debuggable.
                    log::error!(
                        "enforce: guarded file {:?} (dev={dev}, ino={ino}) conflicts on \
                         authorized_uid (failing closed: clearing allow_root and pinning unmatchable uid); \
                         resolve duplicate rules",
                        g.path
                    );
                    // Fail closed: neither conflicting owner is authorized until resolved.
                    existing.authorized_uid = u32::MAX;
                    existing.flags &= !WARDEN_GUARD_ALLOW_ROOT;
                } else {
                    log::warn!(
                        "enforce: guarded file {:?} resolves to an inode already guarded \
                         (dev={dev}, ino={ino}); merging deny masks (strictest allow_root applies)",
                        g.path
                    );
                }
                existing.deny_intents |= policy.deny_intents;
                let existing_pins = existing.flags & WARDEN_GUARD_REQUIRE_EXE != 0;
                let policy_pins = policy.flags & WARDEN_GUARD_REQUIRE_EXE != 0;
                // Strictest-wins for root bypass: only permit allow_root when BOTH rules do (M-5).
                let allow_root_both = (existing.flags & policy.flags) & WARDEN_GUARD_ALLOW_ROOT;
                existing.flags =
                    ((existing.flags | policy.flags) & !WARDEN_GUARD_ALLOW_ROOT) | allow_root_both;
                // Binary-inode pinning is per-rule. If either rule pins an exe, the
                // merged policy must pin one too. Two DIFFERENT pins cannot both be
                // authorised, so fail closed ((0,0) matches no binary) rather than
                // silently keep whichever rule was seen first.
                if existing_pins || policy_pins {
                    let same_pin = !existing_pins
                        || !policy_pins
                        || (existing.authorized_exe_dev == policy.authorized_exe_dev
                            && existing.authorized_exe_ino == policy.authorized_exe_ino);
                    if !same_pin {
                        log::error!(
                            "enforce: guarded file {:?} (dev={dev}, ino={ino}) has conflicting \
                             authorized_exe rules; no single binary can satisfy both, so the \
                             merged policy fails closed and denies every actor",
                            g.path
                        );
                        existing.authorized_exe_dev = 0;
                        existing.authorized_exe_ino = 0;
                    } else if policy_pins && !existing_pins {
                        existing.authorized_exe_dev = policy.authorized_exe_dev;
                        existing.authorized_exe_ino = policy.authorized_exe_ino;
                    }
                    existing.flags |= WARDEN_GUARD_REQUIRE_EXE;
                }
            }
            None => {
                out.insert((dev, ino), policy);
            }
        }
    }

    // Sensitive files are OBSERVE-ONLY by construction: deny_intents stays 0 and
    // ALLOW_ROOT is set so the authorized-actor short circuit cannot suppress an
    // observation. No value from this loop can produce a -EPERM in the kernel.
    // WARDEN-V6-03 / W8-H03: Pin non-root ancestor directory inodes of enforced
    // files with WARDEN_GUARD_DIR_NO_RENAME, propagating WARDEN_GUARD_REQUIRE_EXE
    // + authorized_exe_dev/ino from the resolved leaf policy and merging shared
    // ancestors by strictest intersection (never first-wins or_insert).
    for &(leaf_path, leaf_key) in &resolved_leaves {
        let leaf_pol = match out.get(&leaf_key).copied() {
            Some(pol) => pol,
            None => continue,
        };
        let dir_pol = GuardPolicy {
            authorized_uid: leaf_pol.authorized_uid,
            deny_intents: crate::config::WARDEN_INTENT_WRITE,
            flags: (leaf_pol.flags & (WARDEN_GUARD_ALLOW_ROOT | WARDEN_GUARD_REQUIRE_EXE))
                | WARDEN_GUARD_DIR_NO_RENAME,
            observe_intents: 0,
            authorized_exe_dev: leaf_pol.authorized_exe_dev,
            authorized_exe_ino: leaf_pol.authorized_exe_ino,
        };
        for anc_key in stat_ancestor_dirs_nofollow(leaf_path) {
            match out.get_mut(&anc_key) {
                Some(existing) => {
                    existing.deny_intents |= dir_pol.deny_intents;
                    // Strictest-wins for allow_root: keep only when BOTH rules permit root.
                    let allow_root_both =
                        (existing.flags & dir_pol.flags) & WARDEN_GUARD_ALLOW_ROOT;
                    existing.flags = ((existing.flags | dir_pol.flags) & !WARDEN_GUARD_ALLOW_ROOT)
                        | allow_root_both
                        | WARDEN_GUARD_DIR_NO_RENAME;
                    // Conflicting UIDs on a shared ancestor fail closed (u32::MAX matches nobody).
                    if existing.authorized_uid != dir_pol.authorized_uid {
                        existing.authorized_uid = u32::MAX;
                    }
                    // Propagate exe pinning; conflicting pins fail closed ((0, 0)).
                    let existing_pins = existing.flags & WARDEN_GUARD_REQUIRE_EXE != 0;
                    let policy_pins = dir_pol.flags & WARDEN_GUARD_REQUIRE_EXE != 0;
                    if existing_pins || policy_pins {
                        let same_pin = !existing_pins
                            || !policy_pins
                            || (existing.authorized_exe_dev == dir_pol.authorized_exe_dev
                                && existing.authorized_exe_ino == dir_pol.authorized_exe_ino);
                        if !same_pin {
                            existing.authorized_exe_dev = 0;
                            existing.authorized_exe_ino = 0;
                        } else if policy_pins && !existing_pins {
                            existing.authorized_exe_dev = dir_pol.authorized_exe_dev;
                            existing.authorized_exe_ino = dir_pol.authorized_exe_ino;
                        }
                        existing.flags |= WARDEN_GUARD_REQUIRE_EXE;
                    }
                }
                None => {
                    out.insert(anc_key, dir_pol);
                }
            }
        }
    }
    // W8-HI-03: Auto-guard every configured `authorized_exe` binary (WRITE/UNLINK/RENAME/
    // SETATTR deny) and its non-root ancestor directories (`DIR_NO_RENAME`) so an attacker
    // cannot replace an authorized executable or swap its parent directory.
    for &(exe_path, exe_key) in &resolved_exes {
        {
            let exe_guard = GuardPolicy {
                authorized_uid: u32::MAX, // W8-HI-03: deny even uid=0 root from modifying pinned authorized_exe
                deny_intents: crate::config::WARDEN_INTENT_WRITE,
                flags: 0,
                observe_intents: 0,
                authorized_exe_dev: 0,
                authorized_exe_ino: 0,
            };
            match out.get_mut(&exe_key) {
                Some(existing) => {
                    // W8-HI-03 fail-closed: auto-guarding an executable must also
                    // clear any prior authorized_uid grant, otherwise an existing
                    // guard policy for the same inode would keep authorizing its
                    // app uid to rewrite the pinned binary.
                    existing.authorized_uid = u32::MAX;
                    existing.deny_intents |= crate::config::WARDEN_INTENT_WRITE;
                    existing.flags &= !WARDEN_GUARD_ALLOW_ROOT;
                }
                None => {
                    out.insert(exe_key, exe_guard);
                }
            }
            let anc_pol = GuardPolicy {
                authorized_uid: u32::MAX, // W8-HI-03: deny even uid=0 root from renaming ancestor dirs
                deny_intents: crate::config::WARDEN_INTENT_WRITE,
                flags: WARDEN_GUARD_DIR_NO_RENAME,
                observe_intents: 0,
                authorized_exe_dev: 0,
                authorized_exe_ino: 0,
            };
            for anc_key in stat_ancestor_dirs_nofollow(exe_path) {
                match out.get_mut(&anc_key) {
                    Some(existing) => {
                        // W8-HI-03 fail-closed, same as the pinned binary itself:
                        // the directory ancestor's prior authorized_uid must not
                        // keep permitting an app uid to rename it away.
                        existing.authorized_uid = u32::MAX;
                        existing.deny_intents |= crate::config::WARDEN_INTENT_WRITE;
                        existing.flags &= !WARDEN_GUARD_ALLOW_ROOT;
                        existing.flags |= WARDEN_GUARD_DIR_NO_RENAME;
                    }
                    None => {
                        out.insert(anc_key, anc_pol);
                    }
                }
            }
        }
    }

    for s in sensitive {
        let meta = match stat_regular_nofollow(&s.path) {
            Ok(m) => {
                warned(&WARNED_MISSING).remove(&format!("sensitive:{}", s.path));
                m
            }
            Err(e) => {
                let key = format!("sensitive:{}", s.path);
                if warned(&WARNED_MISSING).insert(key) {
                    log::warn!(
                        "credential_detection: sensitive file {:?} could not be resolved ({e}); \
                         no access will be observed for it",
                        s.path
                    );
                }
                continue;
            }
        };
        let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());
        let observe_intents = s.intent_mask();
        match out.get_mut(&key) {
            Some(policy) => policy.observe_intents |= observe_intents,
            None => {
                out.insert(
                    key,
                    GuardPolicy {
                        authorized_uid: 0,
                        deny_intents: 0, // never denied by a sensitive-file rule
                        flags: WARDEN_GUARD_ALLOW_ROOT,
                        observe_intents,
                        authorized_exe_dev: 0,
                        authorized_exe_ino: 0,
                    },
                );
            }
        }
    }
    out
}

/// W7-01: Extract the cgroup v2 unified relative path from `/proc/self/cgroup`
/// contents (line starting with `0::`). Returns `None` for root cgroup (`/`)
/// or malformed paths so we never guard the host root cgroup.
pub fn parse_proc_cgroup_v2_path(contents: &str) -> Option<String> {
    for line in contents.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let rel = rel.trim();
            if rel.is_empty() || rel == "/" || rel.contains("..") || !rel.starts_with('/') {
                return None;
            }
            return Some(rel.to_string());
        }
    }
    None
}

/// R27-T3-02: Pure helper resolving Warden's leaf cgroup control files AND every
/// non-root ancestor slice's `cgroup.kill` / `cgroup.freeze` files from a relative
/// cgroup v2 path (e.g. `/system.slice/warden.service`).
pub fn cgroup_control_paths_for_rel(rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = rel.trim_end_matches('/');
    // Leaf cgroup controls (skip root cgroup `/sys/fs/cgroup` itself).
    if !trimmed.is_empty() && trimmed != "/" {
        let base = format!("/sys/fs/cgroup{trimmed}");
        for leaf in [
            "cgroup.kill",
            "cgroup.freeze",
            "cgroup.procs",
            "cgroup.threads",
            "pids.max",
            "memory.max",
        ] {
            out.push(format!("{base}/{leaf}"));
        }
        // Walk every non-root ancestor segment (e.g. `/system.slice`) and guard
        // `cgroup.kill` and `cgroup.freeze` so a privileged local attacker cannot
        // freeze or kill Warden via its parent slice.
        let mut cur = trimmed;
        while let Some(pos) = cur.rfind('/') {
            let parent = &cur[..pos];
            if parent.is_empty() || parent == "/" {
                break;
            }
            let anc_base = format!("/sys/fs/cgroup{parent}");
            out.push(format!("{anc_base}/cgroup.kill"));
            out.push(format!("{anc_base}/cgroup.freeze"));
            cur = parent;
        }
    }
    out
}

/// W7-01 / W8-01 / W8-04 / R27-T3-02: Resolve Warden's own cgroup v2 control
/// file paths (leaf + non-root ancestor slices) from `/proc/self/cgroup`.
pub fn self_cgroup_control_paths() -> Vec<String> {
    let Ok(proc_cg) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Vec::new();
    };
    let Some(rel) = parse_proc_cgroup_v2_path(&proc_cg) else {
        return Vec::new();
    };
    cgroup_control_paths_for_rel(&rel)
}

/// W7-01 / W8-01: Auto-guard Warden's own cgroup v2 `cgroup.kill`, `cgroup.freeze`,
/// and `cgroup.procs` control files (allowing host PID 1 + Warden itself via
/// `WARDEN_GUARD_ALLOW_INIT`).
pub fn enroll_self_cgroup_control_guards(
    out: &mut std::collections::BTreeMap<(u64, u64), GuardPolicy>,
) {
    for path in self_cgroup_control_paths() {
        if let Ok(meta) = stat_regular_nofollow(&path) {
            let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());
            match out.get_mut(&key) {
                Some(existing) => {
                    existing.authorized_uid = u32::MAX;
                    existing.deny_intents |= crate::config::WARDEN_INTENT_WRITE;
                    existing.flags =
                        (existing.flags & !WARDEN_GUARD_ALLOW_ROOT) | WARDEN_GUARD_ALLOW_INIT;
                }
                None => {
                    out.insert(
                        key,
                        GuardPolicy {
                            authorized_uid: u32::MAX,
                            deny_intents: crate::config::WARDEN_INTENT_WRITE,
                            flags: WARDEN_GUARD_ALLOW_INIT,
                            observe_intents: 0,
                            authorized_exe_dev: 0,
                            authorized_exe_ino: 0,
                        },
                    );
                }
            }
        }
    }
}

type PinnedExeFingerprint = (u64, u64, [u8; 32]);
type PinnedAuthorizedExes =
    std::sync::Mutex<std::collections::HashMap<String, PinnedExeFingerprint>>;

static PINNED_AUTHORIZED_EXES: std::sync::OnceLock<PinnedAuthorizedExes> =
    std::sync::OnceLock::new();

const MAX_AUTHORIZED_EXE_HASH_BYTES: u64 = 256 * 1024 * 1024;

fn sha256_regular_nofollow(path: &str) -> std::io::Result<((u64, u64), [u8; 32])> {
    use std::io::Read;
    let (opath_fd, meta) = open_regular_nofollow_fd(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "authorized_exe is not a regular file",
        ));
    }
    let dev_ino = (to_kernel_dev(meta.st_dev()), meta.st_ino());
    // Re-open the already-validated O_PATH descriptor via /proc/self/fd/<n>
    // so we read the exact pinned inode without any TOCTOU symlink traversal.
    let mut file = File::open(format!("/proc/self/fd/{}", opath_fd.as_raw_fd()))?;
    let mut hasher = crate::hmac::Sha256Hasher::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_AUTHORIZED_EXE_HASH_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "authorized_exe exceeds maximum hash read limit",
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((dev_ino, hasher.finalize()))
}

/// W8-HI-03 / R15-M-03: Pin the initial `(dev, ino, sha256)` of an `authorized_exe`
/// binary on first observation and reject any subsequent silent replacement or
/// `(dev, ino)` swap between lstat and hash read.
pub fn verify_or_pin_authorized_exe(path: &str, dev: u64, ino: u64) -> Result<(), String> {
    let ((actual_dev, actual_ino), digest) = sha256_regular_nofollow(path)
        .map_err(|e| format!("failed to hash authorized_exe {path:?}: {e}"))?;
    if actual_dev != dev || actual_ino != ino {
        return Err(format!(
            "inode changed between stat and hash from ({dev},{ino}) to ({actual_dev},{actual_ino})"
        ));
    }
    let map = PINNED_AUTHORIZED_EXES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    match guard.get(path) {
        Some(&(p_dev, p_ino, p_digest)) => {
            if p_dev != dev || p_ino != ino || p_digest != digest {
                return Err(format!(
                    "inode/digest changed from ({p_dev},{p_ino}) to ({dev},{ino})"
                ));
            }
            Ok(())
        }
        None => {
            guard.insert(path.to_string(), (dev, ino, digest));
            Ok(())
        }
    }
}

/// W8-HI-03: Explicitly clear pinned `authorized_exe` digests ONLY during an
/// authorized operator/signed SIGHUP configuration reload.
pub fn reset_authorized_exe_pins_for_reload() {
    if let Some(map) = PINNED_AUTHORIZED_EXES.get() {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

/// R39-T3-05: Snapshot the pinned `authorized_exe` digests before clearing them
/// on SIGHUP so they can be restored atomically if `sync_guarded_inodes` fails.
pub fn snapshot_authorized_exe_pins() -> std::collections::HashMap<String, (u64, u64, [u8; 32])> {
    PINNED_AUTHORIZED_EXES
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

/// R39-T3-05: Restore previously snapped `authorized_exe` pins after a failed
/// SIGHUP `sync_guarded_inodes` so the old pins remain enforced.
pub fn restore_authorized_exe_pins(
    snapshot: std::collections::HashMap<String, (u64, u64, [u8; 32])>,
) {
    let map = PINNED_AUTHORIZED_EXES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    *guard = snapshot;
}

/// W8-HI-10: Enroll ransomware canary / watched absolute paths as observe-only
/// WRITE/SETATTR inodes (`observe_intents = WARDEN_INTENT_WRITE`) so in-place
/// `O_RDWR`/`pwrite`/`ftruncate` encryption triggers `WARDEN_ACCESS_OBSERVED`
/// telemetry even without `rename`/`unlink`.
pub fn enroll_canary_observe_inodes(
    out: &mut std::collections::BTreeMap<(u64, u64), GuardPolicy>,
    canary_paths: &[String],
) {
    for path in canary_paths {
        if !path.starts_with('/') {
            continue;
        }
        if let Ok(meta) = stat_regular_nofollow(path) {
            let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());
            match out.get_mut(&key) {
                Some(existing) => {
                    existing.observe_intents |= crate::config::WARDEN_INTENT_WRITE;
                }
                None => {
                    out.insert(
                        key,
                        GuardPolicy {
                            authorized_uid: 0,
                            deny_intents: 0,
                            flags: WARDEN_GUARD_ALLOW_ROOT,
                            observe_intents: crate::config::WARDEN_INTENT_WRITE,
                            authorized_exe_dev: 0,
                            authorized_exe_ino: 0,
                        },
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        WARDEN_GUARD_ALLOW_ROOT, WARDEN_INTENT_EXEC, WARDEN_INTENT_READ, WARDEN_INTENT_WRITE,
    };

    #[test]
    fn abi_struct_sizes_match_the_c_contract() {
        // warden_inode_key = two u64 = 16; warden_guard_policy = four u32 + two
        // u64 = 32. If these drift the kernel reads garbage keys/policies.
        assert_eq!(std::mem::size_of::<InodeKey>(), 16);
        assert_eq!(std::mem::size_of::<GuardPolicy>(), 32);
    }

    fn dm_status_response(flags: u32, targets: &[(&str, &str)]) -> Vec<u8> {
        let total = DM_IOCTL_HEADER_BYTES + 1024;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&DM_VERSION_MAJOR.to_ne_bytes());
        buf[12..16].copy_from_slice(&(total as u32).to_ne_bytes());
        buf[16..20].copy_from_slice(&(DM_IOCTL_HEADER_BYTES as u32).to_ne_bytes());
        buf[20..24].copy_from_slice(&(targets.len() as u32).to_ne_bytes());
        buf[DM_FLAGS_OFFSET..DM_FLAGS_OFFSET + 4].copy_from_slice(&flags.to_ne_bytes());
        let mut pos = DM_IOCTL_HEADER_BYTES;
        for (idx, (target_type, args)) in targets.iter().enumerate() {
            let next = if idx + 1 < targets.len() {
                (idx + 1) * 128usize
            } else {
                0
            };
            buf[pos + 20..pos + 24].copy_from_slice(&(next as u32).to_ne_bytes());
            let type_bytes = target_type.as_bytes();
            buf[pos + 24..pos + 24 + type_bytes.len()].copy_from_slice(type_bytes);
            let args_bytes = args.as_bytes();
            buf[pos + 40..pos + 40 + args_bytes.len()].copy_from_slice(args_bytes);
            pos += 128;
        }
        buf
    }

    #[test]
    fn dm_table_status_buffer_full_flag_is_not_an_empty_target_list() {
        let parsed = parse_dm_table_status_response(&dm_status_response(DM_BUFFER_FULL_FLAG, &[]))
            .expect("buffer-full response parses");
        assert_eq!(parsed, DmTableStatusResponse::BufferFull);

        // Even if fields are present beside the flag, the table is incomplete
        // and must not be trusted as a complete target list.
        let flagged = dm_status_response(DM_BUFFER_FULL_FLAG, &[("verity", "V")]);
        assert_eq!(
            parse_dm_table_status_response(&flagged).unwrap(),
            DmTableStatusResponse::BufferFull
        );

        let valid = dm_status_response(0, &[("verity", "V"), ("linear", "0")]);
        assert_eq!(
            parse_dm_table_status_response(&valid).unwrap(),
            DmTableStatusResponse::Targets(vec![
                DmTargetStatus {
                    target_type: "verity".into(),
                    status: Some('V'),
                },
                DmTargetStatus {
                    target_type: "linear".into(),
                    status: Some('0'),
                },
            ])
        );

        let three = dm_status_response(0, &[("verity", "V"), ("verity", "V"), ("linear", "0")]);
        assert_eq!(
            parse_dm_table_status_response(&three).unwrap(),
            DmTableStatusResponse::Targets(vec![
                DmTargetStatus {
                    target_type: "verity".into(),
                    status: Some('V'),
                },
                DmTargetStatus {
                    target_type: "verity".into(),
                    status: Some('V'),
                },
                DmTargetStatus {
                    target_type: "linear".into(),
                    status: Some('0'),
                },
            ])
        );
    }

    #[test]
    fn authorized_exe_pins_binary_inode_and_fails_closed_when_missing() {
        let dir = std::env::temp_dir();
        let secret = dir.join(format!("warden_guard_secret_{}.key", std::process::id()));
        let bin = dir.join(format!("warden_guard_bin_{}", std::process::id()));
        std::fs::write(&secret, b"secret").unwrap();
        std::fs::write(&bin, b"elf").unwrap();

        let rule_ok = GuardedFile {
            path: secret.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["read".into(), "write".into()],
            allow_root: false,
            authorized_exe: Some(bin.to_string_lossy().into_owned()),
        };
        let sec_meta = std::fs::metadata(&secret).unwrap();
        let sec_key = (to_kernel_dev(sec_meta.st_dev()), sec_meta.st_ino());
        let map_ok = resolve(&[rule_ok]);
        let pol_ok = map_ok.get(&sec_key).expect("policy resolved");
        assert_ne!(pol_ok.flags & WARDEN_GUARD_REQUIRE_EXE, 0);
        assert_ne!(pol_ok.authorized_exe_ino, 0);

        let rule_missing = GuardedFile {
            path: secret.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["read".into()],
            allow_root: false,
            authorized_exe: Some("/nonexistent/warden_missing_bin_99999".into()),
        };
        let map_fail = resolve(&[rule_missing]);
        let pol_fail = map_fail.get(&sec_key).expect("fail-closed policy");
        assert_ne!(pol_fail.flags & WARDEN_GUARD_REQUIRE_EXE, 0);
        assert_eq!(pol_fail.authorized_exe_dev, 0);
        assert_eq!(pol_fail.authorized_exe_ino, 0);

        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_file(&bin);
    }

    #[test]
    fn kernel_dev_encoding_round_trips_a_real_block_device() {
        // major 8, minor 2 (/dev/sda2). glibc st_dev = major<<8 | minor = 0x802.
        // Kernel s_dev = major<<20 | minor = 0x800002. The converter must map the
        // former to the latter — the whole reason the guard matches at all.
        let glibc_st_dev = (8u64 << 8) | 2;
        assert_eq!(to_kernel_dev(glibc_st_dev), (8u64 << 20) | 2);
    }

    #[test]
    fn kernel_dev_encoding_handles_a_large_minor_anon_dev() {
        // A pseudo-fs anonymous dev: major 0, minor 300 (> 8 bits). glibc splits
        // the minor across two fields; the kernel keeps it contiguous in the low
        // 20 bits. Both must survive the round-trip or overlayfs/tmpfs-backed
        // guarded files would never match.
        let major = 0u64;
        let minor = 300u64;
        let glibc_st_dev = (minor & 0xff) | (major << 8) | ((minor & !0xffu64) << 12);
        assert_eq!(to_kernel_dev(glibc_st_dev), (major << 20) | minor);
    }

    #[test]
    fn resolve_skips_a_missing_path_and_guards_nothing_for_it() {
        // A guarded file that doesn't exist must not fabricate an inode (which
        // could accidentally match a real file); it's dropped entirely.
        let files = vec![GuardedFile {
            path: "/nonexistent/warden/definitely-not-here.key".to_string(),
            authorized_uid: 991,
            deny: vec!["read".into(), "write".into()],
            allow_root: false,
            authorized_exe: None,
        }];
        assert!(resolve(&files).is_empty());
    }

    #[test]
    fn resolve_maps_a_real_file_to_its_inode_and_policy() {
        // Guard this test's own source-adjacent temp file: stat it ourselves, then
        // assert resolve() produced the same (dev, ino) key and the policy we asked
        // for. This pins the end-to-end path→inode→policy translation.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("warden-guard-test-{}", std::process::id()));
        std::fs::write(&path, b"secret").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let want_key = (to_kernel_dev(meta.st_dev()), meta.st_ino());

        let files = vec![GuardedFile {
            path: path.to_string_lossy().into_owned(),
            authorized_uid: 991,
            deny: vec!["read".into(), "write".into()],
            allow_root: true,
            authorized_exe: None,
        }];
        let resolved = resolve(&files);
        std::fs::remove_file(&path).ok();

        assert_eq!(
            resolved
                .values()
                .filter(|p| p.flags & WARDEN_GUARD_DIR_NO_RENAME == 0)
                .count(),
            1
        );
        assert!(
            resolved
                .values()
                .any(|p| p.flags & WARDEN_GUARD_DIR_NO_RENAME != 0),
            "WARDEN-V6-03: ancestor directory inode must be pinned with DIR_NO_RENAME"
        );
        let pol = resolved
            .get(&want_key)
            .expect("resolved to the stat'd inode");
        assert_eq!(pol.authorized_uid, 991);
        assert_eq!(pol.deny_intents, WARDEN_INTENT_READ | WARDEN_INTENT_WRITE);
        assert_eq!(pol.flags, WARDEN_GUARD_ALLOW_ROOT);
        assert_eq!(pol.observe_intents, 0);
    }

    #[test]
    fn sensitive_files_are_observed_without_any_denial() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("warden-sensitive-test-{}", std::process::id()));
        std::fs::write(&path, b"metadata only").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());

        let resolved = resolve_with(
            &[],
            &[SensitiveFile {
                path: path.to_string_lossy().into_owned(),
                intents: vec!["read".into(), "exec".into()],
                label: "test".into(),
            }],
        );
        std::fs::remove_file(&path).ok();

        let policy = resolved.get(&key).expect("sensitive inode installed");
        assert_eq!(policy.deny_intents, 0, "sensitive policy must never deny");
        assert_eq!(
            policy.observe_intents,
            WARDEN_INTENT_READ | WARDEN_INTENT_EXEC
        );
    }

    #[test]
    fn sensitive_and_deny_policies_on_one_inode_merge_without_losing_denial() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("warden-both-test-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());

        let resolved = resolve_with(
            &[GuardedFile {
                path: path.to_string_lossy().into_owned(),
                authorized_uid: 991,
                deny: vec!["write".into()],
                allow_root: false,
                authorized_exe: None,
            }],
            &[SensitiveFile {
                path: path.to_string_lossy().into_owned(),
                intents: vec!["read".into()],
                label: "test".into(),
            }],
        );
        std::fs::remove_file(&path).ok();

        let policy = resolved.get(&key).expect("merged inode installed");
        assert_eq!(policy.deny_intents, WARDEN_INTENT_WRITE);
        assert_eq!(policy.observe_intents, WARDEN_INTENT_READ);
        assert_eq!(policy.authorized_uid, 991);
    }

    #[test]
    fn duplicate_guarded_inode_rules_intersect_allow_root_and_preserve_first_uid() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("warden-m5-test-{}", std::process::id()));
        std::fs::write(&path, b"secret").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());

        let resolved = resolve_with(
            &[
                GuardedFile {
                    path: path.to_string_lossy().into_owned(),
                    authorized_uid: 991,
                    deny: vec!["read".into()],
                    allow_root: false,
                    authorized_exe: None,
                },
                GuardedFile {
                    path: path.to_string_lossy().into_owned(),
                    authorized_uid: 1000,
                    deny: vec!["exec".into()],
                    allow_root: true,
                    authorized_exe: None,
                },
            ],
            &[],
        );
        std::fs::remove_file(&path).ok();

        let pol = resolved.get(&key).expect("inode must be installed");
        // R8-M-16: Conflicting duplicate authorized_uid rules must fail closed (u32::MAX).
        assert_eq!(pol.authorized_uid, u32::MAX);
        assert_eq!(pol.flags & WARDEN_GUARD_ALLOW_ROOT, 0);
        assert_eq!(pol.deny_intents, WARDEN_INTENT_READ | WARDEN_INTENT_EXEC);
    }

    #[test]
    fn duplicate_rules_merge_or_fail_closed_the_authorized_exe_pin() {
        let dir = std::env::temp_dir();
        let suffix = std::process::id();
        let secret = dir.join(format!("warden-exe-merge-secret-{suffix}"));
        let bin_a = dir.join(format!("warden-exe-merge-a-{suffix}"));
        let bin_b = dir.join(format!("warden-exe-merge-b-{suffix}"));
        std::fs::write(&secret, b"secret").unwrap();
        std::fs::write(&bin_a, b"a").unwrap();
        std::fs::write(&bin_b, b"b").unwrap();
        let meta = std::fs::metadata(&secret).unwrap();
        let key = (to_kernel_dev(meta.st_dev()), meta.st_ino());
        let rule = |exe: Option<&std::path::Path>| GuardedFile {
            path: secret.to_string_lossy().into_owned(),
            authorized_uid: 1000,
            deny: vec!["read".into()],
            allow_root: false,
            authorized_exe: exe.map(|p| p.to_string_lossy().into_owned()),
        };

        // One rule pins A, the other does not: the merged policy must still pin A.
        let merged = resolve(&[rule(Some(&bin_a)), rule(None)]);
        let pol = merged.get(&key).expect("inode installed");
        assert_ne!(pol.flags & WARDEN_GUARD_REQUIRE_EXE, 0);
        assert_ne!(pol.authorized_exe_ino, 0);

        // Two different pins cannot both be satisfied: fail closed to (0,0).
        let conflict = resolve(&[rule(Some(&bin_a)), rule(Some(&bin_b))]);
        let pol = conflict.get(&key).expect("inode installed");
        assert_ne!(pol.flags & WARDEN_GUARD_REQUIRE_EXE, 0);
        assert_eq!(pol.authorized_exe_dev, 0);
        assert_eq!(pol.authorized_exe_ino, 0);

        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_file(&bin_a);
        let _ = std::fs::remove_file(&bin_b);
    }

    #[test]
    fn wave2_verify_or_pin_rejects_dev_ino_mismatch() {
        let p = std::env::temp_dir().join(format!("warden-guard-w2-{}", std::process::id()));
        std::fs::write(&p, b"binary-content").unwrap();
        let meta = stat_regular_nofollow(p.to_str().unwrap()).unwrap();
        let dev = to_kernel_dev(meta.st_dev());
        let ino = meta.st_ino();
        let err = verify_or_pin_authorized_exe(p.to_str().unwrap(), dev, ino.wrapping_add(1))
            .expect_err("must reject mismatched (dev, ino)");
        assert!(err.contains("inode changed between stat and hash"));
        let _ = std::fs::remove_file(&p);
    }
}

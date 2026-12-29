//! binary_provenance.rs — Binary Provenance, Execution Trust & Supply-Chain
//! Integrity Engine for Warden.
//!
//! Moves Warden beyond "what command ran" to "exactly what binary ran, where it
//! came from, whether its integrity holds, and whether its trust matches its
//! Process Lineage":
//! - Bounded inode-anchored Executable Hash Tracking (streaming SHA-256 + RFC 1321 MD5 for dpkg)
//! - Pure-Rust ELF64/ELF32 `NT_GNU_BUILD_ID` extraction (`PT_NOTE` / `SHT_NOTE`)
//! - Package Ownership & Integrity Verification (`dpkg` `/var/lib/dpkg/info/*.list` + `*.md5sums`, Alpine `apk`)
//! - File Permission, Ownership & Binary Replacement Drift Tracking
//! - SUID/SGID & File Capability (`security.capability` v2/v3 xattr) Inventory
//! - Library Loading Anomalies (`/proc/<pid>/maps`) & `LD_PRELOAD` / `LD_AUDIT` Abuse
//! - Kernel IMA (`security.ima` + `ascii_runtime_measurements`) & `fs-verity` (`FS_IOC_GETFLAGS`) Integration
//! - Binary Provenance ↔ Process Lineage Correlation

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;

use serde::Serialize;

use crate::detect::{Finding, FindingType, ProcessInfo, Severity};
use crate::hmac::{hex, Sha256Hasher};

/// Hard cap on executable bytes hashed (64 MiB) so giant binaries never stall the daemon.
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Bounded cache capacity for inode-anchored provenance records.
const MAX_PROVENANCE_CACHE: usize = 4096;
/// Bounded `/proc/<pid>/environ` read cap (64 KiB).
const MAX_ENVIRON_READ: usize = 64 * 1024;
/// Bounded `/proc/<pid>/maps` read cap (256 KiB).
const MAX_MAPS_READ: usize = 256 * 1024;
/// Bounded per-directory scan cap for SUID/SGID inventory.
// R28-T3-02: Raised from 4096 to 65536 (matching MAX_DPKG_MATCHED_FILES) so large /usr/bin directories never silently truncate.
const MAX_DIR_ENTRIES: usize = 65_536;

/// Linux `FS_IOC_GETFLAGS` (`_IOR('f', 1, long)` on x86_64/aarch64 = `0x80086601`).
#[cfg(target_os = "linux")]
const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601u32 as libc::Ioctl;
/// Linux `FS_VERITY_FL` inode flag (`0x00100000`).
#[cfg(target_os = "linux")]
const FS_VERITY_FL: libc::c_long = 0x0010_0000;

/// Trust tier assigned to an executed binary based on provenance & integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryTrustTier {
    /// Owned by a system package and verified by package digest and/or IMA/fs-verity.
    VerifiedPackage,
    /// Owned by a system package, no integrity mismatch detected.
    PackageOwned,
    /// Owned by a system package, but observed digest does NOT match package DB (trojanized).
    PackageIntegrityMismatch,
    /// Resides in a standard system binary path (`/usr/bin`, `/bin`, `/sbin`, …) with no package owner.
    UnpackagedSystemPath,
    /// Resides in a user-writable or ephemeral staging directory (`/tmp`, `/dev/shm`, `/var/tmp`, `/home`).
    UnpackagedStaging,
    /// Other local/custom binary (e.g., `/opt`, `/usr/local`) without package ownership.
    UnpackagedLocal,
    /// Binary could not be inspected (e.g., deleted or vanished).
    Unknown,
}

impl BinaryTrustTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifiedPackage => "verified_package",
            Self::PackageOwned => "package_owned",
            Self::PackageIntegrityMismatch => "package_integrity_mismatch",
            Self::UnpackagedSystemPath => "unpackaged_system_path",
            Self::UnpackagedStaging => "unpackaged_staging",
            Self::UnpackagedLocal => "unpackaged_local",
            Self::Unknown => "unknown",
        }
    }
}

/// Package integrity verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageIntegrityStatus {
    Verified,
    Mismatch,
    Unverified,
    Unowned,
}

/// Kernel IMA (Integrity Measurement Architecture) status for a binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImaStatus {
    VerifiedSignature,
    MeasuredMatch,
    DigestMismatch,
    XattrPresent,
    NotMeasured,
    Unsupported,
}

impl ImaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifiedSignature => "verified_signature",
            Self::MeasuredMatch => "measured_match",
            Self::DigestMismatch => "digest_mismatch",
            Self::XattrPresent => "xattr_present",
            Self::NotMeasured => "not_measured",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Linux `fs-verity` protection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FsVerityStatus {
    Enabled,
    Disabled,
    Unsupported,
}

/// Decoded Linux `security.capability` VFS extended attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileCapabilities {
    pub version: u8,
    pub effective: bool,
    pub permitted: u64,
    pub inheritable: u64,
    pub names: Vec<String>,
    pub has_dangerous: bool,
}

/// Security metadata snapshot of a file on disk for drift & SUID/cap tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileSecuritySnapshot {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub suid: bool,
    pub sgid: bool,
    pub file_caps: Option<FileCapabilities>,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub fs_verity_enabled: bool,
}

/// Everything about a file that, when unchanged, guarantees the SUID/SGID/cap
/// verdict and content hash from a previous inventory pass are still current.
///
/// `ctime` moves on any write, chmod, chown or xattr change, so a match means
/// the privilege bits, ownership, file capabilities and bytes are the same — the
/// pass can reuse the snapshot without opening the file. `dev`+`ino` stop a
/// replacement that preserved timestamps from inheriting the old verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScanSignature {
    dev: u64,
    ino: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl ScanSignature {
    fn of(meta: &fs::Metadata) -> Self {
        ScanSignature {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// The previous inventory answer for one path. `snapshot` is `None` for a file
/// that was inspected and found to carry no SUID/SGID bit and no capability, so
/// those files are not opened again either.
#[derive(Debug, Clone)]
struct SuidScanMemo {
    sig: ScanSignature,
    snapshot: Option<FileSecuritySnapshot>,
}

/// Complete provenance record for an executed binary.
#[derive(Debug, Clone, Serialize)]
pub struct BinaryProvenanceRecord {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub suid: bool,
    pub sgid: bool,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub elf_build_id: Option<String>,
    pub is_elf: bool,
    pub package_owner: Option<String>,
    pub package_integrity: PackageIntegrityStatus,
    pub file_caps: Option<FileCapabilities>,
    pub ima_status: ImaStatus,
    pub fs_verity: FsVerityStatus,
    pub trust_tier: BinaryTrustTier,
}

/// High-value provenance, loader-abuse, SUID/cap, or lineage-correlated alert.
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceAlert {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub path: String,
    pub trust_tier: BinaryTrustTier,
    pub lineage_risk: &'static str,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_owner: Option<String>,
}

/// Linker environment variable abuse finding (`LD_PRELOAD`, `LD_AUDIT`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkerAbuseHit {
    pub var_name: String,
    pub target: String,
    pub is_untrusted_path: bool,
}

/// Shared library mapping anomaly from `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LibraryMapAnomaly {
    pub kind: &'static str,
    pub mapped_path: String,
}

// ── 1. Pure-Rust ELF64/ELF32 NT_GNU_BUILD_ID Parser ─────────────────────────

/// Extract the GNU Build-ID (`NT_GNU_BUILD_ID`, type 3, name `"GNU\0"`) from
/// raw ELF bytes (supports ELF32/ELF64, little-endian and big-endian).
pub fn parse_elf_build_id(buf: &[u8]) -> Option<String> {
    if buf.len() < 52 || &buf[0..4] != b"\x7fELF" {
        return None;
    }
    let class = buf[4]; // 1 = ELF32, 2 = ELF64
    let data = buf[5]; // 1 = LE, 2 = BE
    if (class != 1 && class != 2) || (data != 1 && data != 2) {
        return None;
    }
    let le = data == 1;

    let read_u16 = |off: usize| -> Option<u16> {
        let b: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };

    // Walk Program Headers for PT_NOTE (p_type == 4)
    let (phoff, phentsize, phnum) = if class == 2 {
        if buf.len() < 64 {
            return None;
        }
        (
            usize::try_from(read_u64(32)?).ok()?,
            read_u16(54)? as usize,
            read_u16(56)? as usize,
        )
    } else {
        (
            usize::try_from(read_u32(28)?).ok()?,
            read_u16(42)? as usize,
            read_u16(44)? as usize,
        )
    };

    if phentsize >= 32 && phnum > 0 && phnum <= 256 {
        for i in 0..phnum {
            let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
            let p_type = read_u32(off)?;
            if p_type != 4 {
                continue; // PT_NOTE == 4
            }
            let (n_off, n_size) = if class == 2 {
                (
                    usize::try_from(read_u64(off.checked_add(8)?)?).ok()?,
                    usize::try_from(read_u64(off.checked_add(32)?)?).ok()?,
                )
            } else {
                (
                    usize::try_from(read_u32(off.checked_add(4)?)?).ok()?,
                    usize::try_from(read_u32(off.checked_add(16)?)?).ok()?,
                )
            };
            if let Some(note_slice) = buf.get(n_off..n_off.checked_add(n_size)?) {
                if let Some(id) = parse_gnu_build_id_note(note_slice, le) {
                    return Some(id);
                }
            }
        }
    }

    // Fallback: walk Section Headers for SHT_NOTE (sh_type == 7)
    let (shoff, shentsize, shnum) = if class == 2 {
        (
            usize::try_from(read_u64(40)?).ok()?,
            read_u16(58)? as usize,
            read_u16(60)? as usize,
        )
    } else {
        (
            usize::try_from(read_u32(32)?).ok()?,
            read_u16(46)? as usize,
            read_u16(48)? as usize,
        )
    };

    if shentsize >= 40 && shnum > 0 && shnum <= 512 {
        for i in 0..shnum {
            let off = shoff.checked_add(i.checked_mul(shentsize)?)?;
            let sh_type = read_u32(off.checked_add(4)?)?;
            if sh_type != 7 {
                continue; // SHT_NOTE == 7
            }
            let (n_off, n_size) = if class == 2 {
                (
                    usize::try_from(read_u64(off.checked_add(24)?)?).ok()?,
                    usize::try_from(read_u64(off.checked_add(32)?)?).ok()?,
                )
            } else {
                (
                    usize::try_from(read_u32(off.checked_add(16)?)?).ok()?,
                    usize::try_from(read_u32(off.checked_add(20)?)?).ok()?,
                )
            };
            if let Some(note_slice) = buf.get(n_off..n_off.saturating_add(n_size)) {
                if let Some(id) = parse_gnu_build_id_note(note_slice, le) {
                    return Some(id);
                }
            }
        }
    }

    None
}

fn parse_gnu_build_id_note(note: &[u8], le: bool) -> Option<String> {
    let mut pos = 0usize;
    while pos.saturating_add(12) <= note.len() {
        let namesz = read_u32_slice(note, pos, le)? as usize;
        let descsz = read_u32_slice(note, pos.checked_add(4)?, le)? as usize;
        let ntype = read_u32_slice(note, pos.checked_add(8)?, le)?;
        pos = pos.checked_add(12)?;

        let name_end = pos.checked_add(namesz)?;
        let name = note.get(pos..name_end)?;
        let name_aligned = align4(namesz)?;
        pos = pos.checked_add(name_aligned)?;

        let desc_end = pos.checked_add(descsz)?;
        let desc = note.get(pos..desc_end)?;
        let desc_aligned = align4(descsz)?;
        pos = pos.checked_add(desc_aligned)?;

        // NT_GNU_BUILD_ID == 3, name == "GNU\0"
        if ntype == 3
            && (name == b"GNU\0" || name == b"GNU")
            && !desc.is_empty()
            && desc.len() <= 64
        {
            return Some(hex(desc));
        }
    }
    None
}

fn read_u32_slice(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

/// Bounded on-disk ELF Build-ID reader (reads only header + note region, never whole file).
fn read_elf_info_from_file(file: &mut File) -> (bool, Option<String>) {
    let mut head = [0u8; 4096];
    let n = match file.read(&mut head) {
        Ok(n) if n >= 4 => n,
        _ => return (false, None),
    };
    if &head[0..4] != b"\x7fELF" {
        return (false, None);
    }
    if let Some(id) = parse_elf_build_id(&head[..n]) {
        return (true, Some(id));
    }
    // Read bounded prefix (up to 256 KiB) for binaries whose PT_NOTE sits past 4 KiB.
    if file.seek(SeekFrom::Start(0)).is_ok() {
        let mut prefix = vec![0u8; 262_144];
        let mut filled = 0usize;
        while filled < prefix.len() {
            match file.read(&mut prefix[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if filled > 0 {
            if let Some(id) = parse_elf_build_id(&prefix[..filled]) {
                return (true, Some(id));
            }
        }
    }
    (true, None)
}

// ── 2. Streaming SHA-256 + RFC 1321 MD5 (for dpkg md5sums verification) ─────

/// Minimal pure-Rust RFC 1321 MD5 hasher used strictly to verify Debian/Ubuntu
/// `/var/lib/dpkg/info/<pkg>.md5sums` entries without spawning `dpkg`.
#[derive(Debug, Clone)]
struct Md5Hasher {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Md5Hasher {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*word);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(Self::K[i])
                    .wrapping_add(m[g])
                    .rotate_left(Self::S[i]),
            );
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if input.len() < need {
                self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
                self.buf_len += input.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&input[..need]);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
            input = &input[need..];
        }
        let (chunks, rem) = input.as_chunks::<64>();
        for chunk in chunks {
            Self::compress(&mut self.state, chunk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let bitlen = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bitlen.to_le_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Hash a file in bounded 64 KiB chunks (both SHA-256 and MD5 in a single pass).
fn hash_file_streaming(file: &mut File, size: u64) -> Option<(String, String)> {
    if size > MAX_HASH_BYTES {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut sha = Sha256Hasher::new();
    let mut md5 = Md5Hasher::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_HASH_BYTES {
            return None;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
    }
    Some((hex(&sha.finalize()), hex(&md5.finalize())))
}

// ── 3. File Capabilities (`security.capability`), IMA & fs-verity ───────────

fn read_xattr_fd(fd: std::os::unix::io::RawFd, attr: &str) -> Option<Vec<u8>> {
    let c_attr = CString::new(attr).ok()?;
    let mut buf = vec![0u8; 512];
    // SAFETY: `fd` is a valid open descriptor, `c_attr` is NUL-terminated, and `buf` is valid for `buf.len()` bytes.
    let rc = unsafe {
        libc::fgetxattr(
            fd,
            c_attr.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if rc <= 0 {
        return None;
    }
    buf.truncate(rc as usize);
    Some(buf)
}

fn read_xattr_nofollow(path: &Path, attr: &str) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let c_attr = CString::new(attr).ok()?;
    let mut buf = vec![0u8; 512];
    // SAFETY: `c_path` and `c_attr` are valid NUL-terminated C strings; `buf` is valid for `buf.len()` bytes.
    let rc = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if rc <= 0 {
        return None;
    }
    buf.truncate(rc as usize);
    Some(buf)
}

/// Decode Linux VFS `security.capability` xattr (v1/v2/v3) into structured capabilities.
pub fn decode_vfs_cap_xattr(raw: &[u8]) -> Option<FileCapabilities> {
    if raw.len() < 12 {
        return None;
    }
    let magic_etc = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?);
    let version = ((magic_etc >> 24) & 0xFF) as u8;
    let effective = (magic_etc & 0x0000_0001) != 0;

    let (permitted, inheritable) = match version {
        1 if raw.len() >= 12 => {
            let p0 = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as u64;
            let i0 = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?) as u64;
            (p0, i0)
        }
        2 | 3 if raw.len() >= 20 => {
            let p0 = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as u64;
            let i0 = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?) as u64;
            let p1 = u32::from_le_bytes(raw.get(12..16)?.try_into().ok()?) as u64;
            let i1 = u32::from_le_bytes(raw.get(16..20)?.try_into().ok()?) as u64;
            (p0 | (p1 << 32), i0 | (i1 << 32))
        }
        _ => return None,
    };

    let combined = permitted | inheritable;
    let mut names = Vec::new();
    let mut has_dangerous = false;
    const DANGEROUS_BITS: &[(u32, &str)] = &[
        (1, "CAP_DAC_OVERRIDE"),
        (2, "CAP_DAC_READ_SEARCH"),
        (6, "CAP_SETGID"),
        (7, "CAP_SETUID"),
        (12, "CAP_NET_ADMIN"),
        (13, "CAP_NET_RAW"),
        (16, "CAP_SYS_MODULE"),
        (19, "CAP_SYS_PTRACE"),
        (21, "CAP_SYS_ADMIN"),
        (39, "CAP_BPF"),
    ];
    for &(bit, name) in DANGEROUS_BITS {
        if (combined & (1u64 << bit)) != 0 {
            names.push(name.to_string());
            has_dangerous = true;
        }
    }
    if names.is_empty() && combined != 0 {
        names.push(format!("cap_mask_0x{combined:x}"));
    }

    Some(FileCapabilities {
        version,
        effective,
        permitted,
        inheritable,
        names,
        has_dangerous,
    })
}

/// Inspect `security.capability` on an already-opened fd (TOCTOU-free).
fn read_file_capabilities_fd(fd: std::os::unix::io::RawFd) -> Option<FileCapabilities> {
    let raw = read_xattr_fd(fd, "security.capability")?;
    decode_vfs_cap_xattr(&raw)
}

/// Inspect `security.capability` on a path (never follows symlinks).
#[allow(dead_code)]
pub fn read_file_capabilities(path: &Path) -> Option<FileCapabilities> {
    let raw = read_xattr_nofollow(path, "security.capability")?;
    decode_vfs_cap_xattr(&raw)
}

/// Parse one line from `/sys/kernel/security/ima/ascii_runtime_measurements`
/// (supports `ima-ng` and `ima-sig` templates: `<pcr> <tmpl-hash> <tmpl> <algo>:<hex> <path>`).
pub fn parse_ima_measurement_line(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    let _pcr = parts.next()?;
    let _tmpl_hash = parts.next()?;
    let _tmpl = parts.next()?;
    let digest_field = parts.next()?;
    let path = parts.next()?;
    let (algo, hex_digest) = digest_field.split_once(':')?;
    // H-18: Only accept SHA-256 (64-hex-char) IMA digests so SHA-1 measurements
    // are never compared against SHA-256 hashes.
    if algo.eq_ignore_ascii_case("sha256")
        && hex_digest.len() == 64
        && hex_digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some((path.to_string(), hex_digest.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Check kernel IMA status (`security.ima` xattr + optional IMA runtime measurement table).
#[allow(dead_code)]
pub fn read_ima_status(
    path: &Path,
    observed_sha256: Option<&str>,
    ima_measurements: &HashMap<String, String>,
) -> ImaStatus {
    read_ima_status_with_fd(path, None, observed_sha256, ima_measurements)
}

fn read_ima_status_with_fd(
    path: &Path,
    fd: Option<std::os::unix::io::RawFd>,
    observed_sha256: Option<&str>,
    ima_measurements: &HashMap<String, String>,
) -> ImaStatus {
    let path_str = path.to_string_lossy();
    if let Some(expected) = ima_measurements.get(path_str.as_ref()) {
        if let Some(obs) = observed_sha256 {
            return if obs.eq_ignore_ascii_case(expected) {
                ImaStatus::MeasuredMatch
            } else {
                ImaStatus::DigestMismatch
            };
        }
        // WRD-05: Never return `MeasuredMatch` without comparing hashes (e.g.
        // when the binary exceeded `MAX_HASH_BYTES` and `observed_sha256` is None).
        return ImaStatus::NotMeasured;
    }

    let xattr = match fd {
        Some(raw_fd) => read_xattr_fd(raw_fd, "security.ima"),
        None => read_xattr_nofollow(path, "security.ima"),
    };
    if let Some(raw) = xattr {
        // H-18: Reading `security.ima` from userspace only proves an xattr blob
        // is present (0x03 = EVM_IMA_XATTR_DIGSIG, 0x04 = IMA_XATTR_DIGEST_NG);
        // without cryptographic verification against the kernel IMA keyring,
        // never promote a raw 0x03 header byte to `VerifiedSignature`.
        let _ = raw.first();
        return ImaStatus::XattrPresent;
    }

    if ima_measurements.is_empty() && !Path::new("/sys/kernel/security/ima").exists() {
        ImaStatus::Unsupported
    } else {
        ImaStatus::NotMeasured
    }
}

/// Query Linux `fs-verity` inode flag via `FS_IOC_GETFLAGS` on an open fd.
#[cfg(target_os = "linux")]
fn read_fs_verity_status(file: &File) -> FsVerityStatus {
    // M-11: Linux `vfs_fileattr_get` writes a 32-bit `c_int` to user space for
    // `FS_IOC_GETFLAGS` despite the historical `_IOR('f', 1, long)` encoding.
    let mut flags: libc::c_int = 0;
    // SAFETY: `file.as_raw_fd()` is an open regular file descriptor; kernel writes one `c_int`.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) };
    if rc != 0 {
        return FsVerityStatus::Unsupported;
    }
    if (flags as libc::c_long & FS_VERITY_FL) != 0 {
        FsVerityStatus::Enabled
    } else {
        FsVerityStatus::Disabled
    }
}

#[cfg(not(target_os = "linux"))]
fn read_fs_verity_status(_file: &File) -> FsVerityStatus {
    FsVerityStatus::Unsupported
}

// ── 4. Package Ownership & Integrity Index (`dpkg` & `apk`) ─────────────────

#[derive(Debug, Clone)]
struct PackageFileEntry {
    package: String,
    expected_md5: Option<String>,
    expected_sha256: Option<String>,
}

/// Read-only in-memory index mapping canonical executable paths to owning OS
/// packages and expected cryptographic digests (populated from `dpkg` / `apk`).
#[derive(Debug, Default)]
pub struct PackageIndex {
    entries: HashMap<String, PackageFileEntry>,
}

impl PackageIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Populate from host package databases (`dpkg` on Debian/Ubuntu, `apk` on Alpine).
    /// Bounded and fault-tolerant: never spawns subprocesses or fails startup.
    pub fn load_host_defaults() -> Self {
        let mut idx = Self::new();
        let dpkg_info = Path::new("/var/lib/dpkg/info");
        if dpkg_info.is_dir() {
            idx.load_dpkg_dir(dpkg_info);
        }
        let apk_db = Path::new("/lib/apk/db/installed");
        if apk_db.is_file() {
            if let Ok(text) = fs::read_to_string(apk_db) {
                idx.load_apk_installed_text(&text);
            }
        }
        idx
    }

    /// Register a package-owned file explicitly (useful for custom packs & unit tests).
    #[allow(dead_code)]
    pub fn insert_package_file(
        &mut self,
        path: &str,
        package: &str,
        expected_md5: Option<&str>,
        expected_sha256: Option<&str>,
    ) {
        self.entries.insert(
            path.to_string(),
            PackageFileEntry {
                package: package.to_string(),
                expected_md5: expected_md5.map(|s| s.to_ascii_lowercase()),
                expected_sha256: expected_sha256.map(|s| s.to_ascii_lowercase()),
            },
        );
    }

    /// Load executable paths and MD5 digests from `/var/lib/dpkg/info`.
    pub fn load_dpkg_dir(&mut self, dir: &Path) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        // WARDEN-V6-17: Filter `.list` / `.md5sums` BEFORE applying a higher cap
        // (65,536 matched files) so hosts with 1,200+ packages are not silently truncated.
        const MAX_DPKG_MATCHED_FILES: usize = 65_536;
        let mut list_files = Vec::new();
        let mut md5_files = Vec::new();
        let mut truncated = false;
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".list") {
                if list_files.len() + md5_files.len() >= MAX_DPKG_MATCHED_FILES {
                    truncated = true;
                    break;
                }
                list_files.push((name.trim_end_matches(".list").to_string(), p));
            } else if name.ends_with(".md5sums") {
                if list_files.len() + md5_files.len() >= MAX_DPKG_MATCHED_FILES {
                    truncated = true;
                    break;
                }
                md5_files.push((name.trim_end_matches(".md5sums").to_string(), p));
            }
        }
        if truncated {
            log::warn!(
                "binary_provenance: dpkg metadata directory exceeded {MAX_DPKG_MATCHED_FILES} .list/.md5sums files; package index may be incomplete"
            );
        }

        for (pkg, p) in list_files {
            let Ok(text) = fs::read_to_string(p) else {
                continue;
            };
            for line in text.lines() {
                let path = line.trim();
                if is_tracked_executable_prefix(path) {
                    self.entries
                        .entry(path.to_string())
                        .or_insert_with(|| PackageFileEntry {
                            package: pkg.clone(),
                            expected_md5: None,
                            expected_sha256: None,
                        });
                }
            }
        }

        for (pkg, p) in md5_files {
            let Ok(text) = fs::read_to_string(p) else {
                continue;
            };
            for line in text.lines() {
                let Some((digest, rel)) = line.split_once(char::is_whitespace) else {
                    continue;
                };
                let full = format!("/{}", rel.trim().trim_start_matches('/'));
                if is_tracked_executable_prefix(&full) && digest.len() == 32 {
                    let e = self
                        .entries
                        .entry(full)
                        .or_insert_with(|| PackageFileEntry {
                            package: pkg.clone(),
                            expected_md5: None,
                            expected_sha256: None,
                        });
                    e.expected_md5 = Some(digest.to_ascii_lowercase());
                }
            }
        }
    }

    /// Parse Alpine `/lib/apk/db/installed` package ownership records.
    pub fn load_apk_installed_text(&mut self, text: &str) {
        let mut cur_pkg = String::new();
        let mut cur_dir = String::new();
        let mut last_file: Option<String> = None;
        for line in text.lines() {
            if line.is_empty() {
                cur_pkg.clear();
                cur_dir.clear();
                last_file = None;
                continue;
            }
            if let Some(pkg) = line.strip_prefix("P:") {
                cur_pkg = pkg.trim().to_string();
                last_file = None;
            } else if let Some(dir) = line.strip_prefix("F:") {
                cur_dir = dir.trim().trim_start_matches('/').to_string();
                last_file = None;
            } else if let Some(file) = line.strip_prefix("R:") {
                last_file = None;
                if !cur_pkg.is_empty() {
                    let full = if cur_dir.is_empty() {
                        format!("/{}", file.trim())
                    } else {
                        format!("/{}/{}", cur_dir, file.trim())
                    };
                    if is_tracked_executable_prefix(&full) {
                        self.entries
                            .entry(full.clone())
                            .or_insert_with(|| PackageFileEntry {
                                package: cur_pkg.clone(),
                                expected_md5: None,
                                expected_sha256: None,
                            });
                        last_file = Some(full);
                    }
                }
            } else if let Some(z_val) = line.strip_prefix("Z:") {
                // WARDEN-V6-17: Parse Alpine apk Q2 (SHA-256 base64) or raw hex digests.
                if let Some(ref full) = last_file {
                    let trimmed = z_val.trim();
                    if let Some(b64) = trimmed.strip_prefix("Q2") {
                        if let Some(raw) = decode_apk_base64(b64) {
                            if raw.len() == 32 {
                                let hex = crate::hmac::hex(&raw);
                                if let Some(e) = self.entries.get_mut(full) {
                                    e.expected_sha256 = Some(hex);
                                }
                            }
                        }
                    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        if let Some(e) = self.entries.get_mut(full) {
                            e.expected_sha256 = Some(trimmed.to_ascii_lowercase());
                        }
                    } else if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        if let Some(e) = self.entries.get_mut(full) {
                            e.expected_md5 = Some(trimmed.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }
}

fn decode_apk_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

impl PackageIndex {
    /// Verify package ownership & cryptographic integrity for `path`.
    pub fn verify(
        &self,
        path: &str,
        observed_sha256: Option<&str>,
        observed_md5: Option<&str>,
    ) -> (Option<String>, PackageIntegrityStatus) {
        // Also check usr-merge alias (`/bin/foo` <-> `/usr/bin/foo`)
        let entry = self.entries.get(path).or_else(|| {
            if let Some(rest) = path.strip_prefix("/usr/") {
                self.entries.get(&format!("/{rest}"))
            } else {
                self.entries.get(&format!("/usr{path}"))
            }
        });

        let Some(e) = entry else {
            return (None, PackageIntegrityStatus::Unowned);
        };

        if let (Some(exp), Some(obs)) = (e.expected_sha256.as_deref(), observed_sha256) {
            let st = if exp.eq_ignore_ascii_case(obs) {
                PackageIntegrityStatus::Verified
            } else {
                PackageIntegrityStatus::Mismatch
            };
            return (Some(e.package.clone()), st);
        }
        if let (Some(exp), Some(obs)) = (e.expected_md5.as_deref(), observed_md5) {
            let st = if exp.eq_ignore_ascii_case(obs) {
                PackageIntegrityStatus::Verified
            } else {
                PackageIntegrityStatus::Mismatch
            };
            return (Some(e.package.clone()), st);
        }
        // WRD-05: If the package database records an expected digest but the
        // observed digest is missing (e.g., binary padded past MAX_HASH_BYTES),
        // fail closed as Mismatch rather than downgrading to Unverified.
        if e.expected_sha256.is_some() || e.expected_md5.is_some() {
            return (Some(e.package.clone()), PackageIntegrityStatus::Mismatch);
        }
        (Some(e.package.clone()), PackageIntegrityStatus::Unverified)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up owning OS package name for a canonical executable or shared library path,
    /// transparently handling Debian/Ubuntu usrmerge `/usr/...` <-> `/...` aliasing
    /// and stripping any trailing dpkg `:arch` qualifier.
    pub fn lookup_package(&self, path: &str) -> Option<&str> {
        let lookup = |candidate: &str| {
            self.entries
                .get(candidate)
                .map(|e| e.package.split(':').next().unwrap_or(e.package.as_str()))
        };
        if let Some(pkg) = lookup(path) {
            return Some(pkg);
        }
        if let Some(rest) = path.strip_prefix("/usr") {
            if rest.starts_with("/lib/")
                || rest.starts_with("/lib64/")
                || rest.starts_with("/bin/")
                || rest.starts_with("/sbin/")
            {
                if let Some(pkg) = lookup(rest) {
                    return Some(pkg);
                }
            }
        } else if path.starts_with("/lib/")
            || path.starts_with("/lib64/")
            || path.starts_with("/bin/")
            || path.starts_with("/sbin/")
        {
            let prefixed = format!("/usr{path}");
            if let Some(pkg) = lookup(&prefixed) {
                return Some(pkg);
            }
        }
        None
    }
}

fn is_tracked_executable_prefix(path: &str) -> bool {
    path.starts_with("/bin/")
        || path.starts_with("/sbin/")
        || path.starts_with("/usr/bin/")
        || path.starts_with("/usr/sbin/")
        || path.starts_with("/usr/libexec/")
        || path.starts_with("/lib64/")
        || path.starts_with("/usr/lib64/")
        || path.starts_with("/lib/")
        || path.starts_with("/usr/lib/")
}

fn is_system_bin_path(path: &str) -> bool {
    path.starts_with("/bin/")
        || path.starts_with("/sbin/")
        || path.starts_with("/usr/bin/")
        || path.starts_with("/usr/sbin/")
        || path.starts_with("/usr/libexec/")
}

/// V9-M07: Heuristic check for container cgroup paths so exited container
/// processes never fall back to host-namespace binary inspection or host mntns snapshots.
pub fn is_container_cgroup(cgroup: Option<&str>) -> bool {
    let Some(cg) = cgroup else {
        return false;
    };
    let lc = cg.to_ascii_lowercase();
    lc.contains("docker")
        || lc.contains("containerd")
        || lc.contains("kubepods")
        || lc.contains("crio")
        || lc.contains("cri-o")
        || lc.contains("podman")
        || lc.contains("libpod")
        || lc.contains("/lxc/")
        || lc.contains("lxc.payload")
}

fn is_staging_or_writable_path(path: &str) -> bool {
    // V9-M06: Match both bare staging/writable directories (e.g. `LD_LIBRARY_PATH=/tmp`)
    // and slash-delimited paths underneath them, normalizing trailing slashes.
    let canon = crate::detect::canonicalize_lexical_path(path);
    let norm = canon.trim_end_matches('/');
    const PREFIXES: &[&str] = &[
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/run/shm",
        "/home",
        "/var/www",
        "/proc/self/fd",
    ];
    PREFIXES.iter().any(|&p| {
        norm == p
            || (norm.len() > p.len() && norm.starts_with(p) && norm.as_bytes()[p.len()] == b'/')
    })
}

/// V9-M06: Shared untrusted-path classifier for dynamic-linker env vars and
/// cmdline fallback tokens (colon/space splitting, relative/`..`, bare staging
/// dirs, and symlink resolution into staging dirs).
fn is_untrusted_linker_value(trimmed: &str) -> bool {
    trimmed
        .split(|c: char| c == ':' || c.is_ascii_whitespace())
        .any(|tok| {
            if tok.is_empty() || !tok.starts_with('/') || tok.contains("..") {
                return true;
            }
            if is_staging_or_writable_path(tok) {
                return true;
            }
            if let Ok(canon) = fs::canonicalize(tok) {
                if let Some(cs) = canon.to_str() {
                    return is_staging_or_writable_path(cs);
                }
            }
            false
        })
}

// ── 5. Linker Abuse (`LD_PRELOAD`/`LD_AUDIT`) & Library Loading Anomalies ───

/// Privacy-safe inspection of NUL-separated `/proc/<pid>/environ` bytes.
/// Only inspects `LD_*` and `GCONV_PATH` dynamic-linker hooks; never reads or
/// retains credentials, tokens, or application env vars.
pub fn inspect_ld_env_bytes(raw: &[u8]) -> Vec<LinkerAbuseHit> {
    let mut hits = Vec::new();
    const WATCH_VARS: &[&str] = &[
        "LD_PRELOAD=",
        "LD_AUDIT=",
        "LD_LIBRARY_PATH=",
        "LD_DYNAMIC_WEAK=",
        "GCONV_PATH=",
    ];
    // WARDEN-V6-15: Match ASCII `LD_*=` / `GCONV_PATH=` prefixes directly on raw
    // `&[u8]` so non-UTF-8 bytes in the value cannot evade detection via `from_utf8` failure.
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        for &prefix in WATCH_VARS {
            if let Some(val_bytes) = entry.strip_prefix(prefix.as_bytes()) {
                let lossy = String::from_utf8_lossy(val_bytes);
                let trimmed = lossy.trim();
                if !trimmed.is_empty() {
                    let var_name = prefix.trim_end_matches('=').to_string();
                    // W8-M50 / V9-M06: Flag empty segments (CWD), relative paths, `..`,
                    // bare or nested staging paths, and symlinks resolving into staging paths.
                    let is_untrusted = is_untrusted_linker_value(trimmed);
                    hits.push(LinkerAbuseHit {
                        var_name,
                        target: trimmed.chars().take(200).collect(),
                        is_untrusted_path: is_untrusted,
                    });
                }
            }
        }
    }
    hits
}

/// Read up to `cap` bytes from a `/proc` pseudo-file in a loop so short reads
/// (e.g., 4 KiB page-sized reads on `/proc/<pid>/maps`) never silently truncate.
/// W8-M50: Read up to `cap` bytes from a `/proc` pseudo-file and report `(bytes, truncated)`.
fn read_bounded_proc_file(path: &str, cap: usize) -> Option<(Vec<u8>, bool)> {
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let limit = cap.saturating_add(1);
    let mut out = Vec::with_capacity(cap.min(16_384));
    let mut chunk = [0u8; 8192];
    while out.len() < limit {
        let want = (limit - out.len()).min(chunk.len());
        match f.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let truncated = out.len() > cap;
    if truncated {
        out.truncate(cap);
    }
    Some((out, truncated))
}

/// Inspect `/proc/<pid>/environ` with a strict 512 KiB read cap and explicit truncation alert.
pub fn inspect_proc_ld_env(pid: u32) -> Vec<LinkerAbuseHit> {
    // WARDEN-V6-15 & W8-M50: Read up to 512 KiB of `/proc/<pid>/environ` and surface
    // explicit truncation if padded past the cap.
    let path = format!("/proc/{pid}/environ");
    let Some((buf, truncated)) = read_bounded_proc_file(&path, MAX_ENVIRON_READ * 8) else {
        return Vec::new();
    };
    let mut hits = inspect_ld_env_bytes(&buf);
    if truncated {
        hits.push(LinkerAbuseHit {
            var_name: "ENVIRON_TRUNCATED".to_string(),
            target: format!("environ exceeded {} byte cap", MAX_ENVIRON_READ * 8),
            is_untrusted_path: true,
        });
    }
    hits
}

/// Parse `/proc/<pid>/maps` text for anomalous shared library or fileless mappings.
pub fn inspect_maps_text(maps: &str) -> Vec<LibraryMapAnomaly> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let _addr = fields.next();
        let Some(perms) = fields.next() else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let _off = fields.next();
        let _dev = fields.next();
        let _ino = fields.next();
        let path_part: String = fields.collect::<Vec<_>>().join(" ");
        if path_part.is_empty() || path_part.starts_with('[') {
            continue;
        }
        // WARDEN-V6-15: Flag any executable mapping from deleted or untrusted
        // staging/writable paths regardless of whether the filename contains `.so`.
        let anom_kind = if path_part.contains("memfd:") {
            Some("memfd_exec_mapping")
        } else if path_part.ends_with("(deleted)") {
            Some("deleted_shared_library")
        } else if is_staging_or_writable_path(&path_part) {
            Some("untrusted_shared_library")
        } else {
            None
        };
        if let Some(kind) = anom_kind {
            if seen.insert(path_part.clone()) {
                out.push(LibraryMapAnomaly {
                    kind,
                    mapped_path: path_part,
                });
            }
        }
    }
    out
}

/// Inspect `/proc/<pid>/maps` with a strict 256 KiB read cap.
pub fn inspect_proc_maps(pid: u32) -> Vec<LibraryMapAnomaly> {
    let path = format!("/proc/{pid}/maps");
    let Some((buf, truncated)) = read_bounded_proc_file(&path, MAX_MAPS_READ) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&buf);
    let mut anoms = inspect_maps_text(&text);
    if truncated {
        anoms.push(LibraryMapAnomaly {
            kind: "proc_maps_truncated",
            mapped_path: format!("maps exceeded {MAX_MAPS_READ} byte cap"),
        });
    }
    anoms
}

// ── 6. File Permission/Ownership/SUID/Capability Drift Detection ────────────

/// Compare two snapshots of the same binary path and flag privilege or integrity drift.
pub fn detect_file_security_drift(
    prev: &FileSecuritySnapshot,
    curr: &FileSecuritySnapshot,
) -> Option<ProvenanceAlert> {
    // 1. SUID/SGID newly added
    if (!prev.suid && curr.suid) || (!prev.sgid && curr.sgid) {
        return Some(ProvenanceAlert {
            kind: "suid_sgid_bit_added",
            mitre_technique: "T1548.001",
            severity: Severity::Critical,
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "privilege_escalation_surface",
            summary: format!(
                "SUID/SGID bit newly added on {} (mode {:o} -> {:o})",
                curr.path, prev.mode, curr.mode
            ),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    // 2. Binary replaced at tracked path (different SHA-256, Build-ID,
    // WRD-05 / RC8-W2: any SHA-256 or Build-ID presence/value transition, OR
    // dev/ino/size/mtime replacement on oversized >64 MiB binaries where sha256 is None).
    let hash_changed = prev.sha256 != curr.sha256;
    let build_id_changed = prev.build_id != curr.build_id;
    let oversized_replaced = prev.sha256.is_none()
        && curr.sha256.is_none()
        && (prev.dev != curr.dev
            || prev.ino != curr.ino
            || prev.size != curr.size
            || prev.mtime_sec != curr.mtime_sec
            || prev.mtime_nsec != curr.mtime_nsec);
    if hash_changed || build_id_changed || oversized_replaced {
        return Some(ProvenanceAlert {
            kind: "binary_replaced_at_path",
            mitre_technique: "T1554",
            severity: if curr.suid || is_system_bin_path(&curr.path) {
                Severity::Critical
            } else {
                Severity::High
            },
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "binary_tampering",
            summary: format!(
                "tracked executable {} changed hash/build-id on disk (ino {} -> {})",
                curr.path, prev.ino, curr.ino
            ),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    // 3. File capabilities newly added or escalated
    let prev_caps = prev
        .file_caps
        .as_ref()
        .map(|c| c.permitted | c.inheritable)
        .unwrap_or(0);
    let curr_caps = curr
        .file_caps
        .as_ref()
        .map(|c| c.permitted | c.inheritable)
        .unwrap_or(0);
    if (curr_caps & !prev_caps) != 0 {
        let dangerous = curr.file_caps.as_ref().is_some_and(|c| c.has_dangerous);
        let cap_list = curr
            .file_caps
            .as_ref()
            .map(|c| c.names.join(","))
            .unwrap_or_default();
        return Some(ProvenanceAlert {
            kind: "file_capability_escalated",
            mitre_technique: "T1548.001",
            severity: if dangerous {
                Severity::Critical
            } else {
                Severity::High
            },
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "capability_escalation",
            summary: format!(
                "Linux file capabilities added on {} ({})",
                curr.path, cap_list
            ),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    // 4. fs-verity protection disappeared on a previously protected binary
    if prev.fs_verity_enabled && !curr.fs_verity_enabled {
        return Some(ProvenanceAlert {
            kind: "fs_verity_protection_removed",
            mitre_technique: "T1554",
            severity: Severity::Critical,
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "integrity_downgrade",
            summary: format!("fs-verity protection removed from {}", curr.path),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    // 5. Ownership changed
    if prev.uid != curr.uid || prev.gid != curr.gid {
        return Some(ProvenanceAlert {
            kind: "file_ownership_changed",
            mitre_technique: "T1222.002",
            severity: Severity::High,
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "ownership_tampering",
            summary: format!(
                "executable ownership changed on {} ({}:{} -> {}:{})",
                curr.path, prev.uid, prev.gid, curr.uid, curr.gid
            ),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    // 6. Permission weakened (world-writable or group-writable added)
    let newly_writable = ((curr.mode & 0o022) & !(prev.mode & 0o022)) != 0;
    if newly_writable {
        return Some(ProvenanceAlert {
            kind: "file_permission_weakened",
            mitre_technique: "T1222.002",
            severity: Severity::High,
            path: curr.path.clone(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "permission_weakening",
            summary: format!(
                "executable {} became group/world-writable (mode {:o} -> {:o})",
                curr.path, prev.mode, curr.mode
            ),
            sha256: curr.sha256.clone(),
            build_id: curr.build_id.clone(),
            package_owner: None,
        });
    }

    None
}

// ── 7. Unified Binary Provenance Engine & Lineage Correlator ────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileCacheKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    uid: u32,
    gid: u32,
    mode: u32,
    path: String,
    host_mnt_ns: bool,
}

/// Stateful Binary Provenance & Execution Trust Engine.
#[derive(Debug, Default)]
pub struct BinaryProvenanceEngine {
    packages: PackageIndex,
    ima_measurements: HashMap<String, String>,
    cache: HashMap<FileCacheKey, BinaryProvenanceRecord>,
    /// Tracked security snapshots by path for runtime perm/owner/SUID/cap/hash drift.
    /// W8-M51: Keyed by `(mntns_ino, path)` with trust-tier flag for tiered eviction.
    path_snapshots: HashMap<(Option<u64>, String), (FileSecuritySnapshot, bool)>,
    /// Immutable boot/capture-time SUID/SGID & capability baseline across system paths.
    boot_suid_cap_baseline: HashMap<String, FileSecuritySnapshot>,
    /// Deduplication state for the last alerted SUID/SGID/capability drift per path.
    suid_cap_baseline: HashMap<String, FileSecuritySnapshot>,
    baseline_captured: bool,
    /// Per-path metadata signature from the previous inventory pass, so a file
    /// whose inode, mode, owner and timestamps are unchanged is not opened,
    /// hashed or xattr-read again on the next 10 s tick.
    suid_scan_memo: HashMap<String, SuidScanMemo>,
    /// Warden's own mount-namespace identity, read once. It cannot change for a
    /// running process (Warden never calls `setns`), and re-reading it on every
    /// binary inspection was a `readlink` per event.
    host_mnt_ns: Option<std::path::PathBuf>,
}

impl BinaryProvenanceEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize with live host `dpkg`/`apk` package index and IMA measurements.
    pub fn with_host_databases() -> Self {
        let packages = PackageIndex::load_host_defaults();
        let ima_measurements = load_ima_measurements_bounded();
        Self {
            packages,
            ima_measurements,
            cache: HashMap::new(),
            path_snapshots: HashMap::new(),
            boot_suid_cap_baseline: HashMap::new(),
            suid_cap_baseline: HashMap::new(),
            baseline_captured: false,
            suid_scan_memo: HashMap::new(),
            host_mnt_ns: None,
        }
    }

    /// Access the package index (e.g. for custom policy/test seeding).
    #[allow(dead_code)]
    pub fn packages_mut(&mut self) -> &mut PackageIndex {
        &mut self.packages
    }

    /// Inspect an executable path on disk, returning its cached or freshly
    /// computed `BinaryProvenanceRecord` (bounded, symlink-safe, zero subprocesses).
    pub fn inspect_binary(&mut self, raw_path: &str) -> Option<BinaryProvenanceRecord> {
        // H-18: Never strip `" (deleted)"` and open the path on disk — whatever
        // now resides at the stripped path is a different inode (potentially an
        // attacker-planted decoy). Also enforce `O_NOFOLLOW` on the final link.
        if raw_path.ends_with(" (deleted)") || raw_path.is_empty() || !raw_path.starts_with('/') {
            return None;
        }
        let path = Path::new(raw_path);
        // Open FIRST with O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW and fstat the opened fd to
        // eliminate stat-to-open TOCTOU races, symlink hijack, and FIFO blocking attacks.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        self.inspect_opened_file(raw_path, file, true)
    }

    /// WARDEN-V6-05: Inspect the exact live executable inode of `pid` by opening
    /// `/proc/<pid>/exe` directly, and verify that `pid` shares Warden's mount
    /// namespace before trusting host `PackageIndex` verification. Prevents
    /// container/chroot/mount-namespace path spoofing (e.g. a malicious container
    /// `/usr/bin/python3` validating against the host's `/usr/bin/python3`).
    pub fn inspect_binary_for_pid(
        &mut self,
        pid: u32,
        raw_path: &str,
    ) -> Option<BinaryProvenanceRecord> {
        if raw_path.is_empty() {
            return None;
        }
        self.inspect_binary_for_pid_inner(pid, raw_path, false)
    }

    /// Warden's mount-namespace identity. Read once: a live process cannot change
    /// its own mount namespace without `setns`, which this agent never calls, so
    /// re-reading `/proc/self/ns/mnt` for every event only bought syscalls.
    fn host_mount_namespace(&mut self) -> Option<std::path::PathBuf> {
        if self.host_mnt_ns.is_none() {
            // A failure is not memoized: a transient read error must not disable
            // host package verification for the rest of the process lifetime.
            self.host_mnt_ns = fs::read_link("/proc/self/ns/mnt").ok();
        }
        self.host_mnt_ns.clone()
    }

    /// R28-T3-01: Bracket BOTH `/proc/<pid>/ns/mnt` and `open("/proc/<pid>/exe")`
    /// inside a single `st_before == st_after` `starttime_of(pid)` check so a
    /// recycled container/chroot PID can never inherit a prior host process's
    /// mount namespace identity.
    fn inspect_binary_for_pid_inner(
        &mut self,
        pid: u32,
        raw_path: &str,
        require_mnt_ns: bool,
    ) -> Option<BinaryProvenanceRecord> {
        if raw_path.is_empty() {
            return None;
        }
        let is_deleted = raw_path.ends_with(" (deleted)");
        if pid > 1 {
            let host_mnt = self.host_mount_namespace();
            let st_before = crate::events::starttime_of(pid);
            let proc_mnt = fs::read_link(format!("/proc/{pid}/ns/mnt")).ok();
            if require_mnt_ns && proc_mnt.is_none() {
                return None;
            }
            let known_foreign_mnt_ns = match (&host_mnt, &proc_mnt) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let proc_exe = format!("/proc/{pid}/exe");
            // `/proc/<pid>/exe` is a kernel magic link pointing directly to the
            // executing inode (even across mount namespaces or after unlink).
            if let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&proc_exe)
            {
                let st_after = crate::events::starttime_of(pid);
                if st_before.is_none() || st_before != st_after {
                    return None;
                }
                let same_mnt_ns = match (&host_mnt, &proc_mnt) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                };
                // Never validate a deleted binary or a cross-mount-namespace binary
                // against the host package database or host IMA measurements.
                let allow_host_pkg_verify = same_mnt_ns && !is_deleted;
                return self.inspect_opened_file(raw_path, file, allow_host_pkg_verify);
            }
            // W8-M48 / V9-M07: Never fall back to host-namespace path lookup when the
            // process is in a different mount namespace or its mount namespace could not
            // be verified while `/proc/<pid>` still exists.
            if known_foreign_mnt_ns || require_mnt_ns {
                return None;
            }
            if proc_mnt.is_none() && Path::new(&format!("/proc/{pid}")).exists() {
                return None;
            }
        }
        // Fallback for already-exited host processes (or synthetic unit-test PIDs):
        // preserves H-18 rejection of `" (deleted)"` paths.
        self.inspect_binary(raw_path)
    }

    /// V9-M07 / R28-T3-01: Container-aware variant of `inspect_binary_for_pid`
    /// that refuses host-filesystem fallback when a container-cgroup process
    /// exited before `/proc/<pid>/ns/mnt` could be read, while still keeping the
    /// namespace read inside the `starttime` bracket.
    pub fn inspect_binary_for_pid_in_cgroup(
        &mut self,
        pid: u32,
        raw_path: &str,
        cgroup: Option<&str>,
    ) -> Option<BinaryProvenanceRecord> {
        if raw_path.is_empty() {
            return None;
        }
        let require_mnt = pid > 1 && is_container_cgroup(cgroup);
        self.inspect_binary_for_pid_inner(pid, raw_path, require_mnt)
    }

    fn inspect_opened_file(
        &mut self,
        clean: &str,
        mut file: fs::File,
        allow_host_pkg_verify: bool,
    ) -> Option<BinaryProvenanceRecord> {
        let path = Path::new(clean);
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let key = FileCacheKey {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode(),
            path: clean.to_string(),
            host_mnt_ns: allow_host_pkg_verify,
        };
        if let Some(cached) = self.cache.get(&key) {
            return Some(cached.clone());
        }

        let mode = meta.mode();
        let suid = (mode & 0o4000) != 0;
        let sgid = (mode & 0o2000) != 0;

        let (is_elf, elf_build_id) = read_elf_info_from_file(&mut file);
        let fs_verity = read_fs_verity_status(&file);
        let (sha256, md5) = match hash_file_streaming(&mut file, meta.size()) {
            Some((a, b)) => (Some(a), Some(b)),
            None => (None, None),
        };

        let file_caps = read_file_capabilities_fd(file.as_raw_fd());
        let (package_owner, package_integrity) = if allow_host_pkg_verify {
            self.packages
                .verify(clean, sha256.as_deref(), md5.as_deref())
        } else {
            (None, PackageIntegrityStatus::Unverified)
        };
        // W8-M48: Only match against host IMA path measurements when verified in host mntns.
        let ima_status = if allow_host_pkg_verify {
            read_ima_status_with_fd(
                path,
                Some(file.as_raw_fd()),
                sha256.as_deref(),
                &self.ima_measurements,
            )
        } else {
            ImaStatus::NotMeasured
        };

        let trust_tier = classify_trust_tier(
            clean,
            package_owner.as_deref(),
            package_integrity,
            &ima_status,
            fs_verity,
            !self.packages.is_empty(),
        );

        let rec = BinaryProvenanceRecord {
            path: clean.to_string(),
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode,
            suid,
            sgid,
            sha256,
            md5,
            elf_build_id,
            is_elf,
            package_owner,
            package_integrity,
            file_caps,
            ima_status,
            fs_verity,
            trust_tier,
        };

        if self.cache.len() >= MAX_PROVENANCE_CACHE {
            // Evict untrusted/ephemeral staging entries first so an attacker
            // spawning temp files cannot thrash verified system-binary hashes.
            self.cache.retain(|_, v| {
                matches!(
                    v.trust_tier,
                    BinaryTrustTier::VerifiedPackage | BinaryTrustTier::PackageOwned
                )
            });
            if self.cache.len() >= MAX_PROVENANCE_CACHE {
                self.cache.clear();
            }
        }
        self.cache.insert(key, rec.clone());
        Some(rec)
    }

    /// Evaluate a live process execution by combining its **Binary Provenance**
    /// (hash, Build-ID, package integrity, IMA/fs-verity, SUID/caps, file drift),
    /// dynamic linker / library loading hygiene (`LD_PRELOAD`/`LD_AUDIT`/`maps`),
    /// and **Process Lineage** (`ancestors` from `ProcessIdentityEngine`).
    pub fn evaluate_execution(
        &mut self,
        proc: &ProcessInfo,
        ancestors: &[String],
        self_pid: u32,
    ) -> (Option<BinaryProvenanceRecord>, Option<ProvenanceAlert>) {
        let exe_path = proc.exe.as_deref().unwrap_or("");
        let rec = if !exe_path.is_empty() {
            self.inspect_binary_for_pid_in_cgroup(proc.pid, exe_path, proc.cgroup.as_deref())
        } else {
            None
        };

        // 1. Check LD_PRELOAD / LD_AUDIT / GCONV_PATH abuse in `/proc/<pid>/environ`
        //    (skipping pid <= 1, Warden's own PID, and PIDs recycled since `proc.starttime`)
        //    plus zero-I/O cmdline fallback.
        let proc_live_same = proc.pid > 1
            && proc.pid != self_pid
            && proc
                .starttime
                .is_none_or(|st| crate::events::starttime_of(proc.pid) == Some(st));
        let mut ld_hits = if proc_live_same {
            inspect_proc_ld_env(proc.pid)
        } else {
            Vec::new()
        };
        if ld_hits.is_empty() {
            if let Some(cmd) = proc.cmdline.as_deref() {
                for tok in cmd.split_whitespace() {
                    for prefix in [
                        "LD_PRELOAD=",
                        "LD_AUDIT=",
                        "LD_LIBRARY_PATH=",
                        "LD_DYNAMIC_WEAK=",
                        "GCONV_PATH=",
                    ] {
                        if let Some(val) = tok.strip_prefix(prefix) {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                ld_hits.push(LinkerAbuseHit {
                                    var_name: prefix.trim_end_matches('=').to_string(),
                                    target: trimmed.chars().take(200).collect(),
                                    is_untrusted_path: is_untrusted_linker_value(trimmed),
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Some(hit) = ld_hits
            .iter()
            .find(|h| h.var_name == "LD_PRELOAD" || h.var_name == "LD_AUDIT" || h.is_untrusted_path)
        {
            let sev = if hit.var_name == "LD_PRELOAD"
                || hit.var_name == "LD_AUDIT"
                || hit.is_untrusted_path
                || proc.uid == 0
            {
                Severity::Critical
            } else {
                Severity::High
            };
            let alert = ProvenanceAlert {
                kind: "ld_preload_audit_abuse",
                mitre_technique: "T1574.006",
                severity: sev,
                path: exe_path.to_string(),
                trust_tier: rec
                    .as_ref()
                    .map(|r| r.trust_tier)
                    .unwrap_or(BinaryTrustTier::Unknown),
                lineage_risk: "dynamic_linker_hijack",
                summary: format!(
                    "dynamic linker hijack ({}={}) on pid {} ({})",
                    hit.var_name, hit.target, proc.pid, proc.comm
                ),
                sha256: rec.as_ref().and_then(|r| r.sha256.clone()),
                build_id: rec.as_ref().and_then(|r| r.elf_build_id.clone()),
                package_owner: rec.as_ref().and_then(|r| r.package_owner.clone()),
            };
            return (rec, Some(alert));
        }

        // 2. Check `/proc/<pid>/maps` for untrusted/deleted `.so` or `memfd:` exec mappings
        let map_anoms = if proc_live_same {
            inspect_proc_maps(proc.pid)
        } else {
            Vec::new()
        };
        if let Some(ma) = map_anoms.first() {
            let alert = ProvenanceAlert {
                kind: ma.kind,
                mitre_technique: "T1574.006",
                severity: Severity::Critical,
                path: exe_path.to_string(),
                trust_tier: rec
                    .as_ref()
                    .map(|r| r.trust_tier)
                    .unwrap_or(BinaryTrustTier::Unknown),
                lineage_risk: "anomalous_library_load",
                summary: format!(
                    "anomalous library mapping ({}) in pid {} ({}): {}",
                    ma.kind, proc.pid, proc.comm, ma.mapped_path
                ),
                sha256: rec.as_ref().and_then(|r| r.sha256.clone()),
                build_id: rec.as_ref().and_then(|r| r.elf_build_id.clone()),
                package_owner: rec.as_ref().and_then(|r| r.package_owner.clone()),
            };
            return (rec, Some(alert));
        }

        let Some(ref r) = rec else {
            return (None, None);
        };

        // 3. Check runtime permission / ownership / SUID / capability / binary-replacement drift
        let snap = FileSecuritySnapshot {
            path: r.path.clone(),
            dev: r.dev,
            ino: r.ino,
            size: r.size,
            mtime_sec: r.mtime_sec,
            mtime_nsec: r.mtime_nsec,
            uid: r.uid,
            gid: r.gid,
            mode: r.mode,
            suid: r.suid,
            sgid: r.sgid,
            file_caps: r.file_caps.clone(),
            sha256: r.sha256.clone(),
            build_id: r.elf_build_id.clone(),
            fs_verity_enabled: r.fs_verity == FsVerityStatus::Enabled,
        };
        // W8-M51 / V9-M07: Namespace `path_snapshots` by `(mntns_ino, path)` so
        // container executions never poison or collide with host system-binary drift
        // baselines. Never fall back to host `/proc/self/ns/mnt` for container cgroups.
        // R28-T3-03: Never fall back to host `/proc/self/ns/mnt` when `/proc/{pid}/ns/mnt`
        // is unreadable (e.g. short-lived unshare -m / bwrap / PrivateTmp processes), so
        // private-mount-namespace binaries never poison host drift baselines.
        // R41-T2-02: Bracket `/proc/{pid}/ns/mnt` read with `starttime_of(proc.pid)`
        // before and after so a recycled PID in another mount namespace cannot poison
        // `path_snapshots` drift baselines.
        let mntns_ino = {
            let st_before = proc
                .starttime
                .map(|st| crate::events::starttime_of(proc.pid) == Some(st))
                .unwrap_or(true);
            let link = if st_before {
                fs::read_link(format!("/proc/{}/ns/mnt", proc.pid)).ok()
            } else {
                None
            };
            let st_after = proc
                .starttime
                .map(|st| crate::events::starttime_of(proc.pid) == Some(st))
                .unwrap_or(true);
            if st_before && st_after {
                link.and_then(|p| {
                    let s = p.to_str()?;
                    let start = s.find(":[")? + 2;
                    let end = s[start..].find(']')? + start;
                    s[start..end].parse::<u64>().ok()
                })
            } else {
                None
            }
        };
        let snap_key = (mntns_ino, r.path.clone());
        let is_verified_sys = matches!(
            r.trust_tier,
            BinaryTrustTier::VerifiedPackage | BinaryTrustTier::PackageOwned
        );
        if let Some((prev, _)) = self.path_snapshots.get(&snap_key) {
            if let Some(drift) = detect_file_security_drift(prev, &snap) {
                self.path_snapshots
                    .insert(snap_key, (snap, is_verified_sys));
                return (rec, Some(drift));
            }
        }
        // W8-M51: Tiered eviction — evict untrusted/ephemeral entries first so
        // unprivileged temp-file churn cannot evict verified system-binary baselines.
        if self.path_snapshots.len() >= MAX_PROVENANCE_CACHE
            && !self.path_snapshots.contains_key(&snap_key)
        {
            let evict_k = self
                .path_snapshots
                .iter()
                .find(|(_, (_, verified))| !*verified)
                .map(|(k, _)| k.clone())
                .or_else(|| self.path_snapshots.keys().next().cloned());
            if let Some(k) = evict_k {
                self.path_snapshots.remove(&k);
            }
        }
        self.path_snapshots
            .insert(snap_key, (snap, is_verified_sys));

        // 4. Correlate Binary Provenance with Process Lineage
        let alert = correlate_provenance_with_lineage(r, proc, ancestors);
        (rec, alert)
    }

    /// Capture a bounded baseline inventory of SUID/SGID and file-capability
    /// binaries across standard system binary directories.
    pub fn capture_suid_cap_baseline(&mut self) {
        let (snap, memo) = scan_system_suid_and_caps(&self.suid_scan_memo);
        self.suid_scan_memo = memo;
        self.boot_suid_cap_baseline = snap.clone();
        self.suid_cap_baseline = snap;
        self.baseline_captured = true;
    }

    /// Poll system binary directories against the captured SUID/SGID/capability
    /// baseline, returning alerts for newly introduced or tampered privileged binaries.
    pub fn poll_suid_cap_inventory(&mut self) -> Vec<ProvenanceAlert> {
        if !self.baseline_captured {
            self.capture_suid_cap_baseline();
            return Vec::new();
        }
        let (current, memo) = scan_system_suid_and_caps(&self.suid_scan_memo);
        self.suid_scan_memo = memo;
        let mut alerts = Vec::new();

        for (path, curr_snap) in &current {
            // Dedup against the most recent observed state, while always measuring
            // privilege escalation / content tampering against the immutable boot baseline.
            let changed_since_last = self.suid_cap_baseline.get(path).is_none_or(|prev| {
                prev.dev != curr_snap.dev
                    || prev.ino != curr_snap.ino
                    || prev.size != curr_snap.size
                    || prev.mtime_sec != curr_snap.mtime_sec
                    || prev.mtime_nsec != curr_snap.mtime_nsec
                    || prev.mode != curr_snap.mode
                    || prev.uid != curr_snap.uid
                    || prev.gid != curr_snap.gid
                    || prev.sha256 != curr_snap.sha256
                    || prev.build_id != curr_snap.build_id
                    || prev.file_caps != curr_snap.file_caps
                    || prev.fs_verity_enabled != curr_snap.fs_verity_enabled
            });
            if !changed_since_last {
                continue;
            }
            if let Some(prev_snap) = self.boot_suid_cap_baseline.get(path) {
                if let Some(drift) = detect_file_security_drift(prev_snap, curr_snap) {
                    alerts.push(drift);
                }
            } else {
                let kind = if curr_snap.suid || curr_snap.sgid {
                    "new_suid_sgid_binary"
                } else {
                    "new_file_capability_binary"
                };
                alerts.push(ProvenanceAlert {
                    kind,
                    mitre_technique: "T1548.001",
                    severity: Severity::Critical,
                    path: path.clone(),
                    trust_tier: BinaryTrustTier::UnpackagedSystemPath,
                    lineage_risk: "new_privileged_binary",
                    summary: format!(
                        "newly introduced privileged binary {} (suid={}, sgid={}, mode={:o})",
                        path, curr_snap.suid, curr_snap.sgid, curr_snap.mode
                    ),
                    sha256: curr_snap.sha256.clone(),
                    build_id: curr_snap.build_id.clone(),
                    package_owner: None,
                });
            }
        }

        // W8-L07: Also check global `/etc/ld.so.preload` rootkit persistence
        // (including symlink tampering, instead of silently swallowing ELOOP).
        if let Some(alert) = check_ld_so_preload_path(Path::new("/etc/ld.so.preload")) {
            alerts.push(alert);
        }

        // Update baseline so repeated ticks don't spam the exact same drift indefinitely
        self.suid_cap_baseline = current;
        alerts
    }
}

/// W8-L07: Inspect `/etc/ld.so.preload` (or a test path) for rootkit linker
/// hijacking, explicitly alerting on symlink tampering instead of swallowing `ELOOP`.
pub fn check_ld_so_preload_path(path: &Path) -> Option<ProvenanceAlert> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "<unreadable>".to_string());
            return Some(ProvenanceAlert {
                kind: "etc_ld_so_preload_symlink",
                mitre_technique: "T1574.006",
                severity: Severity::Critical,
                path: path.display().to_string(),
                trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
                lineage_risk: "global_linker_hijack_symlink",
                summary: format!("{} is a symlink -> {}", path.display(), target),
                sha256: None,
                build_id: None,
                package_owner: None,
            });
        }
    } else {
        return None;
    }

    const MAX_PRELOAD_BYTES: u64 = 65_536;
    // R41-T2-07: Fail visibly when `/etc/ld.so.preload` exists (symlink_metadata
    // succeeded) but open/read fails (e.g. TOCTOU ELOOP symlink swap or EACCES).
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Some(ProvenanceAlert {
                kind: "etc_ld_so_preload_symlink",
                mitre_technique: "T1574.006",
                severity: Severity::Critical,
                path: path.display().to_string(),
                trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
                lineage_risk: "global_linker_hijack_symlink",
                summary: format!("{} became a symlink during open (ELOOP)", path.display()),
                sha256: None,
                build_id: None,
                package_owner: None,
            });
        }
        Err(e) => {
            return Some(ProvenanceAlert {
                kind: "etc_ld_so_preload_unreadable",
                mitre_technique: "T1574.006",
                severity: Severity::Critical,
                path: path.display().to_string(),
                trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
                lineage_risk: "global_linker_hijack_unreadable",
                summary: format!("{} exists but could not be opened: {}", path.display(), e),
                sha256: None,
                build_id: None,
                package_owner: None,
            });
        }
    };
    let mut buf = Vec::new();
    if let Err(e) = file.take(MAX_PRELOAD_BYTES).read_to_end(&mut buf) {
        return Some(ProvenanceAlert {
            kind: "etc_ld_so_preload_unreadable",
            mitre_technique: "T1574.006",
            severity: Severity::Critical,
            path: path.display().to_string(),
            trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
            lineage_risk: "global_linker_hijack_unreadable",
            summary: format!("{} exists but could not be read: {}", path.display(), e),
            sha256: None,
            build_id: None,
            package_owner: None,
        });
    }
    let preload_text = Some(String::from_utf8_lossy(&buf).into_owned());
    if let Some(content) = preload_text {
        let entries: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if !entries.is_empty() {
            return Some(ProvenanceAlert {
                kind: "etc_ld_so_preload_present",
                mitre_technique: "T1574.006",
                severity: Severity::Critical,
                path: path.display().to_string(),
                trust_tier: BinaryTrustTier::PackageIntegrityMismatch,
                lineage_risk: "global_linker_hijack",
                summary: format!(
                    "{} contains {} preloaded shared object(s): {}",
                    path.display(),
                    entries.len(),
                    entries.join(", ")
                ),
                sha256: None,
                build_id: None,
                package_owner: None,
            });
        }
    }
    None
}

/// Core correlation function combining **Binary Provenance** with **Process Lineage**.
pub fn correlate_provenance_with_lineage(
    rec: &BinaryProvenanceRecord,
    proc: &ProcessInfo,
    ancestors: &[String],
) -> Option<ProvenanceAlert> {
    // A. Package Integrity Mismatch (trojanized distro binary) — ALWAYS Critical
    if rec.package_integrity == PackageIntegrityStatus::Mismatch {
        return Some(ProvenanceAlert {
            kind: "package_integrity_mismatch",
            mitre_technique: "T1554",
            severity: Severity::Critical,
            path: rec.path.clone(),
            trust_tier: rec.trust_tier,
            lineage_risk: "trojanized_system_binary",
            summary: format!(
                "package integrity mismatch: {} (owned by {}) digest differs from package database",
                rec.path,
                rec.package_owner.as_deref().unwrap_or("unknown")
            ),
            sha256: rec.sha256.clone(),
            build_id: rec.elf_build_id.clone(),
            package_owner: rec.package_owner.clone(),
        });
    }

    // B. Kernel IMA Digest Mismatch — ALWAYS Critical
    if rec.ima_status == ImaStatus::DigestMismatch {
        return Some(ProvenanceAlert {
            kind: "ima_digest_mismatch",
            mitre_technique: "T1554",
            severity: Severity::Critical,
            path: rec.path.clone(),
            trust_tier: rec.trust_tier,
            lineage_risk: "ima_integrity_violation",
            summary: format!(
                "IMA runtime measurement mismatch on {} (pid {} / {})",
                rec.path, proc.pid, proc.comm
            ),
            sha256: rec.sha256.clone(),
            build_id: rec.elf_build_id.clone(),
            package_owner: rec.package_owner.clone(),
        });
    }

    // C. SUID/SGID or Dangerous File Capabilities in a writable/staging path — Critical
    if (rec.suid || rec.sgid || rec.file_caps.as_ref().is_some_and(|c| c.has_dangerous))
        && is_staging_or_writable_path(&rec.path)
    {
        return Some(ProvenanceAlert {
            kind: "privileged_binary_in_staging",
            mitre_technique: "T1548.001",
            severity: Severity::Critical,
            path: rec.path.clone(),
            trust_tier: rec.trust_tier,
            lineage_risk: "staging_privesc_binary",
            summary: format!(
                "privileged (SUID/SGID/file-cap) binary executed from untrusted path {}",
                rec.path
            ),
            sha256: rec.sha256.clone(),
            build_id: rec.elf_build_id.clone(),
            package_owner: rec.package_owner.clone(),
        });
    }

    // D. Unpackaged binary dropped into a system binary directory (`/usr/bin`, `/bin`, `/sbin`)
    if rec.trust_tier == BinaryTrustTier::UnpackagedSystemPath {
        return Some(ProvenanceAlert {
            kind: "unpackaged_system_binary",
            mitre_technique: "T1036.005",
            severity: Severity::High,
            path: rec.path.clone(),
            trust_tier: rec.trust_tier,
            lineage_risk: "rogue_system_binary",
            summary: format!(
                "unpackaged binary {} executed from system binary directory (not owned by any OS package)",
                rec.path
            ),
            sha256: rec.sha256.clone(),
            build_id: rec.elf_build_id.clone(),
            package_owner: None,
        });
    }

    // E. Binary Provenance ↔ Process Lineage Correlation:
    //    Trusted network/web/database/service ancestor spawning an untrusted/staging
    //    or stripped-Build-ID ELF binary!
    let trusted_service_ancestor = ancestors.iter().any(|a| is_trusted_service_comm(a));
    if trusted_service_ancestor && rec.trust_tier == BinaryTrustTier::UnpackagedStaging {
        let missing_bid = rec.is_elf && rec.elf_build_id.is_none();
        return Some(ProvenanceAlert {
            kind: if missing_bid {
                "service_spawned_stripped_staging_elf"
            } else {
                "service_spawned_untrusted_binary"
            },
            mitre_technique: "T1204.002",
            severity: if missing_bid || proc.uid == 0 {
                Severity::Critical
            } else {
                Severity::High
            },
            path: rec.path.clone(),
            trust_tier: rec.trust_tier,
            lineage_risk: "trusted_service_to_untrusted_binary",
            summary: format!(
                "trusted service lineage ({}) executed untrusted staging binary {} (elf={}, build_id={})",
                ancestors.join(" -> "),
                rec.path,
                rec.is_elf,
                rec.elf_build_id.as_deref().unwrap_or("missing")
            ),
            sha256: rec.sha256.clone(),
            build_id: rec.elf_build_id.clone(),
            package_owner: None,
        });
    }

    None
}

fn classify_trust_tier(
    path: &str,
    pkg_owner: Option<&str>,
    integrity: PackageIntegrityStatus,
    ima: &ImaStatus,
    fs_verity: FsVerityStatus,
    has_pkg_db: bool,
) -> BinaryTrustTier {
    if integrity == PackageIntegrityStatus::Mismatch || *ima == ImaStatus::DigestMismatch {
        return BinaryTrustTier::PackageIntegrityMismatch;
    }
    if pkg_owner.is_some() {
        if integrity == PackageIntegrityStatus::Verified
            || *ima == ImaStatus::VerifiedSignature
            || *ima == ImaStatus::MeasuredMatch
            || fs_verity == FsVerityStatus::Enabled
        {
            return BinaryTrustTier::VerifiedPackage;
        }
        return BinaryTrustTier::PackageOwned;
    }
    if is_staging_or_writable_path(path) {
        return BinaryTrustTier::UnpackagedStaging;
    }
    if has_pkg_db && is_system_bin_path(path) {
        return BinaryTrustTier::UnpackagedSystemPath;
    }
    BinaryTrustTier::UnpackagedLocal
}

fn is_trusted_service_comm(comm: &str) -> bool {
    let base = comm.rsplit('/').next().unwrap_or(comm).to_ascii_lowercase();
    matches!(
        base.as_str(),
        "nginx"
            | "apache2"
            | "httpd"
            | "caddy"
            | "envoy"
            | "haproxy"
            | "postgres"
            | "mysqld"
            | "mariadbd"
            | "redis-server"
            | "mongod"
            | "sshd"
            | "php-fpm"
            | "gunicorn"
            | "uvicorn"
            | "node"
            | "java"
            | "dotnet"
            | "dockerd"
            | "containerd"
            | "kubelet"
            | "ollama"
            | "vllm"
    )
}

fn load_ima_measurements_bounded() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(f) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open("/sys/kernel/security/ima/ascii_runtime_measurements")
    else {
        return map;
    };
    const MAX_IMA_BYTES: u64 = 8 * 1024 * 1024;
    let mut raw = Vec::new();
    if f.take(MAX_IMA_BYTES).read_to_end(&mut raw).is_err() {
        return map;
    }
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines().take(16_384) {
        if let Some((path, digest)) = parse_ima_measurement_line(line) {
            map.insert(path, digest);
        }
    }
    map
}

/// Upper bound on remembered inventory verdicts. The six standard directories
/// hold well under this; if a host is larger, the excess paths are simply
/// re-opened on each tick rather than growing the map without limit.
const MAX_SUID_SCAN_MEMO: usize = 16_384;

fn scan_system_suid_and_caps(
    memo: &HashMap<String, SuidScanMemo>,
) -> (
    HashMap<String, FileSecuritySnapshot>,
    HashMap<String, SuidScanMemo>,
) {
    const DIRS: &[&str] = &[
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/libexec",
    ];
    scan_dirs_for_suid_and_caps(DIRS, memo)
}

/// Inventory the privileged files under `dirs`, reusing the previous answer for
/// every file whose metadata signature is unchanged.
///
/// The fast path is a single `lstat`: dev/ino/size/mode/uid/gid/mtime/ctime all
/// equal to the last pass means the same inode with the same privilege bits,
/// ownership, capabilities and bytes, so the file is not opened, hashed or
/// xattr-read again. Anything else is opened with `O_NOFOLLOW` and inspected
/// exactly as before, and the memo is rebuilt from the paths seen in this pass so
/// deleted files cannot linger.
fn scan_dirs_for_suid_and_caps(
    dirs: &[&str],
    memo: &HashMap<String, SuidScanMemo>,
) -> (
    HashMap<String, FileSecuritySnapshot>,
    HashMap<String, SuidScanMemo>,
) {
    let mut out = HashMap::new();
    let mut next: HashMap<String, SuidScanMemo> = HashMap::with_capacity(memo.len());
    let mut seen_dirs: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::with_capacity(dirs.len());
    for dir in dirs {
        // Deduplicate merged-usr directory symlinks (/bin -> /usr/bin, /sbin -> /usr/sbin)
        // by resolved (dev, ino) so the same directory is never walked twice.
        if let Ok(dmeta) = fs::metadata(dir) {
            if !seen_dirs.insert((dmeta.dev(), dmeta.ino())) {
                continue;
            }
        }
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut dir_seen = 0usize;
        for entry in rd.flatten() {
            dir_seen += 1;
            if dir_seen > MAX_DIR_ENTRIES {
                log::warn!(
                    "binary_provenance: directory `{dir}` exceeded MAX_DIR_ENTRIES ({MAX_DIR_ENTRIES}); SUID/capability scan truncated"
                );
                break;
            }
            let p = entry.path();
            // Never follow a symlink: `lstat` is only a hint for the memo, and
            // the slow path still opens with O_NOFOLLOW.
            let Ok(lmeta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !lmeta.is_file() {
                continue;
            }
            let path_str = p.to_string_lossy().to_string();
            let lstat_sig = ScanSignature::of(&lmeta);
            if let Some(prev) = memo.get(&path_str) {
                if prev.sig == lstat_sig {
                    if let Some(snap) = &prev.snapshot {
                        out.insert(path_str.clone(), snap.clone());
                    }
                    next.insert(path_str, prev.clone());
                    continue;
                }
            }
            // WARDEN-V6-26: Open FIRST with O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC and
            // inspect exclusively via the opened fd (fstat + fgetxattr) to eliminate
            // stat-to-open TOCTOU races and FIFO blocking.
            let Ok(mut f) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&p)
            else {
                continue;
            };
            let Ok(meta) = f.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let sig = ScanSignature::of(&meta);
            let mode = meta.mode();
            let suid = (mode & 0o4000) != 0;
            let sgid = (mode & 0o2000) != 0;
            let caps = read_file_capabilities_fd(f.as_raw_fd());
            let snapshot = if suid || sgid || caps.is_some() {
                let (_, build_id) = read_elf_info_from_file(&mut f);
                let fv = read_fs_verity_status(&f) == FsVerityStatus::Enabled;
                let sha256 = hash_file_streaming(&mut f, meta.size()).map(|(s, _)| s);
                Some(FileSecuritySnapshot {
                    path: path_str.clone(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    size: meta.size(),
                    mtime_sec: meta.mtime(),
                    mtime_nsec: meta.mtime_nsec(),
                    uid: meta.uid(),
                    gid: meta.gid(),
                    mode,
                    suid,
                    sgid,
                    file_caps: caps,
                    sha256,
                    build_id,
                    fs_verity_enabled: fv,
                })
            } else {
                None
            };
            if let Some(snap) = &snapshot {
                out.insert(path_str.clone(), snap.clone());
            }
            if next.len() < MAX_SUID_SCAN_MEMO || next.contains_key(&path_str) {
                next.insert(path_str, SuidScanMemo { sig, snapshot });
            }
        }
    }
    (out, next)
}

/// Convert a standalone SUID/SGID/capability inventory alert into a Warden `Finding`.
pub fn alert_to_finding(alert: &ProvenanceAlert, ts_ns: u64) -> Finding {
    let mut detail = serde_json::json!({
        "reason": alert.kind,
        "mitre_techniques": alert.mitre_technique,
        "binary_path": alert.path,
        "binary_trust_tier": alert.trust_tier.as_str(),
        "provenance_lineage_risk": alert.lineage_risk,
    });
    if let Some(ref h) = alert.sha256 {
        detail["exe_sha256"] = serde_json::json!(h);
    }
    if let Some(ref bid) = alert.build_id {
        detail["elf_build_id"] = serde_json::json!(bid);
    }
    if let Some(ref pkg) = alert.package_owner {
        detail["package_owner"] = serde_json::json!(pkg);
    }
    Finding {
        source_ts_ns: ts_ns,
        event_type: FindingType::FileTamper,
        severity: alert.severity,
        summary: format!(
            "binary provenance alert ({}): {}",
            alert.mitre_technique, alert.summary
        ),
        detail,
        process: ProcessInfo {
            pid: 0,
            ppid: 0,
            uid: 0,
            comm: "binary-provenance".to_string(),
            exe: Some(alert.path.clone()),
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf64_with_build_id(build_id: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        // ELF64 LE header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // LE
        buf[6] = 1; // EV_CURRENT
                    // e_phoff = 64
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_phentsize = 56, e_phnum = 1
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());

        // PT_NOTE at offset 64 pointing to note at offset 128
        let note_off = 128usize;
        let note_len = 12 + 4 + ((build_id.len() + 3) & !3);
        buf[64..68].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        buf[64 + 8..64 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        buf[64 + 32..64 + 40].copy_from_slice(&(note_len as u64).to_le_bytes());

        // Note header: namesz=4 ("GNU\0"), descsz=build_id.len(), type=3 (NT_GNU_BUILD_ID)
        buf[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
        buf[note_off + 4..note_off + 8].copy_from_slice(&(build_id.len() as u32).to_le_bytes());
        buf[note_off + 8..note_off + 12].copy_from_slice(&3u32.to_le_bytes());
        buf[note_off + 12..note_off + 16].copy_from_slice(b"GNU\0");
        buf[note_off + 16..note_off + 16 + build_id.len()].copy_from_slice(build_id);
        buf
    }

    #[test]
    fn parses_elf64_gnu_build_id() {
        let bid = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67];
        let elf = build_minimal_elf64_with_build_id(&bid);
        assert_eq!(
            parse_elf_build_id(&elf).as_deref(),
            Some("deadbeef01234567")
        );
    }

    #[test]
    fn elf_parser_rejects_overflowing_program_header_offsets() {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // little-endian
        elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());

        assert_eq!(parse_elf_build_id(&elf), None);
    }

    #[test]
    fn elf_parser_rejects_overflowing_section_header_field_offsets() {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // little-endian
        elf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&1u16.to_le_bytes());

        assert_eq!(parse_elf_build_id(&elf), None);
    }

    #[test]
    fn read_u32_slice_rejects_overflowing_offsets() {
        assert_eq!(read_u32_slice(&[0u8; 4], usize::MAX, true), None);
    }

    #[test]
    fn fuzz_crash_elf_build_id_overflow_is_rejected() {
        // Nightly fuzz artifact crash-7a8608b1… from
        // fuzz_binary_and_enterprise: e_shoff = u64::MAX, e_shentsize = 252,
        // e_shnum = 2. The old `off + 4` panicked with "attempt to add with
        // overflow" under the fuzzer's overflow checks.
        let elf = include_bytes!("../tests/data/elf_build_id_overflow.bin");
        assert_eq!(parse_elf_build_id(elf), None);
    }

    #[test]
    fn md5_matches_rfc1321_vector() {
        let mut h = Md5Hasher::new();
        h.update(b"abc");
        assert_eq!(hex(&h.finalize()), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn decodes_vfs_cap_v2_dangerous_capabilities() {
        // v2 effective + CAP_SETUID (bit 7) + CAP_SYS_ADMIN (bit 21)
        let mut raw = [0u8; 20];
        let magic_etc: u32 = (2u32 << 24) | 1;
        let permitted0: u32 = (1 << 7) | (1 << 21);
        raw[0..4].copy_from_slice(&magic_etc.to_le_bytes());
        raw[4..8].copy_from_slice(&permitted0.to_le_bytes());
        let caps = decode_vfs_cap_xattr(&raw).expect("valid v2 xattr");
        assert!(caps.effective);
        assert!(caps.has_dangerous);
        assert!(caps.names.iter().any(|n| n == "CAP_SETUID"));
        assert!(caps.names.iter().any(|n| n == "CAP_SYS_ADMIN"));
    }

    #[test]
    fn detects_ld_preload_and_untrusted_maps() {
        let env = b"PATH=/usr/bin\0SECRET_TOKEN=ignored\0LD_PRELOAD=/tmp/evil.so\0";
        let hits = inspect_ld_env_bytes(env);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].var_name, "LD_PRELOAD");
        assert!(hits[0].is_untrusted_path);

        let maps = "7f0000-7f1000 r-xp 00000000 fd:01 123 /tmp/libhook.so\n\
                    7f2000-7f3000 r-xp 00000000 fd:01 124 /usr/lib/libc.so.6\n\
                    7f4000-7f5000 r-xp 00000000 00:01 125 /memfd:payload (deleted)\n";
        let anoms = inspect_maps_text(maps);
        assert_eq!(anoms.len(), 2);
        assert_eq!(anoms[0].kind, "untrusted_shared_library");
        assert_eq!(anoms[1].kind, "memfd_exec_mapping");
    }

    #[test]
    fn package_index_detects_trojanized_binary_mismatch() {
        let mut idx = PackageIndex::new();
        idx.insert_package_file(
            "/usr/bin/ssh",
            "openssh-client",
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None,
        );
        let (owner, st) = idx.verify(
            "/usr/bin/ssh",
            None,
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        );
        assert_eq!(owner.as_deref(), Some("openssh-client"));
        assert_eq!(st, PackageIntegrityStatus::Mismatch);
    }

    #[test]
    fn correlates_trusted_service_lineage_with_untrusted_staging_elf() {
        let rec = BinaryProvenanceRecord {
            path: "/tmp/.cache/implant".to_string(),
            dev: 1,
            ino: 99,
            size: 4096,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 0,
            uid: 33,
            gid: 33,
            mode: 0o100755,
            suid: false,
            sgid: false,
            sha256: Some("deadbeef".to_string()),
            md5: None,
            elf_build_id: None,
            is_elf: true,
            package_owner: None,
            package_integrity: PackageIntegrityStatus::Unowned,
            file_caps: None,
            ima_status: ImaStatus::Unsupported,
            fs_verity: FsVerityStatus::Disabled,
            trust_tier: BinaryTrustTier::UnpackagedStaging,
        };
        let proc = ProcessInfo {
            pid: 4242,
            ppid: 100,
            uid: 33,
            comm: "implant".to_string(),
            exe: Some("/tmp/.cache/implant".to_string()),
            cmdline: None,
            cgroup: Some("/system.slice/nginx.service".to_string()),
            starttime: Some(12345),
        };
        let ancestors = vec!["systemd".to_string(), "nginx".to_string()];
        let alert = correlate_provenance_with_lineage(&rec, &proc, &ancestors)
            .expect("must correlate service -> stripped staging ELF");
        assert_eq!(alert.kind, "service_spawned_stripped_staging_elf");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.lineage_risk, "trusted_service_to_untrusted_binary");
    }

    #[test]
    fn detects_suid_addition_and_fs_verity_removal_drift() {
        let base = FileSecuritySnapshot {
            path: "/usr/bin/helper".to_string(),
            dev: 1,
            ino: 500,
            size: 1024,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 0,
            uid: 0,
            gid: 0,
            mode: 0o100755,
            suid: false,
            sgid: false,
            file_caps: None,
            sha256: Some("1111".to_string()),
            build_id: Some("abcd".to_string()),
            fs_verity_enabled: true,
        };
        let mut suid_added = base.clone();
        suid_added.mode = 0o104755;
        suid_added.suid = true;
        let a1 = detect_file_security_drift(&base, &suid_added).expect("SUID drift");
        assert_eq!(a1.kind, "suid_sgid_bit_added");

        let mut fv_removed = base.clone();
        fv_removed.fs_verity_enabled = false;
        let a2 = detect_file_security_drift(&base, &fv_removed).expect("fs-verity drift");
        assert_eq!(a2.kind, "fs_verity_protection_removed");
    }

    #[test]
    fn parses_ima_runtime_measurement_line() {
        let line = "10 aabbccdd ima-ng sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /usr/bin/ls";
        let (path, digest) = parse_ima_measurement_line(line).expect("valid IMA line");
        assert_eq!(path, "/usr/bin/ls");
        assert_eq!(digest.len(), 64);
    }

    #[test]
    fn end_to_end_dpkg_elf_verification_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("warden-bp-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let bin_path = dir.join("svc_bin");
        let mut elf = build_minimal_elf64_with_build_id(&[0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb]);
        std::fs::write(&bin_path, &elf).expect("write elf");

        let mut h = Md5Hasher::new();
        h.update(&elf);
        let expected_md5 = hex(&h.finalize());

        let mut eng = BinaryProvenanceEngine::new();
        let bin_str = bin_path.to_string_lossy().to_string();
        eng.packages_mut()
            .insert_package_file(&bin_str, "demo-pkg", Some(&expected_md5), None);

        let rec = eng.inspect_binary(&bin_str).expect("inspect elf");
        assert!(rec.is_elf);
        assert_eq!(rec.elf_build_id.as_deref(), Some("11223344aabb"));
        assert_eq!(rec.package_owner.as_deref(), Some("demo-pkg"));
        assert_eq!(rec.package_integrity, PackageIntegrityStatus::Verified);
        assert_eq!(rec.trust_tier, BinaryTrustTier::VerifiedPackage);

        // Tamper 1 byte on disk and verify mismatch detection
        elf.push(0x90);
        std::fs::write(&bin_path, &elf).expect("tamper elf");
        let rec2 = eng
            .inspect_binary(&bin_str)
            .expect("re-inspect tampered elf");
        assert_eq!(rec2.package_integrity, PackageIntegrityStatus::Mismatch);
        assert_eq!(rec2.trust_tier, BinaryTrustTier::PackageIntegrityMismatch);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_h18_deleted_path_is_never_stripped_and_ima_sha1_is_rejected() {
        let mut engine = BinaryProvenanceEngine::new();
        assert!(engine.inspect_binary("/bin/sh (deleted)").is_none());
        // SHA-1 (40 hex) must not be accepted as SHA-256
        let sha1_line = "10 aaaa ima-ng sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709 /bin/sh";
        assert!(parse_ima_measurement_line(sha1_line).is_none());
        let sha256_line = "10 aaaa ima-ng sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 /bin/sh";
        assert!(parse_ima_measurement_line(sha256_line).is_some());
    }

    fn unique_scan_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "warden-suid-scan-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).expect("create scan dir");
        p
    }

    #[test]
    fn suid_scan_memo_reuses_unchanged_files_and_tracks_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_scan_dir("memo");
        let path = dir.join("suid-helper");
        std::fs::write(&path, b"first").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755))
            .expect("chmod suid");
        let key = path.to_string_lossy().to_string();
        let dirs = [dir.to_str().expect("utf-8 dir")];

        let (first, memo1) = scan_dirs_for_suid_and_caps(&dirs, &HashMap::new());
        let snap1 = first.get(&key).expect("suid file inventoried").clone();
        assert!(snap1.suid);
        assert!(snap1.sha256.is_some(), "privileged file is hashed");

        // Unchanged inode: the second pass must return the same answer.
        let (second, memo2) = scan_dirs_for_suid_and_caps(&dirs, &memo1);
        assert_eq!(second.get(&key), Some(&snap1));
        assert_eq!(memo2.get(&key).expect("memo kept").sig, memo1[&key].sig);

        // A write moves ctime/mtime, and the kernel also clears the SUID bit, so
        // the memo must be invalidated: the file leaves the inventory unless the
        // bit is put back, and the restored file must be hashed from its new
        // bytes rather than reusing the old digest.
        std::fs::write(&path, b"second").expect("rewrite");
        let (after_write, memo_after_write) = scan_dirs_for_suid_and_caps(&dirs, &memo2);
        assert!(
            !after_write.contains_key(&key),
            "the kernel cleared SUID on write; the inventory must follow"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755))
            .expect("restore suid");
        let (third, memo3) = scan_dirs_for_suid_and_caps(&dirs, &memo_after_write);
        let snap3 = third.get(&key).expect("still inventoried");
        assert_ne!(snap3.sha256, snap1.sha256);
        assert_ne!(memo3[&key].sig, memo2[&key].sig);

        // Dropping the SUID bit is a mode change: the file leaves the inventory
        // but the "inspected, unprivileged" verdict is remembered for next time.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod plain");
        let (fourth, memo4) = scan_dirs_for_suid_and_caps(&dirs, &memo3);
        assert!(!fourth.contains_key(&key));
        assert!(memo4.contains_key(&key));

        // A deleted path must not be resurrected from the memo.
        std::fs::remove_file(&path).expect("unlink");
        let (fifth, _memo5) = scan_dirs_for_suid_and_caps(&dirs, &memo4);
        assert!(!fifth.contains_key(&key));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_mount_namespace_is_read_once_and_stays_stable() {
        let mut engine = BinaryProvenanceEngine::new();
        let first = engine
            .host_mount_namespace()
            .expect("/proc/self/ns/mnt is readable on Linux");
        assert!(
            engine.host_mnt_ns.is_some(),
            "the resolved namespace is memoized"
        );
        assert_eq!(engine.host_mount_namespace(), Some(first));
    }
}

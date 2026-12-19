//! os_hardening.rs — Wave-5 read-only OS hardening posture monitor.
//!
//! Warden monitors and attests host hardening; it does not inject Secure Boot,
//! Lockdown, IMA, or dm-verity policy into the kernel. Every probe here is a
//! bounded, read-only filesystem read under explicit roots so tests can inject
//! fixture trees without touching the host:
//!
//! - Secure Boot (`efivarfs` `SecureBoot` / `SetupMode`)
//! - Kernel Lockdown (`/sys/kernel/security/lockdown`)
//! - IMA runtime measurement posture (`/sys/kernel/security/ima`)
//! - dm-verity device-mapper metadata (`/sys/block/dm-*/dm/*`)
//!
//! Missing, unreadable, malformed, and unsupported states are kept distinct and
//! are never collapsed into "healthy". Findings are report-only
//! (`FindingType::OsPosture`, `wants_kill = false`) and deduplicated by the set
//! of currently active issue keys.

use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::OsHardeningConfig;
use crate::detect::{Finding, FindingType, ProcessInfo, Severity};

const MAX_EFI_VAR_BYTES: usize = 64;
const MAX_SMALL_TEXT_BYTES: usize = 4096;
const MAX_LOCKDOWN_BYTES: usize = 256;
/// IMA runtime measurement files are append-only kernel streams that routinely
/// grow to several MiB on production hosts. Hash-algorithm discovery only needs
/// the leading measurement lines, so both files are read as a bounded prefix
/// instead of being rejected when they exceed a fixed whole-file cap.
const MAX_IMA_MEASUREMENTS_PREFIX_BYTES: usize = 16 * 1024;
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_DM_META_BYTES: usize = 512;
const MAX_DM_DEVICES: usize = 256;

/// Linux `statfs` superblock magic values for the kernel pseudo-filesystems the
/// probes read. Matching the magic of the opened descriptor rejects a regular
/// file on tmpfs/ext4 bind-mounted over a kernel path.
const EFIVARFS_MAGIC: i64 = 0xde5e_81e4;
const SECURITYFS_MAGIC: i64 = 0x7363_6673;
const SYSFS_MAGIC: i64 = 0x6265_6572;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

pub const EFIVARS_DIR: &str = "firmware/efi/efivars";
pub const SECURE_BOOT_VAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
pub const SETUP_MODE_VAR: &str = "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Roots the read-only probes operate under. Production uses `/sys` and `/proc`;
/// unit and integration tests inject a fixture tree without filesystem-magic
/// verification. `ProbePaths::default()` verifies every opened kernel file's
/// `fstatfs` magic; `ProbePaths::new()` is the fixture constructor and leaves
/// that check disabled because fixtures live on ordinary test filesystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbePaths {
    pub sys_root: PathBuf,
    pub proc_root: PathBuf,
    pub verify_fs_magic: bool,
}

impl Default for ProbePaths {
    fn default() -> Self {
        Self {
            sys_root: PathBuf::from("/sys"),
            proc_root: PathBuf::from("/proc"),
            verify_fs_magic: true,
        }
    }
}

impl ProbePaths {
    /// Fixture constructor: uses the caller's root paths without `fstatfs`
    /// magic checks. Live evaluation uses `ProbePaths::default()`.
    #[allow(dead_code)] // also exercised by integration tests and library callers
    pub fn new(sys_root: impl Into<PathBuf>, proc_root: impl Into<PathBuf>) -> Self {
        Self {
            sys_root: sys_root.into(),
            proc_root: proc_root.into(),
            verify_fs_magic: false,
        }
    }

    fn expected_magic(&self, magic: i64) -> Option<i64> {
        self.verify_fs_magic.then_some(magic)
    }
}

/// Kernel Lockdown modes ordered by restrictiveness (`None < Integrity < Confidentiality`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockdownMode {
    None,
    Integrity,
    Confidentiality,
}

impl LockdownMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Integrity => "integrity",
            Self::Confidentiality => "confidentiality",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "none" => Some(Self::None),
            "integrity" => Some(Self::Integrity),
            "confidentiality" => Some(Self::Confidentiality),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureBootStatus {
    Enabled,
    Disabled,
    SetupMode,
    Unsupported,
    Unknown,
}

impl SecureBootStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::SetupMode => "setup_mode",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownProbeStatus {
    Observed,
    Unsupported,
    Unknown,
}

impl LockdownProbeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockdownReport {
    pub status: LockdownProbeStatus,
    pub active_mode: Option<LockdownMode>,
    pub minimum_required: LockdownMode,
    /// `Some(true/false)` only when the active mode was observed or the minimum
    /// is `none` (absence cannot violate a `none` requirement). `None` means the
    /// host's lockdown state could not be determined.
    pub meets_minimum: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImaPostureStatus {
    Active,
    Unsupported,
    Unknown,
}

impl ImaPostureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImaFileStatus {
    Readable,
    PermissionDenied,
    Missing,
    Unreadable,
}

impl ImaFileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Readable => "readable",
            Self::PermissionDenied => "permission_denied",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImaReport {
    pub status: ImaPostureStatus,
    pub ascii_runtime_measurements: ImaFileStatus,
    pub binary_runtime_measurements: ImaFileStatus,
    pub runtime_measurements_count: ImaFileStatus,
    pub violations: ImaFileStatus,
    pub policy: ImaFileStatus,
    /// `None` whenever the count file is missing, unreadable, or malformed;
    /// an unreadable count is never reported as zero.
    pub measurement_count: Option<u64>,
    /// `None` whenever the violations file is missing, unreadable, or malformed.
    pub violation_count: Option<u64>,
    /// Discovered from the kernel's measurement symlink suffix (e.g. `sha1`) or
    /// the first ASCII measurement line. `None` means hash strength is unknown.
    pub hash_algorithm: Option<String>,
    /// `/proc/cmdline` boot arguments only, never runtime proof of enforcement.
    pub boot_cmdline_ima_policy: Option<String>,
    pub boot_cmdline_ima_appraise: Option<String>,
    /// True only when IMA is Active, the measurement count is concrete, violations
    /// are concretely zero, ASCII measurements are readable, and the hash
    /// algorithm is known. `policy` is write-only on typical hosts and is not
    /// required for completeness.
    pub evidence_complete: bool,
}

impl Default for ImaReport {
    fn default() -> Self {
        Self {
            status: ImaPostureStatus::Unknown,
            ascii_runtime_measurements: ImaFileStatus::Unreadable,
            binary_runtime_measurements: ImaFileStatus::Unreadable,
            runtime_measurements_count: ImaFileStatus::Unreadable,
            violations: ImaFileStatus::Unreadable,
            policy: ImaFileStatus::Unreadable,
            measurement_count: None,
            violation_count: None,
            hash_algorithm: None,
            boot_cmdline_ima_policy: None,
            boot_cmdline_ima_appraise: None,
            evidence_complete: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DmVerityStatus {
    Active,
    Absent,
    Unsupported,
    Unknown,
}

impl DmVerityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmVerityReport {
    pub status: DmVerityStatus,
    pub dm_devices_examined: usize,
    pub verity_devices: Vec<String>,
    pub module_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningTier {
    Hardened,
    Baseline,
    Standard,
    Unknown,
}

impl HardeningTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hardened => "hardened",
            Self::Baseline => "baseline",
            Self::Standard => "standard",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssueSeverity {
    High,
    Medium,
}

impl IssueSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsHardeningIssue {
    pub key: String,
    pub severity: IssueSeverity,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsHardeningPosture {
    pub tier: HardeningTier,
    pub secure_boot: SecureBootStatus,
    pub lockdown: LockdownReport,
    pub ima: ImaReport,
    pub dm_verity: DmVerityReport,
    pub issues: Vec<OsHardeningIssue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadError {
    PermissionDenied,
    Missing,
    Other,
}

fn classify_io(err: &std::io::Error) -> ReadError {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => ReadError::PermissionDenied,
        std::io::ErrorKind::NotFound => ReadError::Missing,
        _ => ReadError::Other,
    }
}

/// Open a regular file with `O_NOFOLLOW` and, when `expected_magic` is set,
/// verify on the opened descriptor that it resides on the expected kernel
/// pseudo-filesystem. An unexpected final symlink, non-regular target, or
/// bind-mounted substitute is refused (`Other`), never followed.
fn open_regular_checked(
    path: &Path,
    expected_magic: Option<i64>,
) -> Result<std::fs::File, ReadError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| classify_io(&e))?;
    let meta = file.metadata().map_err(|e| classify_io(&e))?;
    if !meta.file_type().is_file() {
        return Err(ReadError::Other);
    }
    if let Some(expected) = expected_magic {
        if crate::guard::fd_fs_magic(&file) != Some(expected) {
            return Err(ReadError::Other);
        }
    }
    Ok(file)
}

/// Check that a directory exists as a real directory on the expected kernel
/// pseudo-filesystem. When magic verification is disabled for fixtures this is
/// a no-op; a missing directory stays `Missing` and any mismatch is `Other`.
fn dir_matches_expected_fs(path: &Path, expected_magic: Option<i64>) -> Result<(), ReadError> {
    let Some(expected) = expected_magic else {
        return Ok(());
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| classify_io(&e))?;
    let meta = file.metadata().map_err(|e| classify_io(&e))?;
    if !meta.is_dir() {
        return Err(ReadError::Other);
    }
    if crate::guard::fd_fs_magic(&file) != Some(expected) {
        return Err(ReadError::Other);
    }
    Ok(())
}

/// Bounded read of a regular file with `O_NOFOLLOW` and optional filesystem
/// magic verification. A file larger than `max_bytes` is rejected.
fn read_regular_bounded(
    path: &Path,
    max_bytes: usize,
    expected_magic: Option<i64>,
) -> Result<Vec<u8>, ReadError> {
    let file = open_regular_checked(path, expected_magic)?;
    let mut buf = Vec::new();
    let mut handle = file.take((max_bytes as u64).saturating_add(1));
    handle.read_to_end(&mut buf).map_err(|e| classify_io(&e))?;
    if buf.len() > max_bytes {
        return Err(ReadError::Other);
    }
    Ok(buf)
}

/// Bounded-prefix read of a streaming kernel file with `O_NOFOLLOW` and
/// optional filesystem magic verification. Unlike `read_regular_bounded`, a
/// file larger than `max_bytes` is not an error: only the leading `max_bytes`
/// are read and the descriptor is closed.
fn read_regular_prefix(
    path: &Path,
    max_bytes: usize,
    expected_magic: Option<i64>,
) -> Result<Vec<u8>, ReadError> {
    let file = open_regular_checked(path, expected_magic)?;
    let mut buf = Vec::new();
    let mut handle = file.take(max_bytes as u64);
    handle.read_to_end(&mut buf).map_err(|e| classify_io(&e))?;
    Ok(buf)
}

fn read_utf8(
    path: &Path,
    max_bytes: usize,
    expected_magic: Option<i64>,
) -> Result<String, ReadError> {
    let bytes = read_regular_bounded(path, max_bytes, expected_magic)?;
    String::from_utf8(bytes).map_err(|_| ReadError::Other)
}

fn probe_secure_boot(paths: &ProbePaths) -> SecureBootStatus {
    let dir = paths.sys_root.join(EFIVARS_DIR);
    let efivarfs_magic = paths.expected_magic(EFIVARFS_MAGIC);
    match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SecureBootStatus::Unsupported;
        }
        Err(_) => return SecureBootStatus::Unknown,
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return SecureBootStatus::Unknown;
            }
            if dir_matches_expected_fs(&dir, efivarfs_magic).is_err() {
                return SecureBootStatus::Unknown;
            }
        }
    }

    let read_var = |name: &str| -> Result<u8, ReadError> {
        let bytes = read_regular_bounded(&dir.join(name), MAX_EFI_VAR_BYTES, efivarfs_magic)?;
        if bytes.len() != 5 {
            return Err(ReadError::Other);
        }
        let value = bytes[4];
        if value > 1 {
            return Err(ReadError::Other);
        }
        Ok(value)
    };

    let secure_boot = read_var(SECURE_BOOT_VAR);
    let setup_mode = read_var(SETUP_MODE_VAR);

    // SecureBoot=1 only counts when SetupMode=0 was also observed. Any
    // missing/unreadable/malformed variable stays Unknown unless a readable
    // SetupMode=1 or SecureBoot=0 proves the disabled state from evidence.
    match (secure_boot, setup_mode) {
        (_, Ok(1)) => SecureBootStatus::SetupMode,
        (Ok(0), Ok(0)) => SecureBootStatus::Disabled,
        (Ok(1), Ok(0)) => SecureBootStatus::Enabled,
        _ => SecureBootStatus::Unknown,
    }
}

fn probe_lockdown(paths: &ProbePaths, minimum: LockdownMode) -> LockdownReport {
    let path = paths.sys_root.join("kernel/security/lockdown");
    match read_utf8(
        &path,
        MAX_LOCKDOWN_BYTES,
        paths.expected_magic(SECURITYFS_MAGIC),
    ) {
        Err(ReadError::Missing) => LockdownReport {
            status: LockdownProbeStatus::Unsupported,
            active_mode: None,
            minimum_required: minimum,
            meets_minimum: if minimum == LockdownMode::None {
                Some(true)
            } else {
                Some(false)
            },
        },
        Err(_) => LockdownReport {
            status: LockdownProbeStatus::Unknown,
            active_mode: None,
            minimum_required: minimum,
            meets_minimum: None,
        },
        Ok(text) => {
            let active = crate::kernel_integrity::parse_lockdown_mode(&text)
                .and_then(|token| LockdownMode::parse(&token));
            match active {
                Some(mode) => LockdownReport {
                    status: LockdownProbeStatus::Observed,
                    active_mode: Some(mode),
                    minimum_required: minimum,
                    meets_minimum: Some(mode >= minimum),
                },
                None => LockdownReport {
                    status: LockdownProbeStatus::Unknown,
                    active_mode: None,
                    minimum_required: minimum,
                    meets_minimum: None,
                },
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImaFileRead {
    Readable,
    PermissionDenied,
    Missing,
    Unreadable,
}

impl ImaFileRead {
    fn status(self) -> ImaFileStatus {
        match self {
            Self::Readable => ImaFileStatus::Readable,
            Self::PermissionDenied => ImaFileStatus::PermissionDenied,
            Self::Missing => ImaFileStatus::Missing,
            Self::Unreadable => ImaFileStatus::Unreadable,
        }
    }
}

fn from_read_result<T>(result: Result<T, ReadError>) -> Result<T, ImaFileRead> {
    result.map_err(|err| match err {
        ReadError::PermissionDenied => ImaFileRead::PermissionDenied,
        ReadError::Missing => ImaFileRead::Missing,
        ReadError::Other => ImaFileRead::Unreadable,
    })
}

/// Resolve one IMA securityfs entry without following unexpected final
/// symlinks. Only the measurement entries may be in-directory algorithm
/// symlinks (e.g. `ascii_runtime_measurements -> ascii_runtime_measurements_sha1`)
/// and the resolved target must stay inside the canonical IMA directory.
fn resolve_ima_entry(
    ima_dir: &Path,
    ima_canon: &Path,
    name: &str,
    allow_algorithm_symlink: bool,
) -> Result<(PathBuf, Option<String>), ReadError> {
    let path = ima_dir.join(name);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| classify_io(&e))?;
    if meta.file_type().is_symlink() {
        if !allow_algorithm_symlink {
            return Err(ReadError::Other);
        }
        let resolved = std::fs::canonicalize(&path).map_err(|e| classify_io(&e))?;
        if !resolved.starts_with(ima_canon) {
            return Err(ReadError::Other);
        }
        let target_name = resolved.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let prefix = format!("{name}_");
        let Some(suffix) = target_name.strip_prefix(&prefix) else {
            return Err(ReadError::Other);
        };
        if suffix.is_empty()
            || !suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ReadError::Other);
        }
        let suffix = suffix.to_ascii_lowercase();
        let target_meta = std::fs::symlink_metadata(&resolved).map_err(|e| classify_io(&e))?;
        if !target_meta.file_type().is_file() {
            return Err(ReadError::Other);
        }
        Ok((resolved, Some(suffix)))
    } else if meta.file_type().is_file() {
        Ok((path, None))
    } else {
        Err(ReadError::Other)
    }
}

#[allow(clippy::too_many_arguments)]
fn read_ima_entry(
    ima_dir: &Path,
    ima_canon: &Path,
    name: &str,
    allow_algorithm_symlink: bool,
    max_bytes: usize,
    prefix_only: bool,
    expected_magic: Option<i64>,
) -> Result<(Vec<u8>, Option<String>), ReadError> {
    let (path, algo) = resolve_ima_entry(ima_dir, ima_canon, name, allow_algorithm_symlink)?;
    let bytes = if prefix_only {
        read_regular_prefix(&path, max_bytes, expected_magic)?
    } else {
        read_regular_bounded(&path, max_bytes, expected_magic)?
    };
    Ok((bytes, algo))
}

fn parse_measurement_hash_algorithm(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines().take(64) {
        let mut parts = line.split_whitespace();
        let _pcr = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        let _template_hash = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        let _template = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        let Some(algo_field) = parts.next() else {
            continue;
        };
        let Some((algo, digest)) = algo_field.split_once(':') else {
            continue;
        };
        let algo_ok = !algo.is_empty()
            && algo.len() <= 16
            && algo
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        let digest_ok = !digest.is_empty() && digest.chars().all(|c| c.is_ascii_hexdigit());
        if algo_ok && digest_ok {
            return Some(algo.to_ascii_lowercase());
        }
    }
    None
}

fn parse_boot_cmdline_ima(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(bytes);
    let mut ima_policy = None;
    let mut ima_appraise = None;
    for token in text.split_whitespace() {
        if let Some(value) = token.strip_prefix("ima_policy=") {
            if ima_policy.is_none() && !value.is_empty() {
                ima_policy = Some(value.to_string());
            }
        } else if let Some(value) = token.strip_prefix("ima_appraise=") {
            if ima_appraise.is_none() && !value.is_empty() {
                ima_appraise = Some(value.to_string());
            }
        }
    }
    (ima_policy, ima_appraise)
}

fn probe_ima(paths: &ProbePaths) -> ImaReport {
    let mut report = ImaReport::default();
    let securityfs_magic = paths.expected_magic(SECURITYFS_MAGIC);
    if let Ok(cmdline) = read_regular_bounded(
        &paths.proc_root.join("cmdline"),
        MAX_SMALL_TEXT_BYTES,
        paths.expected_magic(PROC_SUPER_MAGIC),
    ) {
        let (policy, appraise) = parse_boot_cmdline_ima(&cmdline);
        report.boot_cmdline_ima_policy = policy;
        report.boot_cmdline_ima_appraise = appraise;
    }

    let securityfs = paths.sys_root.join("kernel/security");
    match std::fs::symlink_metadata(&securityfs) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.status = ImaPostureStatus::Unknown;
            return report;
        }
        Err(_) => {
            report.status = ImaPostureStatus::Unknown;
            return report;
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                report.status = ImaPostureStatus::Unknown;
                return report;
            }
            if dir_matches_expected_fs(&securityfs, securityfs_magic).is_err() {
                report.status = ImaPostureStatus::Unknown;
                return report;
            }
        }
    }
    let Ok(security_canon) = std::fs::canonicalize(&securityfs) else {
        report.status = ImaPostureStatus::Unknown;
        return report;
    };

    let ima_link = securityfs.join("ima");
    match std::fs::symlink_metadata(&ima_link) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.status = ImaPostureStatus::Unsupported;
            return report;
        }
        Err(_) => {
            report.status = ImaPostureStatus::Unknown;
            return report;
        }
        Ok(_) => {}
    }

    let Ok(ima_canon) = std::fs::canonicalize(&ima_link) else {
        report.status = ImaPostureStatus::Unknown;
        return report;
    };
    if !ima_canon.starts_with(&security_canon) || ima_canon == security_canon {
        report.status = ImaPostureStatus::Unknown;
        return report;
    }
    match std::fs::symlink_metadata(&ima_canon) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        _ => {
            report.status = ImaPostureStatus::Unknown;
            return report;
        }
    }
    if dir_matches_expected_fs(&ima_canon, securityfs_magic).is_err() {
        report.status = ImaPostureStatus::Unknown;
        return report;
    }
    report.status = ImaPostureStatus::Active;

    // ASCII measurements (bounded leading prefix, in-directory algorithm
    // symlink allowed). Hosts routinely append past 16 KiB; the prefix still
    // carries the first 64 measurements for hash-algorithm discovery.
    let ascii = match read_ima_entry(
        &ima_link,
        &ima_canon,
        "ascii_runtime_measurements",
        true,
        MAX_IMA_MEASUREMENTS_PREFIX_BYTES,
        true,
        securityfs_magic,
    ) {
        Ok((bytes, algo)) => {
            let parsed_algo = parse_measurement_hash_algorithm(&bytes);
            report.hash_algorithm = algo.or(parsed_algo);
            ImaFileRead::Readable
        }
        Err(e) => from_read_result::<()>(Err(e))
            .err()
            .unwrap_or(ImaFileRead::Unreadable),
    };
    report.ascii_runtime_measurements = ascii.status();

    // Binary measurements (status only, bounded leading prefix).
    let binary = match read_ima_entry(
        &ima_link,
        &ima_canon,
        "binary_runtime_measurements",
        true,
        MAX_IMA_MEASUREMENTS_PREFIX_BYTES,
        true,
        securityfs_magic,
    ) {
        Ok(_) => ImaFileRead::Readable,
        Err(e) => from_read_result::<()>(Err(e))
            .err()
            .unwrap_or(ImaFileRead::Unreadable),
    };
    report.binary_runtime_measurements = binary.status();

    // Measurement count.
    let count_status = match read_ima_entry(
        &ima_link,
        &ima_canon,
        "runtime_measurements_count",
        false,
        64,
        false,
        securityfs_magic,
    ) {
        Ok((bytes, _)) => match std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            Some(n) => {
                report.measurement_count = Some(n);
                ImaFileStatus::Readable
            }
            None => ImaFileStatus::Unreadable,
        },
        Err(e) => from_read_result::<()>(Err(e))
            .err()
            .unwrap_or(ImaFileRead::Unreadable)
            .status(),
    };
    report.runtime_measurements_count = count_status;

    // Violations count.
    let violations_status = match read_ima_entry(
        &ima_link,
        &ima_canon,
        "violations",
        false,
        64,
        false,
        securityfs_magic,
    ) {
        Ok((bytes, _)) => match std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            Some(n) => {
                report.violation_count = Some(n);
                ImaFileStatus::Readable
            }
            None => ImaFileStatus::Unreadable,
        },
        Err(e) => from_read_result::<()>(Err(e))
            .err()
            .unwrap_or(ImaFileRead::Unreadable)
            .status(),
    };
    report.violations = violations_status;

    // Policy is write-only on typical hosts (0200 root:root); record its status
    // without requiring it for completeness.
    let policy_status = match read_ima_entry(
        &ima_link,
        &ima_canon,
        "policy",
        false,
        MAX_POLICY_BYTES,
        false,
        securityfs_magic,
    ) {
        Ok(_) => ImaFileStatus::Readable,
        Err(e) => from_read_result::<()>(Err(e))
            .err()
            .unwrap_or(ImaFileRead::Unreadable)
            .status(),
    };
    report.policy = policy_status;

    report.evidence_complete = report.status == ImaPostureStatus::Active
        && report.measurement_count.is_some()
        && report.violation_count == Some(0)
        && report.ascii_runtime_measurements == ImaFileStatus::Readable
        && report.hash_algorithm.is_some();

    report
}

fn dm_verity_module_present(paths: &ProbePaths) -> Result<bool, ()> {
    let module = paths.sys_root.join("module/dm_verity");
    match std::fs::symlink_metadata(&module) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(());
            }
            dir_matches_expected_fs(&module, paths.expected_magic(SYSFS_MAGIC)).map_err(|_| ())?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

fn read_dm_text(path: &Path, expected_magic: Option<i64>) -> Result<String, ()> {
    let bytes = read_regular_bounded(path, MAX_DM_META_BYTES, expected_magic).map_err(|_| ())?;
    String::from_utf8(bytes)
        .map(|s| s.trim().to_string())
        .map_err(|_| ())
}

fn probe_dm_verity(paths: &ProbePaths) -> DmVerityReport {
    let block = paths.sys_root.join("block");
    let sysfs_magic = paths.expected_magic(SYSFS_MAGIC);
    let module_probe = dm_verity_module_present(paths);
    let module_present = matches!(module_probe, Ok(true));
    if dir_matches_expected_fs(&block, sysfs_magic).is_err() {
        return DmVerityReport {
            status: DmVerityStatus::Unknown,
            dm_devices_examined: 0,
            verity_devices: Vec::new(),
            module_present,
        };
    }
    let read_dir = match std::fs::read_dir(&block) {
        Ok(rd) => rd,
        Err(_) => {
            return DmVerityReport {
                status: DmVerityStatus::Unknown,
                dm_devices_examined: 0,
                verity_devices: Vec::new(),
                module_present,
            };
        }
    };

    let mut dm_paths: Vec<(String, PathBuf)> = Vec::new();
    let mut dir_incomplete = false;
    for entry in read_dir {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                dir_incomplete = true;
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with("dm-") {
            continue;
        }
        if dm_paths.len() >= MAX_DM_DEVICES {
            dir_incomplete = true;
            break;
        }
        dm_paths.push((name.to_string(), entry.path()));
    }
    dm_paths.sort_by(|a, b| a.0.cmp(&b.0));

    if dm_paths.is_empty() {
        let status = if dir_incomplete || module_probe.is_err() {
            DmVerityStatus::Unknown
        } else if module_present {
            DmVerityStatus::Absent
        } else {
            DmVerityStatus::Unsupported
        };
        return DmVerityReport {
            status,
            dm_devices_examined: 0,
            verity_devices: Vec::new(),
            module_present,
        };
    }

    let mut verity_devices: Vec<String> = Vec::new();
    let mut metadata_incomplete = dir_incomplete || module_probe.is_err();
    for (dev_name, dev_path) in &dm_paths {
        // The mapping name is read for metadata completeness only. A device
        // whose name merely starts with "verity" is never accepted as verity.
        let name = read_dm_text(&dev_path.join("dm/name"), sysfs_magic);
        if !matches!(name, Ok(ref v) if !v.is_empty()) {
            metadata_incomplete = true;
        }
        let uuid = match read_dm_text(&dev_path.join("dm/uuid"), sysfs_magic) {
            Ok(v) => Some(v),
            Err(()) => {
                metadata_incomplete = true;
                None
            }
        };
        let mut is_verity = false;
        if module_present {
            if let Some(uuid) = uuid.as_deref() {
                let upper = uuid.to_ascii_uppercase();
                if upper.starts_with("CRYPT-VERITY-") || upper.starts_with("VERITY-") {
                    is_verity = true;
                }
            }
        }
        if is_verity && !verity_devices.contains(dev_name) {
            verity_devices.push(dev_name.clone());
        }
    }

    let status = if !verity_devices.is_empty() {
        DmVerityStatus::Active
    } else if metadata_incomplete {
        DmVerityStatus::Unknown
    } else {
        DmVerityStatus::Absent
    };

    DmVerityReport {
        status,
        dm_devices_examined: dm_paths.len(),
        verity_devices,
        module_present,
    }
}

fn issue(key: &str, severity: IssueSeverity, summary: impl Into<String>) -> OsHardeningIssue {
    OsHardeningIssue {
        key: key.to_string(),
        severity,
        summary: summary.into(),
    }
}

fn evaluate_tier_and_issues(
    secure_boot: SecureBootStatus,
    lockdown: LockdownReport,
    ima: ImaReport,
    dm_verity: DmVerityReport,
    policy: &OsHardeningConfig,
) -> (HardeningTier, Vec<OsHardeningIssue>) {
    let mut issues = Vec::new();

    match secure_boot {
        SecureBootStatus::Enabled => {}
        SecureBootStatus::Disabled => {
            issues.push(issue(
                "secure_boot_disabled",
                IssueSeverity::High,
                "UEFI Secure Boot is disabled (SecureBoot=0)",
            ));
        }
        SecureBootStatus::SetupMode => {
            issues.push(issue(
                "secure_boot_setup_mode",
                IssueSeverity::High,
                "UEFI firmware is in Setup Mode (SetupMode=1); platform keys are not enforced",
            ));
        }
        SecureBootStatus::Unsupported => {
            if policy.require_secure_boot {
                issues.push(issue(
                    "secure_boot_unsupported",
                    IssueSeverity::High,
                    "Secure Boot efivars are unavailable and Secure Boot is required",
                ));
            }
        }
        SecureBootStatus::Unknown => {
            if policy.require_secure_boot {
                issues.push(issue(
                    "secure_boot_unknown",
                    IssueSeverity::Medium,
                    "Secure Boot state could not be determined from efivars",
                ));
            }
        }
    }

    match lockdown.status {
        LockdownProbeStatus::Observed => {
            if let Some(active) = lockdown.active_mode {
                if active < policy.minimum_lockdown {
                    issues.push(issue(
                        "lockdown_below_minimum",
                        IssueSeverity::High,
                        format!(
                            "kernel lockdown mode {} is below required minimum {}",
                            active.as_str(),
                            policy.minimum_lockdown.as_str()
                        ),
                    ));
                }
            }
        }
        LockdownProbeStatus::Unsupported => {
            if policy.minimum_lockdown > LockdownMode::None {
                issues.push(issue(
                    "lockdown_unsupported",
                    IssueSeverity::High,
                    "kernel lockdown interface is unavailable while a minimum lockdown mode is required",
                ));
            }
        }
        LockdownProbeStatus::Unknown => {
            if policy.minimum_lockdown > LockdownMode::None {
                issues.push(issue(
                    "lockdown_unknown",
                    IssueSeverity::Medium,
                    "kernel lockdown mode could not be determined",
                ));
            }
        }
    }

    if ima.status == ImaPostureStatus::Active {
        if let Some(v) = ima.violation_count {
            if v > 0 {
                issues.push(issue(
                    "ima_violations",
                    IssueSeverity::High,
                    format!("IMA reported {v} runtime integrity violation(s)"),
                ));
            }
        }
        if !ima.evidence_complete {
            issues.push(issue(
                "ima_evidence_incomplete",
                IssueSeverity::Medium,
                "IMA is active but measurement evidence is incomplete or unreadable",
            ));
        }
    } else if ima.status == ImaPostureStatus::Unsupported {
        if policy.require_ima {
            issues.push(issue(
                "ima_unsupported_required",
                IssueSeverity::High,
                "IMA is unavailable and required by policy",
            ));
        }
    } else if policy.require_ima {
        issues.push(issue(
            "ima_unknown_required",
            IssueSeverity::Medium,
            "IMA posture could not be determined and is required by policy",
        ));
    }

    if policy.require_dm_verity {
        match dm_verity.status {
            DmVerityStatus::Active => {}
            DmVerityStatus::Absent => issues.push(issue(
                "dm_verity_absent_required",
                IssueSeverity::High,
                "no active dm-verity device was found and dm-verity is required by policy",
            )),
            DmVerityStatus::Unsupported => issues.push(issue(
                "dm_verity_unsupported_required",
                IssueSeverity::High,
                "dm-verity is unavailable and required by policy",
            )),
            DmVerityStatus::Unknown => issues.push(issue(
                "dm_verity_unknown_required",
                IssueSeverity::Medium,
                "dm-verity state could not be determined and is required by policy",
            )),
        }
    }

    let sb_enabled = secure_boot == SecureBootStatus::Enabled;
    let sb_requirement_met = !policy.require_secure_boot || sb_enabled;

    let effective_lockdown_min = std::cmp::max(policy.minimum_lockdown, LockdownMode::Integrity);
    let lockdown_meets_integrity_min = lockdown
        .active_mode
        .is_some_and(|m| m >= effective_lockdown_min);
    let lockdown_meets_configured = lockdown.meets_minimum == Some(true);

    let ima_ok_for_baseline = !policy.require_ima
        || (ima.status == ImaPostureStatus::Active && ima.violation_count == Some(0));
    let ima_ok_for_hardened = ima.status == ImaPostureStatus::Active
        && ima.violation_count == Some(0)
        && ima.evidence_complete;
    let dm_verity_ok = !policy.require_dm_verity || dm_verity.status == DmVerityStatus::Active;

    let hardened =
        sb_enabled && lockdown_meets_integrity_min && ima_ok_for_hardened && dm_verity_ok;
    let baseline =
        sb_requirement_met && lockdown_meets_configured && ima_ok_for_baseline && dm_verity_ok;

    let sb_known_failure = policy.require_secure_boot
        && matches!(
            secure_boot,
            SecureBootStatus::Disabled
                | SecureBootStatus::SetupMode
                | SecureBootStatus::Unsupported
        );
    let lockdown_known_failure = match lockdown.status {
        LockdownProbeStatus::Observed => lockdown
            .active_mode
            .is_some_and(|active| active < policy.minimum_lockdown),
        LockdownProbeStatus::Unsupported => policy.minimum_lockdown > LockdownMode::None,
        LockdownProbeStatus::Unknown => false,
    };
    let ima_known_failure = (ima.status == ImaPostureStatus::Active
        && ima.violation_count.is_some_and(|v| v > 0))
        || (ima.status == ImaPostureStatus::Unsupported && policy.require_ima);
    let dm_verity_known_failure = policy.require_dm_verity
        && matches!(
            dm_verity.status,
            DmVerityStatus::Absent | DmVerityStatus::Unsupported
        );

    let known_failure =
        sb_known_failure || lockdown_known_failure || ima_known_failure || dm_verity_known_failure;
    let tier = if known_failure {
        HardeningTier::Standard
    } else if hardened {
        HardeningTier::Hardened
    } else if baseline {
        HardeningTier::Baseline
    } else {
        HardeningTier::Unknown
    };

    (tier, issues)
}

/// Probe the host roots and evaluate the hardening tier and policy issues.
pub fn assess(paths: &ProbePaths, policy: &OsHardeningConfig) -> OsHardeningPosture {
    assess_with_parts(
        probe_secure_boot(paths),
        probe_lockdown(paths, policy.minimum_lockdown),
        probe_ima(paths),
        probe_dm_verity(paths),
        policy,
    )
}

fn assess_with_parts(
    secure_boot: SecureBootStatus,
    lockdown: LockdownReport,
    ima: ImaReport,
    dm_verity: DmVerityReport,
    policy: &OsHardeningConfig,
) -> OsHardeningPosture {
    let (tier, issues) = evaluate_tier_and_issues(
        secure_boot,
        lockdown.clone(),
        ima.clone(),
        dm_verity.clone(),
        policy,
    );
    OsHardeningPosture {
        tier,
        secure_boot,
        lockdown,
        ima,
        dm_verity,
        issues,
    }
}

fn issue_to_finding(
    issue: &OsHardeningIssue,
    posture: &OsHardeningPosture,
    policy: &OsHardeningConfig,
    ts_ns: u64,
) -> Finding {
    let severity = match issue.severity {
        IssueSeverity::High => Severity::High,
        IssueSeverity::Medium => Severity::Medium,
    };
    Finding {
        source_ts_ns: ts_ns,
        event_type: FindingType::OsPosture,
        severity,
        summary: format!(
            "OS hardening posture [{}]: {} (tier {})",
            issue.key,
            issue.summary,
            posture.tier.as_str()
        ),
        detail: serde_json::json!({
            "reason": "os_hardening_posture",
            "issue": issue.key,
            "severity": issue.severity.as_str(),
            "tier": posture.tier.as_str(),
            "policy": policy,
            "posture": posture,
        }),
        process: ProcessInfo {
            pid: 0,
            ppid: 0,
            uid: 0,
            comm: "os-hardening".to_string(),
            exe: None,
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
    }
}

/// Deduplicates OS-hardening findings by the currently active issue-key set.
/// A key that resolves is removed; if it reappears later it is reported again.
/// The monotonic IMA violation counter is tracked separately: every increase
/// re-emits `ima_violations` even though that key remains active between polls.
#[derive(Debug, Default)]
pub struct OsHardeningMonitor {
    active_issue_keys: BTreeSet<String>,
    last_violation_count: Option<u64>,
}

impl OsHardeningMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.active_issue_keys.clear();
        self.last_violation_count = None;
    }

    #[cfg(test)]
    pub fn active_issue_count(&self) -> usize {
        self.active_issue_keys.len()
    }

    #[allow(dead_code)] // observed by integration tests and library consumers
    pub fn last_violation_count(&self) -> Option<u64> {
        self.last_violation_count
    }

    pub fn poll(
        &mut self,
        paths: &ProbePaths,
        policy: &OsHardeningConfig,
        ts_ns: u64,
    ) -> (OsHardeningPosture, Vec<Finding>) {
        let posture = assess(paths, policy);
        let current: BTreeSet<String> = posture.issues.iter().map(|i| i.key.clone()).collect();
        let mut emit_keys: BTreeSet<String> = current
            .difference(&self.active_issue_keys)
            .cloned()
            .collect();
        if let Some(count) = posture.ima.violation_count {
            let increased = self
                .last_violation_count
                .is_none_or(|previous| count > previous);
            if count > 0 && current.contains("ima_violations") && increased {
                emit_keys.insert("ima_violations".to_string());
            }
            self.last_violation_count = Some(count);
        } else {
            self.last_violation_count = None;
        }
        let findings: Vec<Finding> = emit_keys
            .iter()
            .filter_map(|key| {
                posture
                    .issues
                    .iter()
                    .find(|i| &i.key == key)
                    .map(|issue| issue_to_finding(issue, &posture, policy, ts_ns))
            })
            .collect();
        self.active_issue_keys = current;
        (posture, findings)
    }
}

/// Human-readable one-line summary used by `--doctor` and operational logs.
pub fn posture_summary(posture: &OsHardeningPosture) -> String {
    format!(
        "tier={} secure_boot={} lockdown={}({}) ima={}(complete={}) dm_verity={} issues={}",
        posture.tier.as_str(),
        posture.secure_boot.as_str(),
        posture.lockdown.status.as_str(),
        posture
            .lockdown
            .active_mode
            .map(LockdownMode::as_str)
            .unwrap_or("none"),
        posture.ima.status.as_str(),
        posture.ima.evidence_complete,
        posture.dm_verity.status.as_str(),
        posture.issues.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_root(tag: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "warden-os-hardening-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create test root");
        p
    }

    fn paths(root: &Path) -> ProbePaths {
        ProbePaths::new(root.join("sys"), root.join("proc"))
    }

    fn write_efi_var(root: &Path, name: &str, value: u8) {
        let dir = root.join("sys/firmware/efi/efivars");
        std::fs::create_dir_all(&dir).expect("create efivars");
        let bytes = [0x06u8, 0x00, 0x00, 0x00, value];
        std::fs::write(dir.join(name), bytes).expect("write efivar");
    }

    fn write_hardened_ima(root: &Path) -> PathBuf {
        let sec = root.join("sys/kernel/security");
        let ima = sec.join("integrity/ima");
        std::fs::create_dir_all(&ima).expect("create ima dir");
        std::os::unix::fs::symlink("integrity/ima", sec.join("ima")).expect("ima symlink");
        std::fs::write(
            ima.join("ascii_runtime_measurements_sha1"),
            "10 0123456789abcdef0123456789abcdef01234567 ima-ng sha1:0123456789abcdef0123456789abcdef01234567 /usr/bin/warden\n",
        )
        .expect("ascii measurements");
        std::os::unix::fs::symlink(
            "ascii_runtime_measurements_sha1",
            ima.join("ascii_runtime_measurements"),
        )
        .expect("ascii symlink");
        std::fs::write(ima.join("binary_runtime_measurements_sha1"), b"BINARY")
            .expect("binary measurements");
        std::os::unix::fs::symlink(
            "binary_runtime_measurements_sha1",
            ima.join("binary_runtime_measurements"),
        )
        .expect("binary symlink");
        std::fs::write(ima.join("runtime_measurements_count"), "42\n").expect("count");
        std::fs::write(ima.join("violations"), "0\n").expect("violations");
        std::fs::write(ima.join("policy"), "dont_measure fsmagic=0x9fa0\n").expect("policy");
        sec
    }

    fn hardened_fixture(tag: &str) -> PathBuf {
        let root = temp_root(tag);
        write_efi_var(&root, SECURE_BOOT_VAR, 1);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        let sec = root.join("sys/kernel/security");
        std::fs::create_dir_all(&sec).expect("securityfs");
        std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n")
            .expect("lockdown");
        write_hardened_ima(&root);
        let dm = root.join("sys/block/dm-0/dm");
        std::fs::create_dir_all(&dm).expect("dm dir");
        std::fs::write(dm.join("name"), "vroot\n").expect("dm name");
        std::fs::write(dm.join("uuid"), "CRYPT-VERITY-1234-5678-90ab-cdef\n").expect("dm uuid");
        std::fs::create_dir_all(root.join("sys/module/dm_verity")).expect("module");
        std::fs::create_dir_all(root.join("proc")).expect("proc");
        std::fs::write(
            root.join("proc/cmdline"),
            "root=/dev/vda ro ima_policy=tcb ima_appraise=fix\n",
        )
        .expect("cmdline");
        root
    }

    #[test]
    fn hardened_fixture_reaches_hardened_tier_and_surfaces_sha1() {
        let root = hardened_fixture("hardened");
        let policy = OsHardeningConfig::default();
        let posture = assess(&paths(&root), &policy);
        assert_eq!(posture.secure_boot, SecureBootStatus::Enabled);
        assert_eq!(posture.lockdown.status, LockdownProbeStatus::Observed);
        assert_eq!(posture.lockdown.active_mode, Some(LockdownMode::Integrity));
        assert_eq!(posture.ima.status, ImaPostureStatus::Active);
        assert_eq!(
            posture.ima.runtime_measurements_count,
            ImaFileStatus::Readable
        );
        assert_eq!(posture.ima.measurement_count, Some(42));
        assert_eq!(posture.ima.violation_count, Some(0));
        assert_eq!(posture.ima.hash_algorithm.as_deref(), Some("sha1"));
        assert!(posture.ima.evidence_complete);
        assert_eq!(posture.ima.boot_cmdline_ima_policy.as_deref(), Some("tcb"));
        assert_eq!(
            posture.ima.boot_cmdline_ima_appraise.as_deref(),
            Some("fix")
        );
        assert_eq!(posture.dm_verity.status, DmVerityStatus::Active);
        assert_eq!(posture.dm_verity.verity_devices, vec!["dm-0".to_string()]);
        assert_eq!(posture.tier, HardeningTier::Hardened);
        assert!(posture.issues.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn secure_boot_statuses_are_distinct() {
        let root = temp_root("sb");
        let p = paths(&root);
        let policy = OsHardeningConfig::default();
        assert_eq!(
            assess(&p, &policy).secure_boot,
            SecureBootStatus::Unsupported
        );
        write_efi_var(&root, SECURE_BOOT_VAR, 0);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        assert_eq!(assess(&p, &policy).secure_boot, SecureBootStatus::Disabled);
        write_efi_var(&root, SECURE_BOOT_VAR, 1);
        write_efi_var(&root, SETUP_MODE_VAR, 1);
        assert_eq!(assess(&p, &policy).secure_boot, SecureBootStatus::SetupMode);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        assert_eq!(assess(&p, &policy).secure_boot, SecureBootStatus::Enabled);
        // Malformed value length => Unknown, never Enabled.
        let dir = root.join("sys/firmware/efi/efivars");
        std::fs::write(dir.join(SETUP_MODE_VAR), [0u8; 4]).expect("malformed");
        assert_eq!(assess(&p, &policy).secure_boot, SecureBootStatus::Unknown);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn secure_boot_unreadable_variable_is_unknown_not_disabled() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = temp_root("sb-unreadable");
        write_efi_var(&root, SECURE_BOOT_VAR, 0);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        let path = root.join("sys/firmware/efi/efivars").join(SETUP_MODE_VAR);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let posture = assess(&paths(&root), &OsHardeningConfig::default());
        assert_eq!(posture.secure_boot, SecureBootStatus::Unknown);
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lockdown_below_minimum_and_unknown_are_separated() {
        let root = temp_root("lockdown");
        let policy = OsHardeningConfig::default();
        let p = paths(&root);
        let missing = assess(&p, &policy);
        assert_eq!(missing.lockdown.status, LockdownProbeStatus::Unsupported);
        assert!(missing
            .issues
            .iter()
            .any(|i| i.key == "lockdown_unsupported"));

        let sec = root.join("sys/kernel/security");
        std::fs::create_dir_all(&sec).expect("securityfs");
        std::fs::write(sec.join("lockdown"), "[none] integrity confidentiality\n")
            .expect("lockdown");
        let none = assess(&p, &policy);
        assert_eq!(none.lockdown.active_mode, Some(LockdownMode::None));
        assert!(none
            .issues
            .iter()
            .any(|i| i.key == "lockdown_below_minimum"));
        assert_eq!(none.tier, HardeningTier::Standard);

        std::fs::write(sec.join("lockdown"), "garbage-without-brackets\n").expect("lockdown");
        let unknown = assess(&p, &policy);
        assert_eq!(unknown.lockdown.status, LockdownProbeStatus::Unknown);
        assert!(unknown.issues.iter().any(|i| i.key == "lockdown_unknown"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ima_symlink_escape_and_permission_denied_stay_incomplete_or_unknown() {
        let root = hardened_fixture("ima-escape");
        let p = paths(&root);
        let policy = OsHardeningConfig::default();
        // Replace measurement symlink with one escaping the IMA directory.
        let ima = root.join("sys/kernel/security/integrity/ima");
        let ascii = ima.join("ascii_runtime_measurements");
        std::fs::remove_file(&ascii).expect("remove symlink");
        let outside = root.join("outside_measurements_sha1");
        std::fs::write(&outside, "10 00 ima-ng sha1:00 /x\n").expect("outside");
        std::os::unix::fs::symlink(&outside, &ascii).expect("escape symlink");
        let posture = assess(&p, &policy);
        assert_eq!(
            posture.ima.ascii_runtime_measurements,
            ImaFileStatus::Unreadable
        );
        assert!(!posture.ima.evidence_complete);
        assert!(posture
            .issues
            .iter()
            .any(|i| i.key == "ima_evidence_incomplete"));

        // A symlink for ima itself escaping securityfs must make IMA Unknown.
        let sec = root.join("sys/kernel/security");
        std::fs::remove_file(sec.join("ima")).expect("remove ima link");
        let escaped_ima = root.join("escaped_ima");
        std::fs::create_dir_all(&escaped_ima).expect("escaped dir");
        std::os::unix::fs::symlink(&escaped_ima, sec.join("ima")).expect("escape ima");
        let posture2 = assess(&p, &policy);
        assert_eq!(posture2.ima.status, ImaPostureStatus::Unknown);
        assert_eq!(
            posture2.ima.runtime_measurements_count,
            ImaFileStatus::Unreadable
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ima_missing_securityfs_is_unknown_and_no_ima_is_unsupported() {
        let root = temp_root("ima-missing");
        let p = paths(&root);
        let policy = OsHardeningConfig::default();
        assert_eq!(assess(&p, &policy).ima.status, ImaPostureStatus::Unknown);
        std::fs::create_dir_all(root.join("sys/kernel/security")).expect("securityfs");
        assert_eq!(
            assess(&p, &policy).ima.status,
            ImaPostureStatus::Unsupported
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dm_verity_never_reports_absent_when_metadata_is_unreadable() {
        let root = temp_root("dm");
        let p = paths(&root);
        let policy = OsHardeningConfig::default();
        // Missing /sys/block => Unknown.
        assert_eq!(
            assess(&p, &policy).dm_verity.status,
            DmVerityStatus::Unknown
        );
        std::fs::create_dir_all(root.join("sys/block")).expect("block");
        // No dm devices, no module => Unsupported.
        assert_eq!(
            assess(&p, &policy).dm_verity.status,
            DmVerityStatus::Unsupported
        );
        std::fs::create_dir_all(root.join("sys/module/dm_verity")).expect("module");
        assert_eq!(assess(&p, &policy).dm_verity.status, DmVerityStatus::Absent);
        // dm device with missing metadata => Unknown, never Absent.
        std::fs::create_dir_all(root.join("sys/block/dm-0")).expect("dm0");
        assert_eq!(
            assess(&p, &policy).dm_verity.status,
            DmVerityStatus::Unknown
        );
        let dm = root.join("sys/block/dm-0/dm");
        std::fs::create_dir_all(&dm).expect("dm metadata");
        std::fs::write(dm.join("name"), "cryptroot\n").expect("name");
        std::fs::write(dm.join("uuid"), "").expect("uuid");
        assert_eq!(assess(&p, &policy).dm_verity.status, DmVerityStatus::Absent);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tier_policy_required_ima_and_dm_verity_report_independently() {
        let root = temp_root("tier");
        write_efi_var(&root, SECURE_BOOT_VAR, 1);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        std::fs::create_dir_all(root.join("sys/kernel/security")).expect("sec");
        std::fs::write(
            root.join("sys/kernel/security/lockdown"),
            "none [integrity] confidentiality\n",
        )
        .expect("lockdown");
        // An existing but empty /sys/block distinguishes "no dm support at all"
        // (Unsupported) from missing evidence (Unknown).
        std::fs::create_dir_all(root.join("sys/block")).expect("sysblock");
        let policy = OsHardeningConfig {
            require_ima: true,
            require_dm_verity: true,
            ..OsHardeningConfig::default()
        };
        let posture = assess(&paths(&root), &policy);
        assert_eq!(posture.ima.status, ImaPostureStatus::Unsupported);
        assert!(posture
            .issues
            .iter()
            .any(|i| i.key == "ima_unsupported_required"));
        assert!(posture
            .issues
            .iter()
            .any(|i| i.key == "dm_verity_unsupported_required"));
        // Both required IMA and required dm-verity are unsupported here, so
        // both gate the tier as known failures (Standard).
        assert_eq!(posture.tier, HardeningTier::Standard);

        let policy2 = OsHardeningConfig::default();
        let posture2 = assess(&paths(&root), &policy2);
        assert_eq!(posture2.tier, HardeningTier::Baseline);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn monitor_deduplicates_active_issue_keys_and_reemits_after_resolution() {
        let root = temp_root("monitor");
        write_efi_var(&root, SECURE_BOOT_VAR, 0);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        let p = paths(&root);
        let policy = OsHardeningConfig::default();
        let mut monitor = OsHardeningMonitor::new();
        let (_, first) = monitor.poll(&p, &policy, 1);
        let keys: Vec<String> = first
            .iter()
            .filter_map(|f| f.detail.get("issue").and_then(|v| v.as_str()))
            .map(str::to_string)
            .collect();
        assert!(keys.contains(&"secure_boot_disabled".to_string()));
        assert!(keys.contains(&"lockdown_unsupported".to_string()));
        assert!(first.iter().all(|f| !f.wants_kill));
        assert!(first
            .iter()
            .all(|f| f.event_type_str() == "endpoint:os_posture"));
        assert!(first[0].detail.get("posture").is_some());
        assert!(first[0].detail.get("policy").is_some());

        // Same posture again => no duplicate emission.
        let (_, second) = monitor.poll(&p, &policy, 2);
        assert!(second.is_empty());

        // Resolve Secure Boot and lockdown; no re-emit for remaining key.
        write_efi_var(&root, SECURE_BOOT_VAR, 1);
        std::fs::create_dir_all(root.join("sys/kernel/security")).expect("sec");
        std::fs::write(
            root.join("sys/kernel/security/lockdown"),
            "none [integrity] confidentiality\n",
        )
        .expect("lockdown");
        let (_, third) = monitor.poll(&p, &policy, 3);
        assert!(third.is_empty());
        assert_eq!(monitor.active_issue_count(), 0);

        // Regress Secure Boot => key is newly active again and re-emits.
        write_efi_var(&root, SECURE_BOOT_VAR, 0);
        let (_, fourth) = monitor.poll(&p, &policy, 4);
        assert!(fourth.iter().any(
            |f| f.detail.get("issue").and_then(|v| v.as_str()) == Some("secure_boot_disabled")
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}

//! RC8 Wave-5 OS hardening posture tests.
//!
//! Fixture-driven coverage for Secure Boot, kernel lockdown, IMA, dm-verity,
//! tier policy, monitor deduplication, doctor/CIS/cloud exposure, the shipped
//! deployment profile, and source guards proving Warden never edits host
//! boot/key/kernel policy.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use warden::cis_audit::{AgentRuntimeContext, CisAuditEngine, CisStatus};
use warden::config::{Config, OsHardeningConfig};
use warden::os_hardening::{
    assess, DmVerityStatus, HardeningTier, ImaFileStatus, ImaPostureStatus, LockdownMode,
    LockdownProbeStatus, OsHardeningMonitor, ProbePaths, SecureBootStatus, SECURE_BOOT_VAR,
    SETUP_MODE_VAR,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("warden_rc8_w5_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

fn write_efi_var(root: &Path, name: &str, value: u8) {
    let dir = root.join("sys/firmware/efi/efivars");
    std::fs::create_dir_all(&dir).expect("create efivars");
    std::fs::write(dir.join(name), [0x06u8, 0, 0, 0, value]).expect("write efivar");
}

fn write_hardened_ima(root: &Path) {
    let sec = root.join("sys/kernel/security");
    let ima = sec.join("integrity/ima");
    std::fs::create_dir_all(&ima).expect("create ima");
    std::os::unix::fs::symlink("integrity/ima", sec.join("ima")).expect("ima symlink");
    std::fs::write(
        ima.join("ascii_runtime_measurements_sha256"),
        "10 0123456789abcdef0123456789abcdef01234567 ima-ng sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /usr/bin/warden\n",
    )
    .expect("ascii measurements");
    std::os::unix::fs::symlink(
        "ascii_runtime_measurements_sha256",
        ima.join("ascii_runtime_measurements"),
    )
    .expect("ascii symlink");
    std::fs::write(ima.join("binary_runtime_measurements_sha256"), b"BINARY")
        .expect("binary measurements");
    std::os::unix::fs::symlink(
        "binary_runtime_measurements_sha256",
        ima.join("binary_runtime_measurements"),
    )
    .expect("binary symlink");
    std::fs::write(ima.join("runtime_measurements_count"), "42\n").expect("count");
    std::fs::write(ima.join("violations"), "0\n").expect("violations");
    std::fs::write(ima.join("policy"), "dont_measure fsmagic=0x9fa0\n").expect("policy");
}

fn hardened_fixture(tag: &str) -> PathBuf {
    let root = fresh_temp_dir(tag);
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    let sec = root.join("sys/kernel/security");
    std::fs::create_dir_all(&sec).expect("securityfs");
    std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n").expect("lockdown");
    write_hardened_ima(&root);
    let dm = root.join("sys/block/dm-0/dm");
    std::fs::create_dir_all(&dm).expect("dm dir");
    std::fs::write(dm.join("name"), "vroot\n").expect("dm name");
    std::fs::write(dm.join("uuid"), "CRYPT-VERITY-1234-5678-90ab-cdef\n").expect("dm uuid");
    std::fs::write(dm.join("target_type"), "verity\n").expect("dm target type");
    std::fs::write(dm.join("status"), "V\n").expect("dm status");
    std::fs::write(root.join("sys/block/dm-0/dev"), "253:0\n").expect("dm dev");
    std::fs::create_dir_all(root.join("sys/module/dm_verity")).expect("module");
    std::fs::create_dir_all(root.join("proc/self")).expect("proc");
    std::fs::write(
        root.join("proc/self/mountinfo"),
        "36 35 253:0 / / ro,relatime shared:1 - ext4 /dev/mapper/vroot ro\n",
    )
    .expect("mountinfo");
    std::fs::write(
        root.join("proc/cmdline"),
        "root=/dev/vda ro ima_policy=tcb ima_appraise=fix\n",
    )
    .expect("cmdline");
    root
}

fn paths(root: &Path) -> ProbePaths {
    ProbePaths::new(root.join("sys"), root.join("proc"))
}

fn issue_keys(posture: &warden::os_hardening::OsHardeningPosture) -> Vec<&str> {
    posture.issues.iter().map(|i| i.key.as_str()).collect()
}

#[test]
fn rc8_w5_hardened_fixture_reports_full_posture() {
    let root = hardened_fixture("hardened");
    let posture = assess(&paths(&root), &OsHardeningConfig::default());
    assert_eq!(posture.secure_boot, SecureBootStatus::Enabled);
    assert_eq!(posture.lockdown.status, LockdownProbeStatus::Observed);
    assert_eq!(posture.lockdown.active_mode, Some(LockdownMode::Integrity));
    assert_eq!(posture.lockdown.meets_minimum, Some(true));
    assert_eq!(posture.ima.status, ImaPostureStatus::Active);
    assert_eq!(
        posture.ima.ascii_runtime_measurements,
        ImaFileStatus::Readable
    );
    assert_eq!(posture.ima.measurement_count, Some(42));
    assert_eq!(posture.ima.violation_count, Some(0));
    assert_eq!(posture.ima.hash_algorithm.as_deref(), Some("sha256"));
    assert_eq!(posture.ima.boot_cmdline_ima_policy.as_deref(), Some("tcb"));
    assert_eq!(
        posture.ima.boot_cmdline_ima_appraise.as_deref(),
        Some("fix")
    );
    assert!(posture.ima.evidence_complete);
    assert_eq!(posture.dm_verity.status, DmVerityStatus::Active);
    assert_eq!(posture.dm_verity.verity_devices, vec!["dm-0".to_string()]);
    assert_eq!(posture.dm_verity.verity_mounts, vec!["dm-0:/".to_string()]);
    assert!(posture.dm_verity.table_status_verified);
    assert!(posture.dm_verity.system_mount_verified);
    assert_eq!(posture.tier, HardeningTier::Hardened);
    assert!(
        posture.issues.is_empty(),
        "unexpected issues: {:?}",
        posture.issues
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_secure_boot_states_and_issues_are_distinct() {
    let policy = OsHardeningConfig::default();

    // Missing efivars => unsupported (High when required).
    let root = fresh_temp_dir("sb_missing");
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.secure_boot, SecureBootStatus::Unsupported);
    assert!(issue_keys(&posture).contains(&"secure_boot_unsupported"));
    let issue = posture
        .issues
        .iter()
        .find(|i| i.key == "secure_boot_unsupported")
        .unwrap();
    assert_eq!(issue.severity.as_str(), "high");
    let _ = std::fs::remove_dir_all(&root);

    // SecureBoot=0 + SetupMode=0 => disabled.
    let root = fresh_temp_dir("sb_disabled");
    write_efi_var(&root, SECURE_BOOT_VAR, 0);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.secure_boot, SecureBootStatus::Disabled);
    assert!(issue_keys(&posture).contains(&"secure_boot_disabled"));
    assert_eq!(posture.tier, HardeningTier::Standard);

    // SetupMode=1 dominates.
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    write_efi_var(&root, SETUP_MODE_VAR, 1);
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.secure_boot, SecureBootStatus::SetupMode);
    assert!(issue_keys(&posture).contains(&"secure_boot_setup_mode"));

    // Malformed variable => unknown (Medium), never enabled.
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    let setup_path = root.join("sys/firmware/efi/efivars").join(SETUP_MODE_VAR);
    std::fs::write(&setup_path, [0u8; 4]).unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.secure_boot, SecureBootStatus::Unknown);
    assert!(issue_keys(&posture).contains(&"secure_boot_unknown"));
    let issue = posture
        .issues
        .iter()
        .find(|i| i.key == "secure_boot_unknown")
        .unwrap();
    assert_eq!(issue.severity.as_str(), "medium");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_lockdown_and_ima_failures_never_collapse_to_pass() {
    let root = hardened_fixture("lockdown_bad");
    let policy = OsHardeningConfig::default();

    // Lockdown none is below the integrity minimum.
    let sec = root.join("sys/kernel/security");
    std::fs::write(sec.join("lockdown"), "[none] integrity confidentiality\n").unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.lockdown.active_mode, Some(LockdownMode::None));
    assert_eq!(posture.lockdown.meets_minimum, Some(false));
    assert!(issue_keys(&posture).contains(&"lockdown_below_minimum"));
    assert_eq!(posture.tier, HardeningTier::Standard);

    // Malformed lockdown is Unknown, not none.
    std::fs::write(sec.join("lockdown"), "not-a-lockdown-listing\n").unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.lockdown.status, LockdownProbeStatus::Unknown);
    assert_eq!(posture.lockdown.meets_minimum, None);
    assert!(issue_keys(&posture).contains(&"lockdown_unknown"));

    // Restore lockdown integrity then inject IMA violation.
    std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n").unwrap();
    std::fs::write(sec.join("integrity/ima/violations"), "2\n").unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.ima.violation_count, Some(2));
    assert!(issue_keys(&posture).contains(&"ima_violations"));
    assert_eq!(posture.tier, HardeningTier::Standard);

    // Unreadable/escaping IMA measurement symlink => incomplete evidence, no Pass.
    std::fs::write(sec.join("integrity/ima/violations"), "0\n").unwrap();
    let ascii = sec.join("integrity/ima/ascii_runtime_measurements");
    std::fs::remove_file(&ascii).unwrap();
    let outside = root.join("outside_measurements_sha1");
    std::fs::write(&outside, "10 00 ima-ng sha1:00 /x\n").unwrap();
    std::os::unix::fs::symlink(&outside, &ascii).unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(
        posture.ima.ascii_runtime_measurements,
        ImaFileStatus::Unreadable
    );
    assert!(!posture.ima.evidence_complete);
    assert!(issue_keys(&posture).contains(&"ima_evidence_incomplete"));

    // Missing securityfs => IMA Unknown; securityfs without ima => Unsupported.
    std::fs::remove_dir_all(sec.join("integrity")).unwrap();
    std::fs::remove_file(sec.join("ima")).unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.ima.status, ImaPostureStatus::Unsupported);
    assert_eq!(posture.ima.measurement_count, None);
    let policy_required = OsHardeningConfig {
        require_ima: true,
        ..OsHardeningConfig::default()
    };
    let posture = assess(&paths(&root), &policy_required);
    assert!(issue_keys(&posture).contains(&"ima_unsupported_required"));
    assert_eq!(posture.tier, HardeningTier::Standard);

    std::fs::remove_dir_all(sec).unwrap();
    let posture = assess(&paths(&root), &policy);
    assert_eq!(posture.ima.status, ImaPostureStatus::Unknown);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_dm_verity_unknown_absent_unsupported_and_required_issues() {
    let root = fresh_temp_dir("dm_states");
    let policy = OsHardeningConfig::default();
    // Missing /sys/block => Unknown, never Absent.
    assert_eq!(
        assess(&paths(&root), &policy).dm_verity.status,
        DmVerityStatus::Unknown
    );
    std::fs::create_dir_all(root.join("sys/block")).unwrap();
    // No dm devices and no module => Unsupported.
    assert_eq!(
        assess(&paths(&root), &policy).dm_verity.status,
        DmVerityStatus::Unsupported
    );
    // Module present, no dm devices => Absent.
    std::fs::create_dir_all(root.join("sys/module/dm_verity")).unwrap();
    let absent = assess(&paths(&root), &policy);
    assert_eq!(absent.dm_verity.status, DmVerityStatus::Absent);
    assert!(!issue_keys(&absent)
        .iter()
        .any(|k| k.starts_with("dm_verity")));

    // Required dm-verity gates the tier: with Secure Boot + lockdown +
    // complete IMA but no verity mapping, absent is a known failure (Standard).
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    std::fs::create_dir_all(root.join("sys/kernel/security")).unwrap();
    std::fs::write(
        root.join("sys/kernel/security/lockdown"),
        "none [integrity] confidentiality\n",
    )
    .unwrap();
    write_hardened_ima(&root);
    std::fs::create_dir_all(root.join("proc")).unwrap();
    let required = OsHardeningConfig {
        require_dm_verity: true,
        ..OsHardeningConfig::default()
    };
    let posture = assess(&paths(&root), &required);
    assert_eq!(posture.tier, HardeningTier::Standard);
    assert!(issue_keys(&posture).contains(&"dm_verity_absent_required"));
    assert!(posture
        .issues
        .iter()
        .any(|i| i.key == "dm_verity_absent_required" && i.severity.as_str() == "high"));

    // dm device present but metadata missing => Unknown (Medium issue when
    // required); unknown required evidence leaves the tier Unknown.
    std::fs::create_dir_all(root.join("sys/block/dm-0")).unwrap();
    let posture = assess(&paths(&root), &required);
    assert_eq!(posture.dm_verity.status, DmVerityStatus::Unknown);
    assert_eq!(posture.tier, HardeningTier::Unknown);
    assert!(posture
        .issues
        .iter()
        .any(|i| i.key == "dm_verity_unknown_required" && i.severity.as_str() == "medium"));

    // A non-verity target never satisfies the requirement even with a
    // user-controlled VERITY UUID.
    let dm = root.join("sys/block/dm-0/dm");
    std::fs::create_dir_all(&dm).unwrap();
    std::fs::write(dm.join("name"), "vroot\n").unwrap();
    std::fs::write(dm.join("uuid"), "CRYPT-VERITY-aaaa-bbbb\n").unwrap();
    std::fs::write(dm.join("target_type"), "linear\n").unwrap();
    std::fs::write(dm.join("status"), "0\n").unwrap();
    let posture = assess(&paths(&root), &required);
    assert_eq!(posture.dm_verity.status, DmVerityStatus::Absent);
    assert_eq!(posture.tier, HardeningTier::Standard);

    // Genuine verity target + valid status + read-only / mount satisfies it.
    std::fs::write(dm.join("target_type"), "verity\n").unwrap();
    std::fs::write(dm.join("status"), "V\n").unwrap();
    std::fs::write(root.join("sys/block/dm-0/dev"), "253:0\n").unwrap();
    std::fs::create_dir_all(root.join("proc/self")).unwrap();
    std::fs::write(
        root.join("proc/self/mountinfo"),
        "36 35 253:0 / / ro,relatime shared:1 - ext4 /dev/mapper/vroot ro\n",
    )
    .unwrap();
    let posture = assess(&paths(&root), &required);
    assert_eq!(posture.dm_verity.status, DmVerityStatus::Active);
    assert_eq!(posture.dm_verity.verity_mounts, vec!["dm-0:/".to_string()]);
    assert_eq!(posture.tier, HardeningTier::Hardened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_large_ima_measurement_streams_stay_readable() {
    let root = hardened_fixture("ima_large");
    let ima = root.join("sys/kernel/security/integrity/ima");
    let line = "10 0123456789abcdef0123456789abcdef01234567 ima-ng sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /usr/bin/warden\n";
    let mut ascii = String::with_capacity(700 * 1024);
    while ascii.len() < 700 * 1024 {
        ascii.push_str(line);
    }
    std::fs::write(ima.join("ascii_runtime_measurements_sha256"), ascii).unwrap();
    std::fs::write(
        ima.join("binary_runtime_measurements_sha256"),
        vec![0x5au8; 700 * 1024],
    )
    .unwrap();
    let posture = assess(&paths(&root), &OsHardeningConfig::default());
    assert_eq!(
        posture.ima.ascii_runtime_measurements,
        ImaFileStatus::Readable
    );
    assert_eq!(
        posture.ima.binary_runtime_measurements,
        ImaFileStatus::Readable
    );
    assert_eq!(posture.ima.hash_algorithm.as_deref(), Some("sha256"));
    assert!(posture.ima.evidence_complete);
    assert_eq!(posture.tier, HardeningTier::Hardened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_dm_verity_requires_verity_target_valid_status_and_module_not_name_or_uuid() {
    let root = fresh_temp_dir("dm_decoy");
    let dm = root.join("sys/block/dm-0/dm");
    std::fs::create_dir_all(&dm).unwrap();
    std::fs::write(dm.join("name"), "veritydecoy\n").unwrap();
    std::fs::write(dm.join("uuid"), "CRYPT-LINEAR-1234\n").unwrap();
    std::fs::write(dm.join("target_type"), "verity\n").unwrap();
    std::fs::write(dm.join("status"), "V\n").unwrap();
    let policy = OsHardeningConfig::default();
    // Name prefix/target alone without the module never fabricates Active.
    let without_module = assess(&paths(&root), &policy);
    assert_eq!(without_module.dm_verity.status, DmVerityStatus::Absent);
    assert!(without_module.dm_verity.verity_devices.is_empty());

    // Even with the module present, a non-verity target with a VERITY UUID is
    // still not Active: `dm/uuid` is user-controlled and never proves target.
    std::fs::create_dir_all(root.join("sys/module/dm_verity")).unwrap();
    std::fs::write(dm.join("target_type"), "linear\n").unwrap();
    std::fs::write(dm.join("status"), "0\n").unwrap();
    std::fs::write(dm.join("uuid"), "CRYPT-VERITY-1234-5678\n").unwrap();
    let decoy = assess(&paths(&root), &policy);
    assert_eq!(decoy.dm_verity.status, DmVerityStatus::Absent);
    assert!(decoy.dm_verity.verity_devices.is_empty());

    // Literal `verity` target type + status `V` with the module present is the
    // only accepted evidence.
    std::fs::write(dm.join("target_type"), "verity\n").unwrap();
    std::fs::write(dm.join("status"), "V\n").unwrap();
    let active = assess(&paths(&root), &policy);
    assert_eq!(active.dm_verity.status, DmVerityStatus::Active);
    assert_eq!(active.dm_verity.verity_devices, vec!["dm-0".to_string()]);
    assert!(active.dm_verity.table_status_verified);

    // Status `C` means the verity device detected corruption: never Active.
    std::fs::write(dm.join("status"), "C\n").unwrap();
    let corrupted = assess(&paths(&root), &policy);
    assert_eq!(corrupted.dm_verity.status, DmVerityStatus::Corrupted);
    assert_eq!(
        corrupted.dm_verity.corrupted_devices,
        vec!["dm-0".to_string()]
    );
    assert!(corrupted.dm_verity.verity_devices.is_empty());
    assert!(corrupted
        .issues
        .iter()
        .any(|i| i.key == "dm_verity_corrupted" && i.severity.as_str() == "high"));

    // Remove the module: the same target/status no longer proves Active.
    std::fs::write(dm.join("status"), "V\n").unwrap();
    std::fs::remove_dir_all(root.join("sys/module/dm_verity")).unwrap();
    let absent = assess(&paths(&root), &policy);
    assert_eq!(absent.dm_verity.status, DmVerityStatus::Absent);
    assert!(absent.dm_verity.verity_devices.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_dm_verity_multi_target_tables_require_all_verity_valid() {
    let root = hardened_fixture("dm_multi");
    let dm = root.join("sys/block/dm-0/dm");
    let policy = OsHardeningConfig::default();
    let required = OsHardeningConfig {
        require_dm_verity: true,
        ..OsHardeningConfig::default()
    };

    // Mixed verity + linear target: never accepted as a dm-verity mapping.
    std::fs::write(dm.join("targets"), "verity V\nlinear 0\n").unwrap();
    let mixed = assess(&paths(&root), &policy);
    assert_eq!(mixed.dm_verity.status, DmVerityStatus::Absent);
    assert!(mixed.dm_verity.verity_devices.is_empty());
    assert!(!mixed.dm_verity.system_mount_verified);
    let mixed_required = assess(&paths(&root), &required);
    assert_eq!(mixed_required.tier, HardeningTier::Standard);
    assert!(issue_keys(&mixed_required).contains(&"dm_verity_absent_required"));

    // Any corrupted verity target marks the device Corrupted, even beside V.
    std::fs::write(dm.join("targets"), "verity V\nverity C\n").unwrap();
    let corrupted = assess(&paths(&root), &policy);
    assert_eq!(corrupted.dm_verity.status, DmVerityStatus::Corrupted);
    assert_eq!(
        corrupted.dm_verity.corrupted_devices,
        vec!["dm-0".to_string()]
    );
    assert!(corrupted.dm_verity.verity_devices.is_empty());

    // Unknown/invalid status on any verity target fails closed to Unknown.
    std::fs::write(dm.join("targets"), "verity V\nverity ?\n").unwrap();
    let invalid = assess(&paths(&root), &policy);
    assert_eq!(invalid.dm_verity.status, DmVerityStatus::Unknown);
    assert!(invalid.dm_verity.verity_devices.is_empty());
    assert!(!invalid.dm_verity.table_status_verified);

    // Only a non-empty, homogeneous all-verity/all-V table is accepted.
    std::fs::write(dm.join("targets"), "verity V\nverity V\n").unwrap();
    let valid = assess(&paths(&root), &policy);
    assert_eq!(valid.dm_verity.status, DmVerityStatus::Active);
    assert_eq!(valid.dm_verity.verity_devices, vec!["dm-0".to_string()]);
    assert!(valid.dm_verity.system_mount_verified);
    assert!(valid.dm_verity.table_status_verified);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_dm_verity_mountinfo_uses_effective_mount_only() {
    let root = hardened_fixture("dm_shadow");
    let mountinfo = root.join("proc/self/mountinfo");
    let policy = OsHardeningConfig::default();
    let required = OsHardeningConfig {
        require_dm_verity: true,
        ..OsHardeningConfig::default()
    };

    // A read-only verity mount shadowed by a later writable overmount on the
    // same mount point must not verify / or /usr.
    for mount_point in ["/", "/usr"] {
        let content = format!(
            "36 35 253:0 / {mount_point} ro,relatime shared:1 - ext4 /dev/mapper/vroot ro\n37 35 0:123 / {mount_point} rw,relatime shared:2 - overlay overlay rw\n"
        );
        std::fs::write(&mountinfo, content).unwrap();
        let optional = assess(&paths(&root), &policy);
        assert_eq!(
            optional.dm_verity.status,
            DmVerityStatus::Active,
            "mount_point={mount_point}"
        );
        assert!(
            !optional.dm_verity.system_mount_verified,
            "shadowed {mount_point} must not verify the system mount"
        );
        assert!(optional.dm_verity.verity_mounts.is_empty());
        let required_posture = assess(&paths(&root), &required);
        assert_eq!(
            required_posture.dm_verity.status,
            DmVerityStatus::Unmounted,
            "mount_point={mount_point}"
        );
        assert_eq!(required_posture.tier, HardeningTier::Standard);
        assert!(issue_keys(&required_posture).contains(&"dm_verity_unmounted_required"));
    }

    // The effective (last) record being the read-only verity mount verifies.
    std::fs::write(
        &mountinfo,
        "37 35 0:123 / / rw,relatime shared:2 - overlay overlay rw\n36 35 253:0 / / ro,relatime shared:1 - ext4 /dev/mapper/vroot ro\n",
    )
    .unwrap();
    let effective = assess(&paths(&root), &required);
    assert_eq!(effective.dm_verity.status, DmVerityStatus::Active);
    assert!(effective.dm_verity.system_mount_verified);
    assert_eq!(
        effective.dm_verity.verity_mounts,
        vec!["dm-0:/".to_string()]
    );
    assert_eq!(effective.tier, HardeningTier::Hardened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_magic_verification_rejects_synthetic_fixture_filesystem() {
    let root = hardened_fixture("magic");
    let mut magic_paths = paths(&root);
    assert!(
        !magic_paths.verify_fs_magic,
        "fixture constructor disables magic checks"
    );
    magic_paths.verify_fs_magic = true;
    assert!(
        ProbePaths::default().verify_fs_magic,
        "production constructor enables magic checks"
    );
    let posture = assess(&magic_paths, &OsHardeningConfig::default());
    // Ordinary temp filesystem is not efivarfs/securityfs/sysfs/procfs, so a
    // bind-mount-like substitution can never be promoted to a hardened posture.
    assert_eq!(posture.secure_boot, SecureBootStatus::Unknown);
    assert_eq!(posture.lockdown.status, LockdownProbeStatus::Unknown);
    assert_eq!(posture.ima.status, ImaPostureStatus::Unknown);
    assert_eq!(posture.dm_verity.status, DmVerityStatus::Unknown);
    assert_eq!(posture.tier, HardeningTier::Unknown);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_monitor_dedups_emits_report_only_and_reemits_on_regression() {
    let root = fresh_temp_dir("monitor");
    write_efi_var(&root, SECURE_BOOT_VAR, 0);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    let p = paths(&root);
    let policy = OsHardeningConfig::default();
    let mut monitor = OsHardeningMonitor::new();

    let (_, first) = monitor.poll(&p, &policy, 1);
    let keys: Vec<&str> = first
        .iter()
        .filter_map(|f| f.detail.get("issue").and_then(|v| v.as_str()))
        .collect();
    assert!(keys.contains(&"secure_boot_disabled"));
    assert!(keys.contains(&"lockdown_unsupported"));
    for f in &first {
        assert!(!f.wants_kill);
        assert_eq!(f.event_type_str(), "endpoint:os_posture");
        assert_eq!(
            f.detail.get("reason").and_then(|v| v.as_str()),
            Some("os_hardening_posture")
        );
        assert!(f.detail.get("policy").is_some());
        assert!(f.detail.get("posture").is_some());
    }

    let (_, second) = monitor.poll(&p, &policy, 2);
    assert!(second.is_empty(), "active keys must deduplicate");

    // Resolve both issues => active set empty, no emission.
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    std::fs::create_dir_all(root.join("sys/kernel/security")).unwrap();
    std::fs::write(
        root.join("sys/kernel/security/lockdown"),
        "none [integrity] confidentiality\n",
    )
    .unwrap();
    let (posture, third) = monitor.poll(&p, &policy, 3);
    assert!(third.is_empty());
    assert_eq!(posture.tier, HardeningTier::Baseline);

    // Regression re-emits the resolved key.
    write_efi_var(&root, SECURE_BOOT_VAR, 0);
    let (_, fourth) = monitor.poll(&p, &policy, 4);
    assert!(fourth
        .iter()
        .any(|f| f.detail.get("issue").and_then(|v| v.as_str()) == Some("secure_boot_disabled")));
    let hardened = fresh_temp_dir("monitor_ima");
    write_efi_var(&hardened, SECURE_BOOT_VAR, 1);
    write_efi_var(&hardened, SETUP_MODE_VAR, 0);
    let sec = hardened.join("sys/kernel/security");
    std::fs::create_dir_all(&sec).unwrap();
    std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n").unwrap();
    write_hardened_ima(&hardened);
    std::fs::create_dir_all(hardened.join("sys/block")).unwrap();
    std::fs::create_dir_all(hardened.join("proc")).unwrap();
    let hp = paths(&hardened);
    let violations = sec.join("integrity/ima/violations");
    std::fs::write(&violations, "1\n").unwrap();
    let mut ima_monitor = OsHardeningMonitor::new();
    let (_, first_ima) = ima_monitor.poll(&hp, &policy, 10);
    assert_eq!(ima_monitor.last_violation_count(), Some(1));
    assert!(first_ima
        .iter()
        .any(|f| f.detail.get("issue").and_then(|v| v.as_str()) == Some("ima_violations")));
    // Same monotonic count while the issue key stays active: deduplicated.
    let (_, same_ima) = ima_monitor.poll(&hp, &policy, 11);
    assert!(same_ima.is_empty());
    // A later increase re-emits even though ima_violations never resolved.
    std::fs::write(&violations, "3\n").unwrap();
    let (_, increased) = ima_monitor.poll(&hp, &policy, 12);
    assert_eq!(ima_monitor.last_violation_count(), Some(3));
    assert!(increased
        .iter()
        .any(|f| f.detail.get("issue").and_then(|v| v.as_str()) == Some("ima_violations")));
    let (_, unchanged) = ima_monitor.poll(&hp, &policy, 13);
    assert!(unchanged.is_empty());
    // Reset clears the tracked counter as well as active keys.
    ima_monitor.reset();
    assert_eq!(ima_monitor.last_violation_count(), None);
    let (_, after_reset) = ima_monitor.poll(&hp, &policy, 14);
    assert!(after_reset
        .iter()
        .any(|f| f.detail.get("issue").and_then(|v| v.as_str()) == Some("ima_violations")));
    let _ = std::fs::remove_dir_all(&hardened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_config_defaults_shipped_tables_and_unread_keys() {
    let defaults = OsHardeningConfig::default();
    assert!(defaults.enabled);
    assert_eq!(defaults.minimum_lockdown, LockdownMode::Integrity);
    assert!(defaults.require_secure_boot);
    assert!(!defaults.require_ima);
    assert!(!defaults.require_dm_verity);

    let safe = Config::safe_default();
    assert_eq!(safe.os_hardening, defaults);

    // Missing [os_hardening] keeps safe defaults.
    let parsed: Config = toml::from_str("schema_version = 1\nmode = \"observe\"\n").unwrap();
    assert_eq!(parsed.os_hardening, defaults);

    // Explicit values and serde lowercase lockdown mode.
    let explicit: Config = toml::from_str(
        "schema_version = 1\n[os_hardening]\nenabled = false\nminimum_lockdown = \"confidentiality\"\nrequire_secure_boot = false\nrequire_ima = true\nrequire_dm_verity = true\n",
    )
    .unwrap();
    assert!(!explicit.os_hardening.enabled);
    assert_eq!(
        explicit.os_hardening.minimum_lockdown,
        LockdownMode::Confidentiality
    );
    assert!(explicit.os_hardening.require_ima);
    assert!(explicit.os_hardening.require_dm_verity);

    for path in [
        "config/warden.toml",
        "config/warden.example.toml",
        "scripts/hardening/warden-os-hardening-profile.toml",
    ] {
        let raw = std::fs::read_to_string(path).expect("read profile/config");
        let cfg: Config = toml::from_str(&raw).expect("parse profile/config");
        assert_eq!(
            cfg.os_hardening,
            OsHardeningConfig::default(),
            "{path} must declare the Secure Boot + lockdown=integrity defaults"
        );
        let unread = warden::config::unread_keys(&cfg, &raw);
        assert!(
            !unread.iter().any(|k| k.starts_with("os_hardening")),
            "{path} has unread os_hardening keys: {unread:?}"
        );
        assert_eq!(
            unread,
            Vec::<String>::new(),
            "{path} must not contain unread keys"
        );
    }
}

#[test]
fn rc8_w5_cis_reports_18_checks_and_never_passes_missing_evidence() {
    let root = fresh_temp_dir("cis");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("proc")).unwrap();
    let ctx = AgentRuntimeContext::default();

    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &ctx);
    assert_eq!(eval.checks.len(), 18);
    let boot1 = eval.checks.iter().find(|c| c.id == "CIS-BOOT-1").unwrap();
    let boot2 = eval.checks.iter().find(|c| c.id == "CIS-BOOT-2").unwrap();
    let ima1 = eval.checks.iter().find(|c| c.id == "CIS-IMA-1").unwrap();
    let verity1 = eval.checks.iter().find(|c| c.id == "CIS-VERITY-1").unwrap();
    // Missing sysfs evidence is Warn/Unknown, never Pass.
    assert_ne!(boot1.status, CisStatus::Pass);
    assert_ne!(boot2.status, CisStatus::Pass);
    assert_ne!(ima1.status, CisStatus::Pass);
    assert_ne!(verity1.status, CisStatus::Pass);
    let _ = std::fs::remove_dir_all(&root);

    // Hardened fixture yields Pass for all four new checks.
    let root = hardened_fixture("cis_hardened");
    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &ctx);
    assert_eq!(eval.checks.len(), 18);
    for id in ["CIS-BOOT-1", "CIS-BOOT-2", "CIS-IMA-1", "CIS-VERITY-1"] {
        let check = eval
            .checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert_eq!(check.status, CisStatus::Pass, "{id} should pass: {check:?}");
    }

    // CIS honors the operator's configured minimum lockdown, not a hardcoded
    // integrity default: integrity is below confidentiality.
    let strict_ctx = AgentRuntimeContext {
        os_hardening: OsHardeningConfig {
            minimum_lockdown: LockdownMode::Confidentiality,
            ..OsHardeningConfig::default()
        },
        ..AgentRuntimeContext::default()
    };
    let strict_eval = cis.evaluate_from_roots(&root, &root.join("proc"), &strict_ctx);
    let strict_boot2 = strict_eval
        .checks
        .iter()
        .find(|c| c.id == "CIS-BOOT-2")
        .unwrap();
    assert_eq!(strict_boot2.status, CisStatus::Fail);
    assert!(strict_boot2.actual.contains("minimum=confidentiality"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_doctor_exposes_posture_lines_and_config() {
    let lines = warden::doctor::report();
    let joined = lines.join("\n");
    for needle in [
        "os-hardening: tier=",
        "os-hardening secure-boot:",
        "os-hardening lockdown:",
        "os-hardening ima:",
        "os-hardening dm-verity:",
        "os-hardening issues:",
        "Warden does not modify Secure Boot, lockdown, IMA, or dm-verity state",
    ] {
        assert!(joined.contains(needle), "doctor output missing {needle:?}");
    }

    let mut cfg = Config::safe_default();
    cfg.os_hardening.minimum_lockdown = LockdownMode::Confidentiality;
    let custom = warden::doctor::report_with_config(&cfg).join("\n");
    assert!(custom.contains("minimum_lockdown=confidentiality"));
    assert!(custom.contains("minimum_required=confidentiality"));
}

#[cfg(feature = "enterprise")]
#[test]
fn rc8_w5_cloud_posture_payload_field_is_optional_and_roundtrips() {
    use warden::cloud_sync::PostureUploadPayload;

    let root = hardened_fixture("payload");
    let posture = assess(&paths(&root), &OsHardeningConfig::default());
    let base = PostureUploadPayload {
        node_id: "node-1".into(),
        hostname: "host-1".into(),
        collected_at_unix: 1,
        os: warden::inventory::OsIdentity {
            id: "debian".into(),
            version_id: "13".into(),
            codename: "trixie".into(),
            pretty_name: "Debian GNU/Linux 13".into(),
            kernel_release: "6.12".into(),
        },
        inventory_mode: "full".into(),
        inventory_hash: "hash".into(),
        prev_hash: None,
        packages: Vec::new(),
        removed_packages: Vec::new(),
        cis_score: 100,
        cis_checks: Vec::new(),
        cis_drifts: Vec::new(),
        os_hardening: None,
    };
    let without = serde_json::to_value(&base).unwrap();
    assert!(without.get("os_hardening").is_none());
    // Older payloads without the field deserialize cleanly.
    let decoded: PostureUploadPayload = serde_json::from_value(without.clone()).unwrap();
    assert!(decoded.os_hardening.is_none());

    let with = PostureUploadPayload {
        os_hardening: Some(posture.clone()),
        ..base
    };
    let value = serde_json::to_value(&with).unwrap();
    let oh = value.get("os_hardening").expect("os_hardening present");
    assert_eq!(oh.get("tier").and_then(|v| v.as_str()), Some("hardened"));
    assert_eq!(
        oh.get("secure_boot").and_then(|v| v.as_str()),
        Some("enabled")
    );
    let decoded: PostureUploadPayload = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.os_hardening, Some(posture));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_cis_ima_boot_aggregate_and_lockdown_floor() {
    let root = hardened_fixture("cis_floor");
    let ctx_default = AgentRuntimeContext::default();
    let ima = root.join("sys/kernel/security/integrity/ima");
    std::fs::write(ima.join("runtime_measurements_count"), "1\n").unwrap();
    std::fs::write(
        ima.join("ascii_runtime_measurements_sha256"),
        "10 0000000000000000000000000000000000000000 ima-ng sha256:0000000000000000000000000000000000000000000000000000000000000000 boot_aggregate\n",
    )
    .unwrap();
    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &ctx_default);
    let ima1 = eval.checks.iter().find(|c| c.id == "CIS-IMA-1").unwrap();
    assert_eq!(ima1.status, CisStatus::Warn, "{ima1:?}");

    let required_ctx = AgentRuntimeContext {
        os_hardening: OsHardeningConfig {
            require_ima: true,
            ..OsHardeningConfig::default()
        },
        ..AgentRuntimeContext::default()
    };
    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &required_ctx);
    let ima1 = eval.checks.iter().find(|c| c.id == "CIS-IMA-1").unwrap();
    assert_eq!(ima1.status, CisStatus::Fail, "{ima1:?}");

    // Corrupted verity target is a fail, never a pass.
    let dm = root.join("sys/block/dm-0/dm");
    std::fs::write(dm.join("status"), "C\n").unwrap();
    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &ctx_default);
    let verity1 = eval.checks.iter().find(|c| c.id == "CIS-VERITY-1").unwrap();
    assert_eq!(verity1.status, CisStatus::Fail, "{verity1:?}");
    std::fs::write(dm.join("status"), "V\n").unwrap();

    // Operator `minimum_lockdown = "none"` must not turn [none] into a Pass;
    // CIS-BOOT-2 always requires at least `integrity`.
    let sec = root.join("sys/kernel/security");
    std::fs::write(sec.join("lockdown"), "[none] integrity confidentiality\n").unwrap();
    let none_ctx = AgentRuntimeContext {
        os_hardening: OsHardeningConfig {
            minimum_lockdown: LockdownMode::None,
            ..OsHardeningConfig::default()
        },
        ..AgentRuntimeContext::default()
    };
    let mut cis = CisAuditEngine::new();
    let eval = cis.evaluate_from_roots(&root, &root.join("proc"), &none_ctx);
    let boot2 = eval.checks.iter().find(|c| c.id == "CIS-BOOT-2").unwrap();
    assert_eq!(boot2.status, CisStatus::Fail, "{boot2:?}");
    assert!(boot2.actual.contains("active_mode=none"));
    assert!(boot2.actual.contains("minimum=integrity"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_parse_lockdown_mode_rejects_multi_bracket_and_empty() {
    use warden::kernel_integrity::parse_lockdown_mode;
    assert_eq!(
        parse_lockdown_mode("none [integrity] confidentiality\n"),
        Some("integrity".into())
    );
    assert_eq!(
        parse_lockdown_mode("[none] integrity confidentiality\n"),
        Some("none".into())
    );
    assert_eq!(parse_lockdown_mode("[integrity] [none]\n"), None);
    assert_eq!(parse_lockdown_mode("[] integrity\n"), None);
    assert_eq!(
        parse_lockdown_mode("none integrity confidentiality\n"),
        None
    );
    assert_eq!(parse_lockdown_mode("[integrity\n"), None);
    assert_eq!(parse_lockdown_mode("foo[integrity]bar\n"), None);
    assert_eq!(parse_lockdown_mode("[integrity][none]\n"), None);
}

#[test]
fn rc8_w5_verification_script_is_read_only_and_status_accurate() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script_path = manifest_dir.join("scripts/hardening/verify_os_hardening.sh");
    let script = std::fs::read_to_string(&script_path).expect("read verify script");
    for forbidden in [
        "efibootmgr",
        "mokutil",
        "sbctl enroll",
        "grub-install",
        "update-grub",
        "grubby --update",
        "sysctl -w",
        "mount -o",
        "umount ",
        "chmod ",
        "chown ",
        "rm -",
        "dd if=",
        "tee ",
    ] {
        assert!(
            !script.contains(forbidden),
            "read-only verifier must not contain mutating command {forbidden:?}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&script_path)
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "verifier must be executable");
    }

    let run = |root: &Path| {
        Command::new("bash")
            .arg(&script_path)
            .env("WARDEN_SYS_ROOT", root.join("sys"))
            .output()
            .expect("run verifier")
    };

    let hardened = hardened_fixture("script_ok");
    let out = run(&hardened);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("result=PROFILE_MET"));
    let _ = std::fs::remove_dir_all(&hardened);

    let failed = fresh_temp_dir("script_fail");
    write_efi_var(&failed, SECURE_BOOT_VAR, 0);
    write_efi_var(&failed, SETUP_MODE_VAR, 0);
    let out = run(&failed);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("result=PROFILE_NOT_MET"));
    let _ = std::fs::remove_dir_all(&failed);

    let unknown = fresh_temp_dir("script_unknown");
    write_efi_var(&unknown, SECURE_BOOT_VAR, 1);
    std::fs::create_dir_all(unknown.join("sys/kernel/security")).unwrap();
    std::fs::write(unknown.join("sys/kernel/security/lockdown"), "garbage\n").unwrap();
    let out = run(&unknown);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("result=UNKNOWN"));
    let _ = std::fs::remove_dir_all(&unknown);

    // Existing but empty efivars directory is missing evidence (Unknown),
    // matching the daemon, not Unsupported.
    let empty_vars = fresh_temp_dir("script_empty_efivars");
    std::fs::create_dir_all(empty_vars.join("sys/firmware/efi/efivars")).unwrap();
    std::fs::create_dir_all(empty_vars.join("sys/kernel/security")).unwrap();
    std::fs::write(
        empty_vars.join("sys/kernel/security/lockdown"),
        "none [integrity] confidentiality\n",
    )
    .unwrap();
    let out = run(&empty_vars);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("secure_boot=unknown"), "stdout={text}");
    assert!(text.contains("result=UNKNOWN"), "stdout={text}");
    let _ = std::fs::remove_dir_all(&empty_vars);
}

#[test]
fn rc8_w5_verification_script_live_magic_and_strict_lockdown_tokens() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script_path = manifest_dir.join("scripts/hardening/verify_os_hardening.sh");
    let script = std::fs::read_to_string(&script_path).expect("read verify script");
    assert!(
        script.contains("stat -f -c '%t'"),
        "live verifier must check fstatfs magic via stat"
    );
    assert!(
        script.contains("de5e81e4"),
        "live verifier must require efivarfs magic for efivars"
    );
    assert!(
        script.contains("73636673"),
        "live verifier must require securityfs magic for lockdown"
    );

    let run = |root: &Path| {
        Command::new("bash")
            .arg(&script_path)
            .env("WARDEN_SYS_ROOT", root.join("sys"))
            .output()
            .expect("run verifier")
    };

    for content in [
        "foo[integrity]bar\n",
        "[integrity] [none]\n",
        "[integrity][none]\n",
        "[] integrity\n",
        "none integrity confidentiality\n",
        "[INTEGRITY]\n",
        "prefix [integrity] suffix [none]\n",
    ] {
        let root = fresh_temp_dir("script_tokens");
        write_efi_var(&root, SECURE_BOOT_VAR, 1);
        write_efi_var(&root, SETUP_MODE_VAR, 0);
        let sec = root.join("sys/kernel/security");
        std::fs::create_dir_all(&sec).unwrap();
        std::fs::write(sec.join("lockdown"), content).unwrap();
        let out = run(&root);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "malformed lockdown {content:?} must be UNKNOWN; stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains("result=UNKNOWN"),
            "content={content:?} stdout={stdout}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    let root = fresh_temp_dir("script_tokens_ok");
    write_efi_var(&root, SECURE_BOOT_VAR, 1);
    write_efi_var(&root, SETUP_MODE_VAR, 0);
    let sec = root.join("sys/kernel/security");
    std::fs::create_dir_all(&sec).unwrap();
    std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n").unwrap();
    let out = run(&root);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("result=PROFILE_MET"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rc8_w5_kernel_integrity_requires_magic_for_ftrace_and_sys_module() {
    let source = std::fs::read_to_string("src/kernel_integrity.rs").unwrap();
    let production = source
        .split("#[cfg(test)]")
        .next()
        .expect("production section");
    for needle in [
        "TRACEFS_MAGIC",
        "DEBUGFS_MAGIC",
        "read_verified_kernel_prefix_any",
        "SYSFS_MAGIC",
        "dir_is_verified_fs",
    ] {
        assert!(
            production.contains(needle),
            "kernel_integrity production must verify magic/fs identity via {needle}"
        );
    }
    assert!(
        !production.contains("blind_spots::read_bounded_regular_nofollow"),
        "enabled_functions must not use unverified raw no-follow reads"
    );
}

#[test]
fn rc8_w5_source_guards_no_host_mutation_and_qualification_unchanged() {
    // Production code (before unit tests) is strictly read-only.
    let source = std::fs::read_to_string("src/os_hardening.rs").unwrap();
    let production = source
        .split("#[cfg(test)]")
        .next()
        .expect("production section");
    for forbidden in [
        "std::fs::write",
        "write(true)",
        "append(true)",
        "create(true)",
        "create_new(true)",
        "remove_file",
        "remove_dir",
        "set_permissions",
        "std::fs::rename",
        "Command::new",
        "libc::mount",
        "libc::unshare",
        "keyctl",
    ] {
        assert!(
            !production.contains(forbidden),
            "os_hardening production code must stay read-only; found {forbidden:?}"
        );
    }
    assert!(production.contains("O_NOFOLLOW"));
    assert!(production.contains("MAX_EFI_VAR_BYTES"));
    assert!(production.contains("evidence_complete"));
    assert!(production.contains("wants_kill: false"));

    // Existing rc.8 qualification rows stay NOT_RUN and the ledger stays unqualified.
    let prq = std::fs::read_to_string("docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md")
        .expect("read PRQ_05");
    assert!(prq.contains("status=`NOT_QUALIFIED"));
    assert!(!prq.contains("status=`QUALIFIED"));
    let rc8_section = prq
        .split("## 1. Release Candidate 8")
        .nth(1)
        .and_then(|s| s.split("## 2.").next())
        .expect("rc.8 section");
    let rows: Vec<&str> = rc8_section
        .lines()
        .filter(|l| l.starts_with("| ") && l.contains("| `NOT_RUN` |"))
        .collect();
    assert!(
        rows.len() >= 12,
        "expected rc.8 qualification rows to remain NOT_RUN, got {}",
        rows.len()
    );
    let ledger = std::fs::read_to_string("docs/release/RELEASE_LEDGER.md").unwrap();
    let rc8_ledger = ledger
        .lines()
        .find(|l| l.starts_with("| `0.1.0-rc.8`"))
        .expect("rc.8 ledger row");
    assert!(rc8_ledger.contains("NOT QUALIFIED"));
    assert!(rc8_ledger.contains("NOT FOR PUBLICATION"));

    // Hardening docs/profile exist and are referenced from shipped config.
    let cfg = std::fs::read_to_string("config/warden.toml").unwrap();
    assert!(cfg.contains("[os_hardening]"));
    assert!(cfg.contains("docs/security/WARDEN_OS_HARDENING_PROFILE.md"));
    let doc = std::fs::read_to_string("docs/security/WARDEN_OS_HARDENING_PROFILE.md").unwrap();
    assert!(doc.contains("Explicit non-claims"));
    assert!(doc.contains("never"));
}

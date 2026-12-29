//! cis_audit.rs — Lightweight CIS Linux Hardening Benchmark & Config Drift Engine.
//!
//! Evaluates high-signal host security controls from bounded file reads and
//! metadata checks (zero subprocesses, zero full-disk walks), computes a weighted
//! 0-100 posture score, and emits explicit `CisDriftEvent` diffs whenever a
//! control degrades between evaluation ticks.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::blind_spots::read_bounded_regular_nofollow;
use crate::config::{Mode, OsHardeningConfig};

const MAX_CONF_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CisStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

impl CisStatus {
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CisCheckResult {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: String,
    pub status: CisStatus,
    pub weight: u32,
    pub actual: String,
    pub expected: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CisDriftEvent {
    pub control_id: String,
    pub title: String,
    pub severity: String,
    pub prev_status: CisStatus,
    pub new_status: CisStatus,
    pub prev_actual: String,
    pub new_actual: String,
}

#[derive(Debug, Clone)]
pub struct CisEvaluation {
    pub score: u32,
    pub checks: Vec<CisCheckResult>,
    pub drifts: Vec<CisDriftEvent>,
}

#[derive(Debug, Clone)]
pub struct AgentRuntimeContext {
    pub enforce_mode: Mode,
    pub egress_armed: bool,
    pub xdp_armed: bool,
    pub state_degraded: bool,
    pub os_hardening: OsHardeningConfig,
}

impl Default for AgentRuntimeContext {
    fn default() -> Self {
        Self {
            enforce_mode: Mode::Observe,
            egress_armed: false,
            xdp_armed: false,
            state_degraded: false,
            os_hardening: OsHardeningConfig::default(),
        }
    }
}

/// Stateful CIS audit + config drift engine.
#[derive(Debug, Default)]
pub struct CisAuditEngine {
    baseline: BTreeMap<String, (CisStatus, String)>,
}

impl CisAuditEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evaluate_live(&mut self, agent_ctx: &AgentRuntimeContext) -> CisEvaluation {
        let probe_paths = crate::os_hardening::ProbePaths::default();
        self.evaluate_with_paths(Path::new("/"), Path::new("/proc"), &probe_paths, agent_ctx)
    }

    /// Fixture-root evaluation used by unit/integration tests; the binary's
    /// runtime path calls `evaluate_live` with magic-verified production paths.
    #[allow(dead_code)]
    pub fn evaluate_from_roots(
        &mut self,
        sys_root: &Path,
        proc_root: &Path,
        agent_ctx: &AgentRuntimeContext,
    ) -> CisEvaluation {
        let probe_paths = crate::os_hardening::ProbePaths::new(sys_root.join("sys"), proc_root);
        self.evaluate_with_paths(sys_root, proc_root, &probe_paths, agent_ctx)
    }

    fn evaluate_with_paths(
        &mut self,
        sys_root: &Path,
        proc_root: &Path,
        probe_paths: &crate::os_hardening::ProbePaths,
        agent_ctx: &AgentRuntimeContext,
    ) -> CisEvaluation {
        let mut checks = Vec::with_capacity(18);
        let (sshd_directives, sshd_unreadable) = load_sshd_directives_checked(sys_root);

        // 1. CIS-SSH-1: PermitRootLogin
        let root_login = sshd_directives
            .get("permitrootlogin")
            .map(|s| s.as_str())
            .unwrap_or("prohibit-password");
        let ssh1_status = if sshd_unreadable {
            CisStatus::Unknown
        } else {
            match root_login {
                "no" => CisStatus::Pass,
                "prohibit-password" | "without-password" => CisStatus::Warn,
                _ => CisStatus::Fail,
            }
        };
        checks.push(CisCheckResult {
            id: "CIS-SSH-1".into(),
            category: "SSH".into(),
            title: "Disable root SSH login".into(),
            severity: "high".into(),
            status: ssh1_status,
            weight: 10,
            actual: if sshd_unreadable {
                "sshd_config unreadable (EACCES/sandbox)".into()
            } else {
                format!("PermitRootLogin={root_login}")
            },
            expected: "PermitRootLogin no".into(),
            remediation: "Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd.".into(),
        });

        // 2. CIS-SSH-2: PasswordAuthentication
        let pw_auth = sshd_directives
            .get("passwordauthentication")
            .map(|s| s.as_str())
            .unwrap_or("yes");
        checks.push(CisCheckResult {
            id: "CIS-SSH-2".into(),
            category: "SSH".into(),
            title: "Enforce key-based SSH authentication".into(),
            severity: "high".into(),
            status: if sshd_unreadable {
                CisStatus::Unknown
            } else if pw_auth == "no" {
                CisStatus::Pass
            } else {
                CisStatus::Fail
            },
            weight: 10,
            actual: if sshd_unreadable {
                "sshd_config unreadable (EACCES/sandbox)".into()
            } else {
                format!("PasswordAuthentication={pw_auth}")
            },
            expected: "PasswordAuthentication no".into(),
            remediation: "Set `PasswordAuthentication no` in /etc/ssh/sshd_config.".into(),
        });

        // 3. CIS-SSH-3: PermitEmptyPasswords & MaxAuthTries
        let empty_pw = sshd_directives
            .get("permitemptypasswords")
            .map(|s| s.as_str())
            .unwrap_or("no");
        let max_tries: u32 = sshd_directives
            .get("maxauthtries")
            .and_then(|v| v.parse().ok())
            .unwrap_or(6);
        let ssh3_status = if sshd_unreadable {
            CisStatus::Unknown
        } else if empty_pw != "no" {
            CisStatus::Fail
        } else if max_tries <= 4 {
            CisStatus::Pass
        } else {
            CisStatus::Warn
        };
        checks.push(CisCheckResult {
            id: "CIS-SSH-3".into(),
            category: "SSH".into(),
            title: "SSH empty passwords disabled and MaxAuthTries <= 4".into(),
            severity: "medium".into(),
            status: ssh3_status,
            weight: 6,
            actual: if sshd_unreadable {
                "sshd_config unreadable (EACCES/sandbox)".into()
            } else {
                format!("PermitEmptyPasswords={empty_pw}, MaxAuthTries={max_tries}")
            },
            expected: "PermitEmptyPasswords no, MaxAuthTries <= 4".into(),
            remediation: "Set `PermitEmptyPasswords no` and `MaxAuthTries 4` in sshd_config."
                .into(),
        });

        // 4. CIS-SSH-4: sshd_config permissions (R18-T2-04: require regular file + root owner on live host)
        let sshd_cfg_path = sys_root.join("etc/ssh/sshd_config");
        let is_live_root = sys_root == Path::new("/");
        let ssh4 = match fs::symlink_metadata(&sshd_cfg_path) {
            Ok(m) => {
                let mode = m.mode() & 0o777;
                let owner_ok = !is_live_root || m.uid() == 0;
                let ok = m.file_type().is_file() && owner_ok && (mode & 0o077 == 0);
                (
                    if ok { CisStatus::Pass } else { CisStatus::Fail },
                    format!("mode={mode:04o}, uid={}", m.uid()),
                )
            }
            Err(_) => (CisStatus::Warn, "sshd_config absent".into()),
        };
        checks.push(CisCheckResult {
            id: "CIS-SSH-4".into(),
            category: "SSH".into(),
            title: "Restrict /etc/ssh/sshd_config file permissions".into(),
            severity: "medium".into(),
            status: ssh4.0,
            weight: 5,
            actual: ssh4.1,
            expected: "regular file with mode 0600 or 0644 (no group/world write)".into(),
            remediation:
                "Run `chmod 0600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config`."
                    .into(),
        });

        // 5. CIS-SYSCTL-1: kptr_restrict & dmesg_restrict
        let kptr = read_sysctl_u32(proc_root, "sys/kernel/kptr_restrict");
        let dmesg = read_sysctl_u32(proc_root, "sys/kernel/dmesg_restrict");
        let sysctl1_st = match (kptr, dmesg) {
            (Some(k), Some(d)) if k >= 1 && d >= 1 => CisStatus::Pass,
            (Some(_), Some(_)) => CisStatus::Warn,
            _ => CisStatus::Warn,
        };
        checks.push(CisCheckResult {
            id: "CIS-SYSCTL-1".into(),
            category: "Kernel".into(),
            title: "Restrict kernel pointer & dmesg exposure".into(),
            severity: "medium".into(),
            status: sysctl1_st,
            weight: 7,
            actual: format!("kptr_restrict={kptr:?}, dmesg_restrict={dmesg:?}"),
            expected: "kptr_restrict >= 1, dmesg_restrict = 1".into(),
            remediation: "Set `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` via sysctl."
                .into(),
        });

        // 6. CIS-SYSCTL-2: ASLR & fs link protection & suid_dumpable
        let aslr = read_sysctl_u32(proc_root, "sys/kernel/randomize_va_space");
        let p_sym = read_sysctl_u32(proc_root, "sys/fs/protected_symlinks");
        let p_hard = read_sysctl_u32(proc_root, "sys/fs/protected_hardlinks");
        let suid_dump = read_sysctl_u32(proc_root, "sys/fs/suid_dumpable");
        let sysctl2_st = if aslr == Some(2) && p_sym == Some(1) && p_hard == Some(1) {
            if suid_dump == Some(0) {
                CisStatus::Pass
            } else {
                CisStatus::Warn
            }
        } else {
            CisStatus::Fail
        };
        checks.push(CisCheckResult {
            id: "CIS-SYSCTL-2".into(),
            category: "Kernel".into(),
            title: "Full ASLR and filesystem symlink/hardlink protections".into(),
            severity: "high".into(),
            status: sysctl2_st,
            weight: 9,
            actual: format!(
                "aslr={aslr:?}, protected_symlinks={p_sym:?}, protected_hardlinks={p_hard:?}, suid_dumpable={suid_dump:?}"
            ),
            expected: "randomize_va_space=2, protected_symlinks=1, protected_hardlinks=1, suid_dumpable=0".into(),
            remediation: "Apply sysctl `kernel.randomize_va_space=2 fs.protected_symlinks=1 fs.protected_hardlinks=1 fs.suid_dumpable=0`.".into(),
        });

        // 7. CIS-SYSCTL-3: unprivileged_bpf_disabled & ICMP redirects
        let unpriv_bpf = read_sysctl_u32(proc_root, "sys/kernel/unprivileged_bpf_disabled");
        let redirects = read_sysctl_u32(proc_root, "sys/net/ipv4/conf/all/accept_redirects");
        let sysctl3_st = if unpriv_bpf.is_some_and(|v| v >= 1) && redirects == Some(0) {
            CisStatus::Pass
        } else if unpriv_bpf == Some(0) {
            CisStatus::Fail
        } else {
            CisStatus::Warn
        };
        checks.push(CisCheckResult {
            id: "CIS-SYSCTL-3".into(),
            category: "Kernel".into(),
            title: "Disable unprivileged eBPF and ICMP redirects".into(),
            severity: "high".into(),
            status: sysctl3_st,
            weight: 8,
            actual: format!("unprivileged_bpf_disabled={unpriv_bpf:?}, accept_redirects={redirects:?}"),
            expected: "unprivileged_bpf_disabled>=1, accept_redirects=0".into(),
            remediation: "Set `kernel.unprivileged_bpf_disabled=1` and `net.ipv4.conf.all.accept_redirects=0`.".into(),
        });

        // 8. CIS-AUTH-1: shadow perms + unique UID 0 check
        let shadow_path = sys_root.join("etc/shadow");
        let passwd_path = sys_root.join("etc/passwd");
        let shadow_meta = fs::symlink_metadata(&shadow_path);
        let shadow_unreadable = shadow_meta.is_err();
        // R18-T2-04: Verify regular file type and root ownership on live host.
        let shadow_bad = shadow_meta.ok().is_some_and(|m| {
            !m.file_type().is_file()
                || (m.mode() & 0o037) != 0
                || (sys_root == Path::new("/") && m.uid() != 0)
        });
        let extra_uid0 = count_uid0_accounts(&passwd_path);
        let (auth1_st, auth1_actual) = match extra_uid0 {
            _ if shadow_unreadable => (
                CisStatus::Unknown,
                "shadow/passwd unreadable (EACCES/sandbox)".to_string(),
            ),
            None => (
                CisStatus::Unknown,
                "passwd unreadable/truncated (EACCES/ELOOP/oversize)".to_string(),
            ),
            Some(uid0_count) => (
                if shadow_bad || uid0_count > 1 {
                    CisStatus::Fail
                } else {
                    CisStatus::Pass
                },
                format!("shadow_loose={shadow_bad}, uid0_accounts={uid0_count}"),
            ),
        };
        checks.push(CisCheckResult {
            id: "CIS-AUTH-1".into(),
            category: "Identity".into(),
            title: "Strict /etc/shadow permissions and sole UID 0 root".into(),
            severity: "critical".into(),
            status: auth1_st,
            weight: 10,
            actual: auth1_actual,
            expected: "shadow_loose=false, uid0_accounts=1".into(),
            remediation: "Ensure `chmod 0640 /etc/shadow` and remove non-root UID 0 entries from /etc/passwd.".into(),
        });

        // 9. CIS-AUTH-2: sudoers NOPASSWD: ALL wildcard check
        let (auth2_status, auth2_actual) = match has_wildcard_nopasswd_sudoers_checked(sys_root) {
            Some(true) => (CisStatus::Warn, "nopasswd_all=true".to_string()),
            Some(false) => (CisStatus::Pass, "nopasswd_all=false".to_string()),
            None => (
                CisStatus::Unknown,
                "sudoers unreadable (EACCES/sandbox)".to_string(),
            ),
        };
        checks.push(CisCheckResult {
            id: "CIS-AUTH-2".into(),
            category: "Identity".into(),
            title: "No unrestricted NOPASSWD:ALL sudo rules".into(),
            severity: "high".into(),
            status: auth2_status,
            weight: 7,
            actual: auth2_actual,
            expected: "nopasswd_all=false".into(),
            remediation: "Replace `NOPASSWD: ALL` in /etc/sudoers* with scoped command rules or password verification.".into(),
        });

        // 10. CIS-AUTH-3: authorized_keys sanity
        let (auth_keys_total, loose_auth_keys, unreadable_auth_keys) =
            scan_authorized_keys(sys_root);
        let auth3_status = if loose_auth_keys > 0 {
            CisStatus::Fail
        } else if unreadable_auth_keys > 0 {
            CisStatus::Unknown
        } else {
            CisStatus::Pass
        };
        checks.push(CisCheckResult {
            id: "CIS-AUTH-3".into(),
            category: "Identity".into(),
            title: "SSH authorized_keys permissions strict (<= 0600)".into(),
            severity: "medium".into(),
            status: auth3_status,
            weight: 5,
            actual: format!(
                "keys={auth_keys_total}, loose_files={loose_auth_keys}, unreadable_files={unreadable_auth_keys}"
            ),
            expected: "loose_files=0".into(),
            remediation:
                "Run `chmod 0600 ~/.ssh/authorized_keys` and `chmod 0700 ~/.ssh` for all accounts."
                    .into(),
        });

        // 11. CIS-FS-1: /etc/ld.so.preload check (RASA-100: never fail-open on EACCES)
        let preload_path = sys_root.join("etc/ld.so.preload");
        let (fs1_status, fs1_actual) = match fs::symlink_metadata(&preload_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                CisStatus::Pass,
                "ld_so_preload_entries=0 (absent)".to_string(),
            ),
            Err(e) => (
                CisStatus::Unknown,
                format!("ld_so_preload metadata unreadable: {e}"),
            ),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    (
                        CisStatus::Fail,
                        "ld_so_preload is a symlink (suspicious)".to_string(),
                    )
                } else if let Some(bytes) = read_path_bounded(&preload_path, 32 * 1024) {
                    match String::from_utf8(bytes) {
                        Ok(s) => {
                            let entries = s
                                .lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                                .count();
                            if entries == 0 {
                                (CisStatus::Pass, "ld_so_preload_entries=0".to_string())
                            } else {
                                (CisStatus::Fail, format!("ld_so_preload_entries={entries}"))
                            }
                        }
                        Err(_) => (
                            CisStatus::Unknown,
                            "ld_so_preload contains invalid UTF-8".to_string(),
                        ),
                    }
                } else {
                    (
                        CisStatus::Unknown,
                        "ld_so_preload exists but unreadable (EACCES)".to_string(),
                    )
                }
            }
        };
        checks.push(CisCheckResult {
            id: "CIS-FS-1".into(),
            category: "Filesystem".into(),
            title: "No unexpected /etc/ld.so.preload hooks".into(),
            severity: "high".into(),
            status: fs1_status,
            weight: 8,
            actual: fs1_actual,
            expected: "ld_so_preload_entries=0".into(),
            remediation: "Audit and remove unauthorized shared libraries from /etc/ld.so.preload."
                .into(),
        });

        // 12. CIS-FS-2: /tmp and /dev/shm mount hardening
        let (tmp_noexec, shm_noexec) = check_mount_hardening(proc_root);
        let fs2_st = match (tmp_noexec, shm_noexec) {
            (true, true) => CisStatus::Pass,
            (false, false) => CisStatus::Fail,
            _ => CisStatus::Warn,
        };
        checks.push(CisCheckResult {
            id: "CIS-FS-2".into(),
            category: "Filesystem".into(),
            title: "Mount /tmp and /dev/shm with noexec,nosuid,nodev".into(),
            severity: "medium".into(),
            status: fs2_st,
            weight: 6,
            actual: format!("tmp_hardened={tmp_noexec}, dev_shm_hardened={shm_noexec}"),
            expected: "tmp_hardened=true, dev_shm_hardened=true".into(),
            remediation: "Mount /tmp and /dev/shm with `noexec,nosuid,nodev` in /etc/fstab.".into(),
        });

        // 13. CIS-FS-3: Staging SUID anomaly check in /tmp & /dev/shm
        let (staging_suid, staging_incomplete) = count_staging_suid(sys_root);
        checks.push(CisCheckResult {
            id: "CIS-FS-3".into(),
            category: "Filesystem".into(),
            title: "Zero SUID/SGID files in world-writable staging directories".into(),
            severity: "critical".into(),
            status: if staging_suid > 0 {
                CisStatus::Fail
            } else if staging_incomplete {
                CisStatus::Unknown
            } else {
                CisStatus::Pass
            },
            weight: 9,
            actual: if staging_incomplete {
                format!("staging_suid_count={staging_suid} (incomplete_scan=true)")
            } else {
                format!("staging_suid_count={staging_suid}")
            },
            expected: "staging_suid_count=0".into(),
            remediation: "Immediately investigate and remove SUID/SGID binaries from /tmp, /var/tmp, and /dev/shm.".into(),
        });

        // 14. CIS-AGENT-1: Warden kernel enforcement active
        let ag_st = if agent_ctx.state_degraded {
            CisStatus::Fail
        } else if agent_ctx.enforce_mode == Mode::Enforce
            && (agent_ctx.egress_armed || agent_ctx.xdp_armed)
        {
            CisStatus::Pass
        } else {
            CisStatus::Warn
        };
        checks.push(CisCheckResult {
            id: "CIS-AGENT-1".into(),
            category: "Runtime".into(),
            title: "Warden eBPF enforce mode and kernel gates armed".into(),
            severity: "high".into(),
            status: ag_st,
            weight: 10,
            actual: format!(
                "mode={:?}, egress_armed={}, xdp_armed={}, state_degraded={}",
                agent_ctx.enforce_mode,
                agent_ctx.egress_armed,
                agent_ctx.xdp_armed,
                agent_ctx.state_degraded
            ),
            expected: "mode=Enforce with kernel egress/XDP active and healthy state".into(),
            remediation: "Set `mode = \"enforce\"` in warden.toml and enable [egress] or [xdp]."
                .into(),
        });

        // 15-18. Wave-5 OS hardening posture (read-only, explicit Unknown on
        // missing/unreadable evidence; never a fabricated Pass). The operator's
        // [os_hardening] policy and configured lockdown minimum drive CIS too.
        let posture = crate::os_hardening::assess(probe_paths, &agent_ctx.os_hardening);

        let boot1_st = match posture.secure_boot {
            crate::os_hardening::SecureBootStatus::Enabled => CisStatus::Pass,
            crate::os_hardening::SecureBootStatus::Disabled
            | crate::os_hardening::SecureBootStatus::SetupMode => CisStatus::Fail,
            crate::os_hardening::SecureBootStatus::Unsupported => CisStatus::Warn,
            crate::os_hardening::SecureBootStatus::Unknown => CisStatus::Unknown,
        };
        checks.push(CisCheckResult {
            id: "CIS-BOOT-1".into(),
            category: "Boot".into(),
            title: "UEFI Secure Boot enabled with Setup Mode off".into(),
            severity: "high".into(),
            status: boot1_st,
            weight: 8,
            actual: format!("secure_boot={}", posture.secure_boot.as_str()),
            expected: "SecureBoot=1 and SetupMode=0 (enabled)".into(),
            remediation: "Enroll platform keys in firmware Setup Mode, then enable Secure Boot and disable Setup Mode.".into(),
        });

        // CIS compliance always requires at least `integrity`: an operator
        // setting `minimum_lockdown = "none"` must not turn an unlocked host
        // into a CIS-BOOT-2 Pass.
        let required_lockdown = std::cmp::max(
            agent_ctx.os_hardening.minimum_lockdown,
            crate::os_hardening::LockdownMode::Integrity,
        );
        let boot2_st = match posture.lockdown.status {
            crate::os_hardening::LockdownProbeStatus::Observed => {
                match posture.lockdown.active_mode {
                    Some(m) if m >= required_lockdown => CisStatus::Pass,
                    Some(_) => CisStatus::Fail,
                    None => CisStatus::Unknown,
                }
            }
            crate::os_hardening::LockdownProbeStatus::Unsupported => CisStatus::Warn,
            crate::os_hardening::LockdownProbeStatus::Unknown => CisStatus::Unknown,
        };
        checks.push(CisCheckResult {
            id: "CIS-BOOT-2".into(),
            category: "Boot".into(),
            title: format!(
                "Kernel lockdown at {} or stronger",
                required_lockdown.as_str()
            ),
            severity: "high".into(),
            status: boot2_st,
            weight: 8,
            actual: format!(
                "lockdown_status={}, active_mode={}, minimum={}",
                posture.lockdown.status.as_str(),
                posture.lockdown.active_mode_display(),
                required_lockdown.as_str()
            ),
            expected: format!(
                "lockdown {} or stronger",
                required_lockdown.as_str()
            ),
            remediation: format!(
                "Boot with `lockdown={}` or stronger and `lsm=lockdown,...` per the hardening profile; Warden never edits boot arguments.",
                required_lockdown.as_str()
            ),
        });

        let ima1_st = match posture.ima.status {
            crate::os_hardening::ImaPostureStatus::Active => {
                if posture.ima.violation_count.is_some_and(|v| v > 0) {
                    CisStatus::Fail
                } else if posture
                    .ima
                    .measurement_count
                    .is_some_and(|count| count <= 1)
                {
                    if agent_ctx.os_hardening.require_ima {
                        CisStatus::Fail
                    } else {
                        CisStatus::Warn
                    }
                } else if posture.ima.violation_count == Some(0) && posture.ima.evidence_complete {
                    CisStatus::Pass
                } else {
                    CisStatus::Unknown
                }
            }
            crate::os_hardening::ImaPostureStatus::Unsupported => CisStatus::Warn,
            crate::os_hardening::ImaPostureStatus::Unknown => CisStatus::Unknown,
        };
        checks.push(CisCheckResult {
            id: "CIS-IMA-1".into(),
            category: "Integrity".into(),
            title: "IMA runtime measurements active with zero violations".into(),
            severity: "high".into(),
            status: ima1_st,
            weight: 6,
            actual: format!(
                "ima_status={}, evidence_complete={}, count={:?}, violations={:?}, hash_algorithm={}",
                posture.ima.status.as_str(),
                posture.ima.evidence_complete,
                posture.ima.measurement_count,
                posture.ima.violation_count,
                posture.ima.hash_algorithm.as_deref().unwrap_or("unknown")
            ),
            expected: "IMA active, count>1, evidence complete, violations=0".into(),
            remediation: "Enable IMA policy via kernel command line (ima_policy=...) and ensure the Warden reader can read the root-only measurement files; a stock kernel with only boot_aggregate (count<=1) is Warn/Fail, and unreadable evidence is reported Unknown, not Pass.".into(),
        });

        let verity1_st = match posture.dm_verity.status {
            crate::os_hardening::DmVerityStatus::Active => CisStatus::Pass,
            crate::os_hardening::DmVerityStatus::Corrupted => CisStatus::Fail,
            crate::os_hardening::DmVerityStatus::Absent
            | crate::os_hardening::DmVerityStatus::Unmounted
            | crate::os_hardening::DmVerityStatus::Unsupported => CisStatus::Warn,
            crate::os_hardening::DmVerityStatus::Unknown => CisStatus::Unknown,
        };
        checks.push(CisCheckResult {
            id: "CIS-VERITY-1".into(),
            category: "Integrity".into(),
            title: "dm-verity verified block device present".into(),
            severity: "medium".into(),
            status: verity1_st,
            weight: 6,
            actual: format!(
                "dm_verity_status={}, dm_devices={}, verity_devices={:?}, verity_mounts={:?}, corrupted_devices={:?}",
                posture.dm_verity.status.as_str(),
                posture.dm_verity.dm_devices_examined,
                posture.dm_verity.verity_devices,
                posture.dm_verity.verity_mounts,
                posture.dm_verity.corrupted_devices
            ),
            expected: "active dm-verity target type `verity` with status `V`, module dm_verity present, and a verified read-only / or /usr mount when required".into(),
            remediation: "For appliances/immutable hosts, configure dm-verity root/volume verification at image build time and mount read-only. Status is always reported; when `require_dm_verity = true` it gates the hardening tier, and absent/unmounted/unsupported is Standard while unknown evidence stays Unknown.".into(),
        });

        let score = compute_weighted_score(&checks);
        let drifts = self.diff_and_update_baseline(&checks);

        CisEvaluation {
            score,
            checks,
            drifts,
        }
    }

    fn diff_and_update_baseline(&mut self, checks: &[CisCheckResult]) -> Vec<CisDriftEvent> {
        let mut drifts = Vec::new();
        let initial_run = self.baseline.is_empty();
        for c in checks {
            if !initial_run {
                if let Some((prev_status, prev_actual)) = self.baseline.get(&c.id) {
                    if prev_status != &c.status || prev_actual != &c.actual {
                        drifts.push(CisDriftEvent {
                            control_id: c.id.clone(),
                            title: c.title.clone(),
                            severity: c.severity.clone(),
                            prev_status: *prev_status,
                            new_status: c.status,
                            prev_actual: prev_actual.clone(),
                            new_actual: c.actual.clone(),
                        });
                    }
                }
            }
            self.baseline
                .insert(c.id.clone(), (c.status, c.actual.clone()));
        }
        drifts
    }
}

// R18-T2-02: Use path-based nofollow bounded read (handles non-UTF-8 paths & O_NONBLOCK).
fn read_path_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    crate::blind_spots::read_bounded_regular_nofollow_path(path, max_bytes)
}

fn compute_weighted_score(checks: &[CisCheckResult]) -> u32 {
    let mut earned = 0u64;
    let mut total = 0u64;
    for c in checks {
        let w = u64::from(c.weight);
        total += w;
        earned += match c.status {
            CisStatus::Pass => w * 100,
            CisStatus::Warn => w * 50,
            CisStatus::Fail | CisStatus::Unknown => 0,
        };
    }
    if total == 0 {
        return 100;
    }
    ((earned + total / 2) / total).min(100) as u32
}

fn expand_sshd_include_pattern(
    sys_root: &Path,
    pattern: &str,
    any_failed: &mut bool,
) -> Vec<std::path::PathBuf> {
    let trimmed = pattern.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return Vec::new();
    }
    // R30-T3-03: Fail closed (mark `*any_failed = true`) when rejecting `..`
    // traversal, parent-directory globs, symlinks, or unreadable literal paths
    // so CIS-SSH-1..3 never report a misleading Pass.
    if trimmed.contains("..") {
        *any_failed = true;
        return Vec::new();
    }
    let resolved = if let Some(rel) = trimmed.strip_prefix('/') {
        sys_root.join(rel)
    } else {
        sys_root.join("etc/ssh").join(trimmed)
    };
    let Some(file_pat) = resolved.file_name().and_then(|n| n.to_str()) else {
        *any_failed = true;
        return Vec::new();
    };
    let Some(parent) = resolved.parent() else {
        *any_failed = true;
        return Vec::new();
    };
    if parent
        .to_str()
        .is_some_and(|ps| ps.contains('*') || ps.contains('?'))
    {
        *any_failed = true;
        return Vec::new();
    }
    if !file_pat.contains('*') && !file_pat.contains('?') {
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_file() => return vec![resolved],
            Ok(_) => {
                // Symlink or non-regular file: fail closed.
                *any_failed = true;
                return Vec::new();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(_) => {
                *any_failed = true;
                return Vec::new();
            }
        }
    }
    let rd = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                *any_failed = true;
            }
            return Vec::new();
        }
    };
    let mut matches: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| simple_glob_match(file_pat, name))
        })
        .collect();
    matches.sort();
    matches
}

fn simple_glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_sshd_file_recursive(
    sys_root: &Path,
    path: &Path,
    depth: usize,
    visited: &mut HashSet<std::path::PathBuf>,
    map: &mut BTreeMap<String, String>,
    saw_explicit_include: &mut bool,
    any_failed: &mut bool,
) -> bool {
    if depth > 8 {
        *any_failed = true;
        return false;
    }
    if !visited.insert(path.to_path_buf()) {
        return true;
    }
    let Some(bytes) = read_path_bounded(path, MAX_CONF_BYTES) else {
        *any_failed = true;
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        *any_failed = true;
        return false;
    };
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("match ") || low.starts_with("match\t") {
            // Stop global parsing at the first `Match` block so host/user-conditional
            // stanzas never overwrite global baseline posture.
            break;
        }
        let Some((k_raw, v_raw)) = line.split_once([' ', '\t', '=']) else {
            continue;
        };
        let k = k_raw.trim();
        if k.eq_ignore_ascii_case("include") {
            *saw_explicit_include = true;
            for pat in v_raw.split_whitespace() {
                for inc_path in expand_sshd_include_pattern(sys_root, pat, any_failed) {
                    let _ = parse_sshd_file_recursive(
                        sys_root,
                        &inc_path,
                        depth + 1,
                        visited,
                        map,
                        saw_explicit_include,
                        any_failed,
                    );
                }
            }
            continue;
        }
        let v = v_raw
            .trim_start_matches([' ', '\t', '='])
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['"', '\'']);
        if k.is_empty() || v.is_empty() {
            continue;
        }
        map.entry(k.to_ascii_lowercase())
            .or_insert_with(|| v.to_ascii_lowercase());
    }
    true
}

fn load_sshd_directives_checked(sys_root: &Path) -> (BTreeMap<String, String>, bool) {
    let mut map = BTreeMap::new();
    let main_cfg = sys_root.join("etc/ssh/sshd_config");
    let main_exists = fs::symlink_metadata(&main_cfg).is_ok();
    let mut visited = HashSet::new();
    let mut saw_explicit_include = false;
    let mut any_failed = false;

    // Parse `sshd_config` honoring inline `Include` directives in exact
    // OpenSSH "first match wins" order, and fall back to scanning
    // `etc/ssh/sshd_config.d/*.conf` when `sshd_config` omits an explicit `Include`.
    let main_read = parse_sshd_file_recursive(
        sys_root,
        &main_cfg,
        0,
        &mut visited,
        &mut map,
        &mut saw_explicit_include,
        &mut any_failed,
    );
    if !saw_explicit_include {
        match fs::read_dir(sys_root.join("etc/ssh/sshd_config.d")) {
            Ok(rd) => {
                let mut dropins: Vec<_> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
                    .collect();
                dropins.sort();
                for dropin in dropins {
                    let mut dropin_map = BTreeMap::new();
                    let mut dummy = false;
                    if parse_sshd_file_recursive(
                        sys_root,
                        &dropin,
                        1,
                        &mut visited,
                        &mut dropin_map,
                        &mut dummy,
                        &mut any_failed,
                    ) {
                        // For legacy configs without `Include`, let drop-ins override
                        // when `sshd_config.d/` weakens or overrides a setting.
                        for (k, v) in dropin_map {
                            map.entry(k).and_modify(|cur| *cur = v.clone()).or_insert(v);
                        }
                    }
                }
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                any_failed = true;
            }
            Err(_) => {}
        }
    }
    (map, (main_exists && !main_read) || any_failed)
}

fn read_sysctl_u32(proc_root: &Path, rel: &str) -> Option<u32> {
    let raw = fs::read_to_string(proc_root.join(rel)).ok()?;
    raw.split_whitespace().next()?.parse::<u32>().ok()
}

fn count_uid0_accounts(passwd_path: &Path) -> Option<usize> {
    let bytes = read_path_bounded(passwd_path, MAX_CONF_BYTES)?;
    // Parse lossily over raw bytes so invalid UTF-8 on another line cannot hide
    // a UID 0 account or produce a false Pass.
    let text = String::from_utf8_lossy(&bytes);
    let mut seen = HashSet::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        // R33-T3-02: Parse UID numerically so non-canonical forms (`00`, `000`) are caught.
        if fields.len() >= 3 && fields[2].trim().parse::<u32>() == Ok(0) {
            seen.insert(fields[0].trim().to_string());
        }
    }
    Some(seen.len())
}

/// R36-T3-01: Strip genuine `#` comments in sudoers lines while preserving
/// numeric UID/GID tokens (`#1000`, `(#0)`).
fn strip_sudoers_comment(line: &str) -> &str {
    // R36-T3-01 / R39-T2-07 / R40-T2-05: Strip `#` comments while preserving genuine
    // sudoers numeric UID/GID tokens (`#1000`, `(#0)`, `%#100`, `User_Alias ADMINS=#1000`).
    // Only preserve `#<digits>` in user/runas/alias positions (before `=`, inside `(...)`,
    // or on User_Alias/Runas_Alias lines) so inline `#123` comments after commands are stripped.
    let trimmed = line.trim_start();
    let is_user_or_runas_alias =
        trimmed.starts_with("User_Alias") || trimmed.starts_with("Runas_Alias");
    let bytes = line.as_bytes();
    let mut seen_eq = false;
    let mut paren_depth: usize = 0;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'=' => seen_eq = true,
            b'(' => paren_depth = paren_depth.saturating_add(1),
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'#' => {
                let uid_context_ok = is_user_or_runas_alias || !seen_eq || paren_depth > 0;
                let prev_ok = i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b'(' | b',' | b':' | b'!' | b'%' | b'='
                    );
                if uid_context_ok && prev_ok {
                    // Full-line `#12345 ...` without `=` is a comment, not a UID user-spec.
                    if i == 0 && !line.contains('=') {
                        return &line[..i];
                    }
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let has_digits = j > i + 1;
                    let end_ok = j == bytes.len()
                        || matches!(bytes[j], b' ' | b'\t' | b',' | b')' | b':' | b'=');
                    if has_digits && end_ok {
                        continue;
                    }
                }
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn has_wildcard_nopasswd_sudoers_checked(sys_root: &Path) -> Option<bool> {
    let sudoers = sys_root.join("etc/sudoers");
    let sudoers_exists = fs::symlink_metadata(&sudoers).is_ok();
    let mut paths = Vec::new();
    if sudoers_exists {
        paths.push((sudoers, true));
    }
    let mut any_readable = false;
    let mut any_error = false;
    let mut cmnd_aliases: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut nopasswd_candidates: Vec<String> = Vec::new();
    match fs::read_dir(sys_root.join("etc/sudoers.d")) {
        Ok(rd) => {
            for (idx, e) in rd.flatten().enumerate() {
                if idx >= 128 {
                    any_error = true;
                    break;
                }
                let p = e.path();
                // Only Debian/Ubuntu's uppercase `README` doc file is skipped; a lowercase
                // `readme` drop-in has no dot/tilde and IS parsed by sudo(8).
                let is_readme = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "README");
                if !is_readme {
                    paths.push((p, false));
                }
            }
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            any_error = true;
        }
        Err(_) => {}
    }
    for (p, _is_main) in paths {
        let Some(bytes) = read_path_bounded(&p, MAX_CONF_BYTES) else {
            any_error = true;
            continue;
        };
        any_readable = true;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            any_error = true;
            continue;
        };
        // R20-T3-02: Join backslash line continuations, fail-closed on external
        // `#include`/`@include` directives, and strip chained sudoers tags after `NOPASSWD:`.
        let mut logical_lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for raw in text.lines() {
            let raw_no_cr = raw.trim_end_matches('\r');
            if let Some(prefix) = raw_no_cr.strip_suffix('\\') {
                cur.push_str(prefix);
                cur.push(' ');
            } else {
                cur.push_str(raw_no_cr);
                logical_lines.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            logical_lines.push(cur);
        }
        const SUDO_TAGS: &[&str] = &[
            "NOPASSWD:",
            "PASSWD:",
            "NOEXEC:",
            "EXEC:",
            "SETENV:",
            "NOSETENV:",
            "LOG_INPUT:",
            "NOLOG_INPUT:",
            "LOG_OUTPUT:",
            "NOLOG_OUTPUT:",
            "MAIL:",
            "NOMAIL:",
            "FOLLOW:",
            "NOFOLLOW:",
            "INTERCEPT:",
            "NOINTERCEPT:",
        ];
        for raw in &logical_lines {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower_trim = trimmed.to_ascii_lowercase();
            // R33-T3-01: Match first whitespace-delimited token so tab-separated
            // `#include	...` / `@include	...` directives cannot bypass fail-closed checks.
            if matches!(
                lower_trim.split_whitespace().next(),
                Some("#include" | "@include" | "#includedir" | "@includedir")
            ) {
                let inc_target = trimmed.split_whitespace().nth(1).unwrap_or("");
                if inc_target != "/etc/sudoers.d" && inc_target != "/etc/sudoers.d/" {
                    any_error = true;
                }
                continue;
            }
            let line = strip_sudoers_comment(trimmed).trim();
            if line.is_empty() {
                continue;
            }
            let up = line.to_ascii_uppercase();
            if let Some(rest) = up.strip_prefix("CMND_ALIAS") {
                if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                    for def in rest.split(':') {
                        if let Some((lhs, rhs)) = def.split_once('=') {
                            let name = lhs.trim().to_string();
                            if !name.is_empty() {
                                let members: Vec<String> = rhs
                                    .split(',')
                                    .map(|m| m.trim().to_string())
                                    .filter(|m| !m.is_empty())
                                    .collect();
                                cmnd_aliases.entry(name).or_default().extend(members);
                            }
                        }
                    }
                    continue;
                }
            }
            for after in up.split("NOPASSWD:").skip(1) {
                for spec in after.split(',') {
                    let mut tok = spec.trim();
                    // R30-T3-04: Strip optional runas specifier `(ALL : ALL)` / `(root)` preceding ALL.
                    while let Some(rest) = tok.strip_prefix('(') {
                        if let Some(close) = rest.find(')') {
                            tok = rest[close + 1..].trim();
                        } else {
                            break;
                        }
                    }
                    loop {
                        let mut stripped = false;
                        for tag in SUDO_TAGS {
                            if let Some(rest) = tok.strip_prefix(tag) {
                                tok = rest.trim();
                                stripped = true;
                                break;
                            }
                        }
                        if !stripped {
                            break;
                        }
                    }
                    if tok == "ALL" || tok == "(ALL)" {
                        return Some(true);
                    }
                    let first_tok = tok.split_whitespace().next().unwrap_or("");
                    if !first_tok.is_empty() {
                        nopasswd_candidates.push(first_tok.to_string());
                    }
                }
            }
        }
    }
    // R36-T3-02: Expand collected `Cmnd_Alias` definitions with bounded DFS and cycle guard.
    for cand in &nopasswd_candidates {
        let mut stack: Vec<&str> = vec![cand.as_str()];
        let mut visited: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut steps = 0usize;
        while let Some(cur) = stack.pop() {
            steps += 1;
            if steps > 128 {
                // R39-T2-02: Fail closed (indeterminate) on Cmnd_Alias DFS truncation.
                any_error = true;
                break;
            }
            if cur == "ALL" || cur == "(ALL)" {
                return Some(true);
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(members) = cmnd_aliases.get(cur) {
                for m in members {
                    let mt = m.trim();
                    if mt == "ALL" || mt == "(ALL)" {
                        return Some(true);
                    }
                    if let Some(tok) = mt.split_whitespace().next() {
                        if cmnd_aliases.contains_key(tok) {
                            stack.push(tok);
                        }
                    }
                }
            }
        }
    }
    if any_error || (sudoers_exists && !any_readable) {
        return None;
    }
    Some(false)
}

fn scan_authorized_keys(sys_root: &Path) -> (usize, usize, usize) {
    let mut homes = vec![sys_root.join("root")];
    let mut unreadable = 0usize;
    // R20-T3-05: Fail-closed (`unreadable += 1`) when `/home` cannot be listed
    // (non-ENOENT) or exceeds the 256-entry bound, or when `authorized_keys` stat fails.
    match fs::read_dir(sys_root.join("home")) {
        Ok(rd) => {
            for (idx, item) in rd.enumerate() {
                if idx >= 256 {
                    unreadable += 1;
                    break;
                }
                match item {
                    Ok(e) => homes.push(e.path()),
                    Err(_) => unreadable += 1,
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            unreadable += 1;
        }
    }
    let mut keys = 0usize;
    let mut loose = 0usize;
    for h in homes {
        let ak = h.join(".ssh/authorized_keys");
        let meta = match fs::symlink_metadata(&ak) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        if (meta.mode() & 0o177) != 0 || meta.file_type().is_symlink() {
            loose += 1;
        }
        match read_path_bounded(&ak, MAX_CONF_BYTES) {
            Some(bytes) => match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    keys += text
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .count();
                }
                Err(_) => unreadable += 1,
            },
            None => unreadable += 1,
        }
    }
    (keys, loose, unreadable)
}

fn check_mount_hardening(proc_root: &Path) -> (bool, bool) {
    let Ok(raw) = fs::read_to_string(proc_root.join("mounts")) else {
        return (false, false);
    };
    let mut tmp_ok = false;
    let mut shm_ok = false;
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let mp = cols[1];
        let opts: Vec<&str> = cols[3].split(',').collect();
        let hardened = opts.contains(&"nosuid") && opts.contains(&"nodev");
        if mp == "/tmp" {
            tmp_ok = hardened && opts.contains(&"noexec");
        } else if mp == "/dev/shm" {
            shm_ok = hardened && opts.contains(&"noexec");
        }
    }
    (tmp_ok, shm_ok)
}

fn count_staging_suid(sys_root: &Path) -> (usize, bool) {
    // RC7-015 / R17-T3-03: Use per-root breadth-first search (`VecDeque`) with
    // an independent entry budget per staging directory, and surface read errors
    // or budget exhaustion via `incomplete = true` so CIS-FS-3 never fails open.
    const PER_ROOT_BUDGET: usize = 512;
    let mut count = 0usize;
    let mut incomplete = false;
    for rel in ["tmp", "var/tmp", "dev/shm"] {
        let mut visited = 0usize;
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((sys_root.join(rel), 0usize));
        'root: while let Some((dir, depth)) = queue.pop_front() {
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        incomplete = true;
                    }
                    continue;
                }
            };
            for entry_res in rd {
                let e = match entry_res {
                    Ok(e) => e,
                    Err(_) => {
                        incomplete = true;
                        continue;
                    }
                };
                if visited >= PER_ROOT_BUDGET {
                    incomplete = true;
                    break 'root;
                }
                visited += 1;
                let p = e.path();
                let meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(err) => {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            incomplete = true;
                        }
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.file_type().is_file() && (meta.mode() & 0o6000) != 0 {
                    count += 1;
                } else if meta.file_type().is_dir() && depth < 4 {
                    queue.push_back((p, depth + 1));
                }
            }
        }
    }
    (count, incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn cis_audit_scores_hardened_vs_weak_host_and_detects_config_drift() {
        let root = std::env::temp_dir().join(format!(
            "warden_cis_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let proc_dir = root.join("proc");
        std::fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        std::fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::create_dir_all(proc_dir.join("sys/kernel")).unwrap();
        std::fs::create_dir_all(proc_dir.join("sys/fs")).unwrap();
        std::fs::create_dir_all(proc_dir.join("sys/net/ipv4/conf/all")).unwrap();

        let sshd = root.join("etc/ssh/sshd_config");
        std::fs::write(
            &sshd,
            "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nMaxAuthTries 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&sshd, std::fs::Permissions::from_mode(0o600)).unwrap();

        let shadow = root.join("etc/shadow");
        std::fs::write(&shadow, "root:*:19000:0:99999:7:::\n").unwrap();
        std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        std::fs::write(proc_dir.join("sys/kernel/kptr_restrict"), "2\n").unwrap();
        std::fs::write(proc_dir.join("sys/kernel/dmesg_restrict"), "1\n").unwrap();
        std::fs::write(proc_dir.join("sys/kernel/randomize_va_space"), "2\n").unwrap();
        std::fs::write(proc_dir.join("sys/kernel/unprivileged_bpf_disabled"), "1\n").unwrap();
        std::fs::write(proc_dir.join("sys/fs/protected_symlinks"), "1\n").unwrap();
        std::fs::write(proc_dir.join("sys/fs/protected_hardlinks"), "1\n").unwrap();
        std::fs::write(proc_dir.join("sys/fs/suid_dumpable"), "0\n").unwrap();
        std::fs::write(
            proc_dir.join("sys/net/ipv4/conf/all/accept_redirects"),
            "0\n",
        )
        .unwrap();
        std::fs::write(
            proc_dir.join("mounts"),
            "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n",
        )
        .unwrap();

        // Wave-5 posture fixture so the hardened score remains meaningful.
        let efivars = root.join("sys/firmware/efi/efivars");
        std::fs::create_dir_all(&efivars).unwrap();
        std::fs::write(
            efivars.join(crate::os_hardening::SECURE_BOOT_VAR),
            [0x06u8, 0, 0, 0, 1],
        )
        .unwrap();
        std::fs::write(
            efivars.join(crate::os_hardening::SETUP_MODE_VAR),
            [0x06u8, 0, 0, 0, 0],
        )
        .unwrap();
        let sec = root.join("sys/kernel/security");
        let ima = sec.join("integrity/ima");
        std::fs::create_dir_all(&ima).unwrap();
        std::fs::write(sec.join("lockdown"), "none [integrity] confidentiality\n").unwrap();
        std::os::unix::fs::symlink("integrity/ima", sec.join("ima")).unwrap();
        std::fs::write(
            ima.join("ascii_runtime_measurements_sha256"),
            "10 0123456789abcdef0123456789abcdef01234567 ima-ng sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /usr/bin/warden\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "ascii_runtime_measurements_sha256",
            ima.join("ascii_runtime_measurements"),
        )
        .unwrap();
        std::fs::write(ima.join("binary_runtime_measurements_sha256"), b"BIN").unwrap();
        std::os::unix::fs::symlink(
            "binary_runtime_measurements_sha256",
            ima.join("binary_runtime_measurements"),
        )
        .unwrap();
        std::fs::write(ima.join("runtime_measurements_count"), "7\n").unwrap();
        std::fs::write(ima.join("violations"), "0\n").unwrap();
        std::fs::write(ima.join("policy"), "dont_measure fsmagic=0x9fa0\n").unwrap();
        let dm = root.join("sys/block/dm-0/dm");
        std::fs::create_dir_all(&dm).unwrap();
        std::fs::write(dm.join("name"), "vroot\n").unwrap();
        std::fs::write(dm.join("uuid"), "CRYPT-VERITY-1111-2222\n").unwrap();
        std::fs::write(dm.join("target_type"), "verity\n").unwrap();
        std::fs::write(dm.join("status"), "V\n").unwrap();
        std::fs::write(root.join("sys/block/dm-0/dev"), "253:0\n").unwrap();
        std::fs::create_dir_all(root.join("sys/module/dm_verity")).unwrap();
        std::fs::create_dir_all(proc_dir.join("self")).unwrap();
        std::fs::write(
            proc_dir.join("self/mountinfo"),
            "36 35 253:0 / / ro,relatime shared:1 - ext4 /dev/mapper/vroot ro\n",
        )
        .unwrap();

        let mut engine = CisAuditEngine::new();
        let ctx = AgentRuntimeContext {
            enforce_mode: Mode::Enforce,
            egress_armed: true,
            xdp_armed: true,
            state_degraded: false,
            os_hardening: OsHardeningConfig::default(),
        };
        let ev1 = engine.evaluate_from_roots(&root, &proc_dir, &ctx);
        assert_eq!(ev1.score, 100);
        assert!(ev1.drifts.is_empty());

        // Simulate attacker weakening sshd_config via drop-in + adding staging SUID!
        let dropin = root.join("etc/ssh/sshd_config.d/99-backdoor.conf");
        std::fs::write(&dropin, "PasswordAuthentication yes\n").unwrap();
        let suid_drop = root.join("tmp/.rootshell");
        std::fs::write(&suid_drop, b"ELF").unwrap();
        std::fs::set_permissions(&suid_drop, std::fs::Permissions::from_mode(0o4755)).unwrap();

        let ev2 = engine.evaluate_from_roots(&root, &proc_dir, &ctx);
        // The weakened host still has valid Wave-5 posture evidence, so only the
        // weighted sshd and staging-SUID failures reduce the 18-check total. That
        // is 19/138 weight (≈14 points); the score must stay clearly below the
        // hardened 100 without demanding an arbitrary 15-point drop that assumed
        // the pre-Wave-5 14-check denominator.
        assert!(
            ev2.score < 90,
            "weakened score expected below 90, got {}",
            ev2.score
        );
        assert!(ev2
            .drifts
            .iter()
            .any(|d| d.control_id == "CIS-SSH-2" && d.new_status == CisStatus::Fail));
        assert!(ev2
            .drifts
            .iter()
            .any(|d| d.control_id == "CIS-FS-3" && d.new_status == CisStatus::Fail));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wave7_cis_fail_closed_passwd_sudoers_preload_sshd_authkeys() {
        let root = std::env::temp_dir().join(format!("warden_wave7_cis_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
        std::fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        std::fs::create_dir_all(root.join("root/.ssh")).unwrap();
        let proc_dir = root.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();

        // 1. /etc/passwd with invalid UTF-8 on another line still detects second UID 0.
        let mut passwd_bytes = b"root:x:0:0:root:/root:/bin/bash\n".to_vec();
        passwd_bytes.extend_from_slice(b"bad:\xff\xfe:1000:1000::/home/bad:/bin/sh\n");
        passwd_bytes.extend_from_slice(b"toor:x:0:0:toor:/root:/bin/sh\n");
        let passwd_path = root.join("etc/passwd");
        std::fs::write(&passwd_path, &passwd_bytes).unwrap();
        assert_eq!(count_uid0_accounts(&passwd_path), Some(2));

        // 2. sudoers NOPASSWD: ALL, !/usr/bin/passwd and second-segment NOPASSWD: ALL are caught.
        std::fs::write(
            root.join("etc/sudoers"),
            "alice ALL=(ALL) NOPASSWD: ALL, !/usr/bin/passwd\n",
        )
        .unwrap();
        assert_eq!(has_wildcard_nopasswd_sudoers_checked(&root), Some(true));

        std::fs::write(
            root.join("etc/sudoers"),
            "alice ALL=(ALL) NOPASSWD: /bin/ls, NOPASSWD: ALL\n",
        )
        .unwrap();
        assert_eq!(
            has_wildcard_nopasswd_sudoers_checked(&root),
            Some(true),
            "REG-02: second NOPASSWD: segment on same line must be caught"
        );

        std::fs::write(root.join("etc/sudoers"), "Defaults env_reset\n").unwrap();
        std::fs::write(
            root.join("etc/sudoers.d/readme"),
            "bob ALL=(ALL) NOPASSWD: ALL\n",
        )
        .unwrap();
        assert_eq!(
            has_wildcard_nopasswd_sudoers_checked(&root),
            Some(true),
            "REG-02: lowercase sudoers.d/readme is parsed by sudo and must not be skipped"
        );
        std::fs::remove_file(root.join("etc/sudoers.d/readme")).unwrap();

        // 3. sudoers.d readable README + invalid UTF-8 drop-in returns None (Unknown).
        std::fs::write(root.join("etc/sudoers"), "Defaults env_reset\n").unwrap();
        std::fs::write(root.join("etc/sudoers.d/README"), "readme\n").unwrap();
        std::fs::write(root.join("etc/sudoers.d/99-bad"), b"\xff\xfe").unwrap();
        assert_eq!(has_wildcard_nopasswd_sudoers_checked(&root), None);
        std::fs::remove_file(root.join("etc/sudoers.d/99-bad")).unwrap();

        // 4. /etc/ld.so.preload invalid UTF-8 -> CisStatus::Unknown.
        std::fs::write(root.join("etc/ld.so.preload"), b"\xff\xfe").unwrap();

        // 5. sshd_config with unreadable Include target -> unreadable=true.
        std::fs::write(
            root.join("etc/ssh/sshd_config"),
            "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
        )
        .unwrap();
        std::fs::write(root.join("etc/ssh/sshd_config.d/50-bad.conf"), b"\xff\xfe").unwrap();
        let (_map, sshd_unreadable) = load_sshd_directives_checked(&root);
        assert!(
            sshd_unreadable,
            "unreadable/invalid-UTF-8 Include must fail closed"
        );

        // 6. authorized_keys with invalid UTF-8 -> CisStatus::Unknown.
        let ak = root.join("root/.ssh/authorized_keys");
        std::fs::write(&ak, b"\xff\xfe").unwrap();
        std::fs::set_permissions(&ak, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut engine = CisAuditEngine::default();
        let ctx = AgentRuntimeContext::default();
        let ev = engine.evaluate_from_roots(&root, &proc_dir, &ctx);
        let find = |id: &str| ev.checks.iter().find(|c| c.id == id).unwrap().status;
        assert_eq!(find("CIS-FS-1"), CisStatus::Unknown);
        assert_eq!(find("CIS-AUTH-3"), CisStatus::Unknown);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn r17_t3_03_staging_suid_budget_exhaustion_reports_unknown() {
        let root =
            std::env::temp_dir().join(format!("warden-cis-r17-t3-03-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("tmp")).unwrap();
        for i in 0..520 {
            fs::write(root.join(format!("tmp/f_{i}")), b"ok").unwrap();
        }
        let (cnt, incomplete) = count_staging_suid(&root);
        assert_eq!(cnt, 0);
        assert!(
            incomplete,
            "R17-T3-03: exceeding PER_ROOT_BUDGET (512) must set incomplete=true"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r17_t3_04_sudoers_truncation_reports_unknown() {
        let root =
            std::env::temp_dir().join(format!("warden-cis-r17-t3-04-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
        fs::write(root.join("etc/sudoers"), b"root ALL=(ALL:ALL) ALL\n").unwrap();
        for i in 0..130 {
            fs::write(
                root.join(format!("etc/sudoers.d/rule_{i:03}")),
                b"# harmless\n",
            )
            .unwrap();
        }
        assert_eq!(
            has_wildcard_nopasswd_sudoers_checked(&root),
            None,
            "R17-T3-04: >128 sudoers.d entries must return None (CisStatus::Unknown) instead of Pass"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

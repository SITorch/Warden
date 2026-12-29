//! rootkit_defense.rs — Deep kernel-integrity, eBPF-hijack, LKM-rootkit,
//! container-breakout, and ptrace-injection threat analysis.
//!
//! Covers modern Linux APT & rootkit techniques (BPFDoor, Symbiote, Diamorphine,
//! Reptile, Singularity, VoidLink, Kinsing) without any external dependency or
//! `unsafe` code.

use serde::Serialize;

use crate::detect::{Finding, FindingType, ProcessInfo, Severity};

/// Structured rootkit / kernel-integrity threat enrichment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelThreatSignal {
    pub indicator: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub risk_points: u8,
    pub rationale: &'static str,
}

/// Known LKM rootkit module name fragments (case-insensitive).
const KNOWN_ROOTKIT_MODULES: &[&str] = &[
    "diamorphine",
    "reptile",
    "suterusu",
    "singularity",
    "kbeast",
    "adore",
    "knark",
    "rkduck",
    "puszek",
    "rooty",
    "heroin",
    "hideproc",
    "khook",
];

/// High-value system daemons frequently targeted for ptrace credential/token
/// injection or container escape.
const HIGH_VALUE_PTRACE_TARGETS: &[&str] = &[
    "sshd",
    "sshd-session",
    "sudo",
    "polkitd",
    "dockerd",
    "containerd",
    "containerd-shim",
    "kubelet",
    "systemd",
    "vault",
    "warden",
];

/// Analyze any kernel-layer finding (`BpfLoad`, `ModuleLoad`, `MountEscape`,
/// `SelfTamper`/ptrace, `PrivilegeChange`) for high-severity rootkit,
/// stealth-implant, and breakout patterns.
pub fn analyze_kernel_threat(finding: &Finding) -> Option<KernelThreatSignal> {
    match finding.event_type {
        FindingType::BpfLoad => analyze_bpf_load(finding),
        FindingType::ModuleLoad => analyze_module_load(finding),
        FindingType::MountEscape => analyze_mount_escape(finding),
        FindingType::SelfTamper => analyze_self_tamper_ptrace(finding),
        FindingType::PrivilegeChange => analyze_privilege_change(finding),
        _ => None,
    }
}

fn is_ephemeral_or_deleted_exe(proc: &ProcessInfo) -> bool {
    let Some(exe) = proc.exe.as_deref() else {
        return false;
    };
    if exe.ends_with("(deleted)") || exe.starts_with("memfd:") {
        return true;
    }
    let canon = crate::detect::canonicalize_lexical_path(exe);
    canon.starts_with("/tmp/")
        || canon.starts_with("/dev/shm/")
        || canon.starts_with("/var/tmp/")
        || canon.starts_with("/memfd:")
}

fn analyze_bpf_load(finding: &Finding) -> Option<KernelThreatSignal> {
    let prog_type = finding
        .detail
        .get("prog_type")
        .or_else(|| finding.detail.get("bpf_prog_type"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    // Ephemeral/fileless binary loading ANY eBPF program is a classic BPFDoor /
    // VoidLink / Symbiote stealth implant signature.
    if is_ephemeral_or_deleted_exe(&finding.process) {
        return Some(KernelThreatSignal {
            indicator: "ephemeral_ebpf_implant_load",
            mitre_technique: "T1014",
            severity: Severity::Critical,
            risk_points: 98,
            rationale: "eBPF program loaded from a deleted, memfd, or temporary staging binary",
        });
    }

    // High-impact rootkit-capable BPF program types:
    // 2=KPROBE, 5=TRACEPOINT, 6=XDP, 17=RAW_TRACEPOINT, 26=TRACING,
    // 27=STRUCT_OPS, 28=EXT, 29=LSM, 31=SYSCALL
    if matches!(prog_type, 2 | 5 | 6 | 17 | 26 | 27 | 28 | 29 | 31) {
        return Some(KernelThreatSignal {
            indicator: "rootkit_capable_ebpf_prog_type",
            mitre_technique: "T1014",
            severity: Severity::Critical,
            risk_points: 92,
            rationale: "unapproved process loaded a kprobe/tracepoint/XDP/tracing/LSM/struct_ops eBPF program",
        });
    }

    // R28-T1-04: Detect BPFDoor-style SOCKET_FILTER (1) magic-packet implants and
    // TC/cgroup/writable-tracepoint traffic-hijacking BPF programs (3, 4, 18, 24, 25).
    if prog_type == 1 {
        return Some(KernelThreatSignal {
            indicator: "socket_filter_ebpf_implant_load",
            mitre_technique: "T1014",
            severity: Severity::High,
            risk_points: 84,
            rationale: "unapproved process loaded a BPF_PROG_TYPE_SOCKET_FILTER program (BPFDoor-style magic-packet C2 vector)",
        });
    }
    if matches!(prog_type, 3 | 4 | 18 | 24 | 25) {
        return Some(KernelThreatSignal {
            indicator: "network_or_cgroup_ebpf_hijack_load",
            mitre_technique: "T1014",
            severity: Severity::High,
            risk_points: 86,
            rationale: "unapproved process loaded a TC/cgroup/writable-tracepoint eBPF program (traffic hijack or policy bypass vector)",
        });
    }

    None
}

fn analyze_module_load(finding: &Finding) -> Option<KernelThreatSignal> {
    let module = finding
        .detail
        .get("module")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let tainted = finding
        .detail
        .get("tainted_out_of_tree_or_unsigned")
        .or_else(|| finding.detail.get("tainted"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !module.is_empty() && KNOWN_ROOTKIT_MODULES.iter().any(|rk| module.contains(rk)) {
        return Some(KernelThreatSignal {
            indicator: "known_lkm_rootkit_signature",
            mitre_technique: "T1014",
            severity: Severity::Critical,
            risk_points: 100,
            rationale: "loaded kernel module matches a known Linux LKM rootkit family name",
        });
    }

    if is_ephemeral_or_deleted_exe(&finding.process) {
        return Some(KernelThreatSignal {
            indicator: "ephemeral_lkm_loader",
            mitre_technique: "T1547.006",
            severity: Severity::Critical,
            risk_points: 96,
            rationale: "kernel module loaded by a temporary, memfd, or deleted userspace binary",
        });
    }

    // H-18: Never exempt a tainted kernel module load by `comm` alone — any
    // process can spoof `comm` via `prctl(PR_SET_NAME, "modprobe")`. Require a
    // canonical system kmod executable path.
    let exe_l = finding
        .process
        .exe
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let loader_identity_unverified = finding
        .detail
        .get("unverified_loader_identity")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let standard_loader = !loader_identity_unverified
        && matches!(
            exe_l.as_str(),
            "/usr/bin/kmod"
                | "/bin/kmod"
                | "/usr/sbin/modprobe"
                | "/sbin/modprobe"
                | "/usr/sbin/insmod"
                | "/sbin/insmod"
                | "/usr/lib/systemd/systemd-udevd"
                | "/lib/systemd/systemd-udevd"
                | "/usr/lib/systemd/systemd-modules-load"
                | "/lib/systemd/systemd-modules-load"
        );
    if tainted && !standard_loader {
        return Some(KernelThreatSignal {
            indicator: "tainted_lkm_from_nonstandard_loader",
            mitre_technique: "T1547.006",
            severity: Severity::Critical,
            risk_points: 94,
            rationale: "out-of-tree/unsigned kernel module loaded directly by a non-kmod process",
        });
    }

    None
}

fn analyze_mount_escape(finding: &Finding) -> Option<KernelThreatSignal> {
    // W8-M64: Extract non-empty string from `resolved_source` BEFORE falling back to `source`
    // so JSON `"resolved_source": null` does not short-circuit the fallback to `source`.
    let source = finding
        .detail
        .get("resolved_source")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| finding.detail.get("source").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_ascii_lowercase();
    let fstype = finding
        .detail
        .get("fstype")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        fstype.as_str(),
        "cgroup" | "cgroup2" | "debugfs" | "tracefs" | "securityfs" | "devtmpfs" | "proc" | "sysfs"
    ) {
        return Some(KernelThreatSignal {
            indicator: "container_mount_escape_surface",
            mitre_technique: "T1611",
            severity: Severity::Critical,
            risk_points: 92,
            rationale: "sensitive kernel filesystem mount exposing container escape surface",
        });
    }

    if source.contains("cgroup") || source.contains("release_agent") {
        return Some(KernelThreatSignal {
            indicator: "cgroup_release_agent_mount_escape",
            mitre_technique: "T1611",
            severity: Severity::Critical,
            risk_points: 96,
            rationale: "cgroup filesystem mount pattern consistent with container breakout",
        });
    }
    if source.contains("debugfs") || source.contains("tracefs") || source.contains("securityfs") {
        return Some(KernelThreatSignal {
            indicator: "kernel_debug_fs_mount",
            mitre_technique: "T1611",
            severity: Severity::High,
            risk_points: 85,
            rationale: "mount of sensitive kernel pseudo-filesystem (debugfs/tracefs/securityfs)",
        });
    }
    let source_c = crate::detect::canonicalize_lexical_path(&source);
    let source = source_c.as_str();
    if source == "/"
        || source.starts_with("/dev/sd")
        || source.starts_with("/dev/nvme")
        || source.starts_with("/dev/vd")
        || source.starts_with("/dev/xvd")
        || source.starts_with("/dev/dm-")
        || source.starts_with("/dev/mapper/")
        || source.starts_with("/dev/mmcblk")
        || source.starts_with("/dev/loop")
        || source.starts_with("/dev/disk/")
        || source.starts_with("/dev/md")
        || source.starts_with("/dev/hd")
        || source.starts_with("/dev/nbd")
        || source.starts_with("/dev/rbd")
        || source.starts_with("/dev/zvol/")
        || source == "/dev/mem"
        || source == "/dev/kmem"
    {
        return Some(KernelThreatSignal {
            indicator: "host_block_device_or_root_mount",
            mitre_technique: "T1611",
            severity: Severity::Critical,
            risk_points: 95,
            rationale: "direct host block-device, memory device, or root filesystem mount attempt",
        });
    }
    None
}

fn analyze_self_tamper_ptrace(finding: &Finding) -> Option<KernelThreatSignal> {
    let is_attach = finding
        .detail
        .get("is_attach")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !is_attach {
        return None;
    }
    if is_ephemeral_or_deleted_exe(&finding.process) {
        return Some(KernelThreatSignal {
            indicator: "ephemeral_ptrace_code_injection",
            mitre_technique: "T1055.008",
            severity: Severity::Critical,
            risk_points: 96,
            rationale: "ptrace attach initiated from a deleted, memfd, or temporary binary",
        });
    }
    let target_comm = finding
        .detail
        .get("target_comm")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let target_exe_raw = finding
        .detail
        .get("target_exe")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let target_exe = target_exe_raw
        .strip_suffix(" (deleted)")
        .unwrap_or(target_exe_raw)
        .to_ascii_lowercase();
    let target_summary = finding
        .summary
        .to_ascii_lowercase()
        .split("protected pid")
        .nth(1)
        .unwrap_or("")
        .to_string();
    if HIGH_VALUE_PTRACE_TARGETS.iter().any(|t| {
        target_comm == *t || target_exe.ends_with(&format!("/{t}")) || target_summary.contains(t)
    }) {
        return Some(KernelThreatSignal {
            indicator: "high_value_daemon_ptrace_attach",
            mitre_technique: "T1055.008",
            severity: Severity::Critical,
            risk_points: 94,
            rationale:
                "ptrace attach targeting a critical authentication, container, or guardian daemon",
        });
    }
    None
}

fn analyze_privilege_change(finding: &Finding) -> Option<KernelThreatSignal> {
    let reason = finding
        .detail
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // W8-M65: Parse the actual `judge_cred_state` JSON schema (`uid_after.euid == 0 &&
    // uid_before.euid != 0`, non-empty `sensitive_capabilities_gained` / `gained_capabilities`
    // objects or arrays) in addition to legacy flat fields.
    let cred_state_json_escalated = if reason == "credential_state_committed" {
        let uid_after_euid = finding
            .detail
            .get("uid_after")
            .and_then(|u| u.get("euid"))
            .and_then(|v| v.as_u64());
        let uid_before_euid = finding
            .detail
            .get("uid_before")
            .and_then(|u| u.get("euid"))
            .and_then(|v| v.as_u64());
        let became_root_nested =
            uid_after_euid == Some(0) && uid_before_euid.is_some_and(|b| b != 0);

        let val_non_empty = |v: &serde_json::Value| -> bool {
            match v {
                serde_json::Value::String(s) => !s.trim().is_empty(),
                serde_json::Value::Array(a) => !a.is_empty(),
                serde_json::Value::Object(m) => m.values().any(|inner| match inner {
                    serde_json::Value::String(s) => !s.trim().is_empty(),
                    serde_json::Value::Array(a) => !a.is_empty(),
                    _ => false,
                }),
                _ => false,
            }
        };
        let sensitive_caps_non_empty = finding
            .detail
            .get("sensitive_capabilities_gained")
            .is_some_and(val_non_empty);
        let gained_caps_non_empty =
            finding
                .detail
                .get("gained_capabilities")
                .is_some_and(|gc| match gc {
                    serde_json::Value::Object(m) => ["effective", "permitted", "ambient"]
                        .iter()
                        .any(|k| m.get(*k).is_some_and(val_non_empty)),
                    other => val_non_empty(other),
                });

        became_root_nested || sensitive_caps_non_empty || gained_caps_non_empty
    } else {
        false
    };

    let escalated = matches!(reason, "uid_zero" | "uid_to_root" | "capability_gain")
        || cred_state_json_escalated
        || (reason == "credential_state_committed"
            && (finding
                .detail
                .get("root_in_agent_scope")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || finding
                    .detail
                    .get("any_sensitive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || finding
                    .detail
                    .get("uid_to_root")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || finding
                    .detail
                    .get("cap_gained")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || finding.detail.get("new_euid").and_then(|v| v.as_u64()) == Some(0)));
    if !escalated {
        return None;
    }
    if is_ephemeral_or_deleted_exe(&finding.process) {
        return Some(KernelThreatSignal {
            indicator: "ephemeral_binary_privilege_escalation",
            mitre_technique: "T1068",
            severity: Severity::Critical,
            risk_points: 97,
            rationale: "privilege escalation achieved by a temporary, memfd, or deleted binary (strong exploit indicator)",
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_finding(kind: FindingType, exe: &str, comm: &str, detail: serde_json::Value) -> Finding {
        Finding {
            event_type: kind,
            severity: Severity::High,
            summary: "test".to_string(),
            source_ts_ns: 1_000,
            process: ProcessInfo {
                pid: 777,
                ppid: 1,
                uid: 0,
                comm: comm.to_string(),
                exe: Some(exe.to_string()),
                cmdline: None,
                cgroup: None,
                starttime: Some(50),
            },
            target_pid: None,
            wants_kill: false,
            detail,
        }
    }

    #[test]
    fn detects_ephemeral_ebpf_and_known_lkm_rootkits() {
        let bpf = mk_finding(
            FindingType::BpfLoad,
            "/dev/shm/implant (deleted)",
            "implant",
            serde_json::json!({"bpf_prog_type": 29}),
        );
        let sig = analyze_kernel_threat(&bpf).expect("ephemeral eBPF load must flag");
        assert_eq!(sig.indicator, "ephemeral_ebpf_implant_load");
        assert_eq!(sig.severity, Severity::Critical);

        let lkm = mk_finding(
            FindingType::ModuleLoad,
            "/usr/sbin/insmod",
            "insmod",
            serde_json::json!({"module": "diamorphine", "tainted": true}),
        );
        let sig2 = analyze_kernel_threat(&lkm).expect("diamorphine must flag");
        assert_eq!(sig2.indicator, "known_lkm_rootkit_signature");
        assert_eq!(sig2.risk_points, 100);
    }

    #[test]
    fn detects_mount_escape_and_ephemeral_privesc() {
        let mnt = mk_finding(
            FindingType::MountEscape,
            "/usr/bin/mount",
            "mount",
            serde_json::json!({"source": "/dev/nvme0n1p1"}),
        );
        let s1 = analyze_kernel_threat(&mnt).expect("block device mount must flag");
        assert_eq!(s1.indicator, "host_block_device_or_root_mount");

        let priv_f = mk_finding(
            FindingType::PrivilegeChange,
            "/tmp/dirtypipe",
            "dirtypipe",
            serde_json::json!({"reason": "uid_zero"}),
        );
        let s2 = analyze_kernel_threat(&priv_f).expect("tmp exploit privesc must flag");
        assert_eq!(s2.indicator, "ephemeral_binary_privilege_escalation");
        assert_eq!(s2.mitre_technique, "T1068");
    }

    #[test]
    fn sec_h18_comm_spoofed_modprobe_is_not_exempt_and_privesc_schema_fires() {
        let f = mk_finding(
            FindingType::ModuleLoad,
            "/opt/attacker/payload",
            "modprobe",
            serde_json::json!({"tainted": true}),
        );
        let sig = analyze_kernel_threat(&f).expect("spoofed comm must not exempt tainted LKM");
        assert_eq!(sig.indicator, "tainted_lkm_from_nonstandard_loader");

        let p = mk_finding(
            FindingType::PrivilegeChange,
            "/tmp/exploit",
            "exp",
            serde_json::json!({"reason": "credential_state_committed", "uid_to_root": true}),
        );
        let psig = analyze_kernel_threat(&p).expect("uid_to_root credential commit must fire");
        assert_eq!(psig.indicator, "ephemeral_binary_privilege_escalation");
    }
}

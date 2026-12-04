//! kernel_integrity.rs — Independent Kernel Integrity Monitor.
//!
//! Continuously inventories and compares live Linux kernel state against a
//! trusted startup baseline across five independent dimensions:
//! 1. **Kernel Modules** (`/proc/modules`: name, size, refcount, state, taint markers),
//! 2. **BPF Programs** (`aya::programs::loaded_programs`: id, name, bytecode tag, type),
//! 3. **BPF Maps** (`aya::maps::loaded_maps`: id, name, type, key/value/max/flags),
//! 4. **BPF Links** (`aya::programs::loaded_links`: unexpected attach, detach, retarget),
//! 5. **LSM Hooks & Kernel Taint** (`/sys/kernel/security/lsm`, BPF-LSM prog set,
//!    and `/proc/sys/kernel/tainted`).
//!
//! Distinguishes **Added**, **Removed**, and **Replaced** kernel objects, and
//! never mistakes an unreadable or truncated walk for a clean or empty kernel.

use std::collections::{BTreeMap, BTreeSet};

use aya::maps::loaded_maps;
use serde::Serialize;

use crate::detect::{Finding, FindingType, ProcessInfo, Severity};

/// Hard cap on kernel items scanned per dimension to keep memory/CPU bounded.
const MAX_SCAN_ITEMS: usize = 1024;
/// Linux `BPF_PROG_TYPE_LSM` numeric value.
const BPF_PROG_TYPE_LSM: u32 = 29;

/// Parsed entry from `/proc/modules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelModuleRecord {
    pub name: String,
    pub size_bytes: u64,
    pub refcount: u64,
    pub state: String,
    pub taint_markers: String,
}

/// Metadata snapshot of one loaded eBPF program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BpfProgramRecord {
    pub id: u32,
    pub name: String,
    pub tag_hex: String,
    pub prog_type: Option<u32>,
}

/// Metadata snapshot of one loaded eBPF map (never reads map contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BpfMapRecord {
    pub id: u32,
    pub name: String,
    pub map_type: Option<u32>,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

/// Metadata snapshot of one active eBPF link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BpfLinkRecord {
    pub id: u32,
    pub prog_id: u32,
}

/// Completeness flags so an unreadable or truncated walk never produces false
/// "removed" alarms.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SnapshotCompleteness {
    pub modules_complete: bool,
    pub bpf_programs_complete: bool,
    pub bpf_maps_complete: bool,
    pub bpf_links_complete: bool,
    pub lsm_complete: bool,
}

/// Point-in-time inventory of the host's kernel extensibility surface.
#[derive(Debug, Clone, Default, Serialize)]
pub struct KernelStateSnapshot {
    pub modules: BTreeMap<String, KernelModuleRecord>,
    pub bpf_programs: BTreeMap<u32, BpfProgramRecord>,
    pub bpf_maps: BTreeMap<u32, BpfMapRecord>,
    pub bpf_links: BTreeMap<u32, BpfLinkRecord>,
    pub lsm_stack: Vec<String>,
    pub lsm_bpf_prog_ids: BTreeSet<u32>,
    pub kernel_tainted: Option<u64>,
    pub completeness: SnapshotCompleteness,
}

/// Classification of one kernel state drift event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftChange {
    Added,
    Removed,
    Replaced,
    Attached,
    Detached,
    Changed,
}

impl DriftChange {
    pub fn as_str(self) -> &'static str {
        match self {
            DriftChange::Added => "added",
            DriftChange::Removed => "removed",
            DriftChange::Replaced => "replaced",
            DriftChange::Attached => "attached",
            DriftChange::Detached => "detached",
            DriftChange::Changed => "changed",
        }
    }
}

/// One detected kernel-integrity drift event relative to the trusted baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelDriftEvent {
    pub domain: &'static str,
    pub change: DriftChange,
    pub object_key: String,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub summary: String,
}

/// Summary report produced by comparing a live snapshot against the baseline.
#[derive(Debug, Clone, Default, Serialize)]
pub struct KernelIntegrityReport {
    pub drifts: Vec<KernelDriftEvent>,
    pub completeness: SnapshotCompleteness,
}

impl KernelIntegrityReport {
    #[allow(dead_code)]
    pub fn is_clean(&self) -> bool {
        self.drifts.is_empty()
    }
}

/// Stateful Kernel Integrity Monitor comparing periodic live snapshots against
/// a verified startup baseline.
#[derive(Debug, Default)]
pub struct KernelIntegrityMonitor {
    baseline: Option<KernelStateSnapshot>,
    reported_keys: BTreeSet<String>,
}

impl KernelIntegrityMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock a trusted kernel state snapshot as the baseline.
    pub fn set_baseline(&mut self, snapshot: KernelStateSnapshot) {
        self.baseline = Some(snapshot);
        self.reported_keys.clear();
    }

    /// Capture the live kernel state right now and set it as baseline.
    pub fn capture_live_baseline(&mut self) {
        self.set_baseline(collect_live_kernel_snapshot());
    }

    /// Compare `current` against the stored baseline and return all newly
    /// detected Added / Removed / Replaced / Attach / Detach / LSM drifts.
    pub fn compare(&mut self, current: &KernelStateSnapshot) -> KernelIntegrityReport {
        let Some(base) = &self.baseline else {
            return KernelIntegrityReport {
                drifts: Vec::new(),
                completeness: current.completeness.clone(),
            };
        };

        let mut drifts = Vec::new();

        // 1. Kernel Modules: Added / Removed / Replaced
        if base.completeness.modules_complete && current.completeness.modules_complete {
            for (name, cur_mod) in &current.modules {
                match base.modules.get(name) {
                    None => {
                        let sev = if !cur_mod.taint_markers.is_empty() {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        drifts.push(KernelDriftEvent {
                            domain: "kernel_module",
                            change: DriftChange::Added,
                            object_key: name.clone(),
                            mitre_technique: "T1547.006",
                            severity: sev,
                            summary: format!(
                                "new kernel module loaded since baseline: {} (size={}, taint='{}')",
                                name, cur_mod.size_bytes, cur_mod.taint_markers
                            ),
                        });
                    }
                    Some(base_mod) => {
                        if base_mod.size_bytes != cur_mod.size_bytes
                            || base_mod.taint_markers != cur_mod.taint_markers
                        {
                            drifts.push(KernelDriftEvent {
                                domain: "kernel_module",
                                change: DriftChange::Replaced,
                                object_key: name.clone(),
                                mitre_technique: "T1014",
                                severity: Severity::Critical,
                                summary: format!(
                                    "kernel module '{}' changed size/taint since baseline ({}/'{}' -> {}/'{}')",
                                    name,
                                    base_mod.size_bytes,
                                    base_mod.taint_markers,
                                    cur_mod.size_bytes,
                                    cur_mod.taint_markers
                                ),
                            });
                        }
                    }
                }
            }
            for name in base.modules.keys() {
                if !current.modules.contains_key(name) {
                    drifts.push(KernelDriftEvent {
                        domain: "kernel_module",
                        change: DriftChange::Removed,
                        object_key: name.clone(),
                        mitre_technique: "T1562.001",
                        severity: Severity::Medium,
                        summary: format!("baseline kernel module '{}' was unloaded", name),
                    });
                }
            }
        }

        // 2. BPF Programs: Added / Removed / Replaced (grouping by truncated 15-char name)
        if base.completeness.bpf_programs_complete && current.completeness.bpf_programs_complete {
            let mut base_by_name: BTreeMap<&str, Vec<&BpfProgramRecord>> = BTreeMap::new();
            for p in base.bpf_programs.values().filter(|p| !p.name.is_empty()) {
                base_by_name.entry(p.name.as_str()).or_default().push(p);
            }
            let mut cur_by_name: BTreeMap<&str, Vec<&BpfProgramRecord>> = BTreeMap::new();
            for p in current.bpf_programs.values().filter(|p| !p.name.is_empty()) {
                cur_by_name.entry(p.name.as_str()).or_default().push(p);
            }
            let mut replaced_ids = BTreeSet::new();

            for (name, cur_list) in &cur_by_name {
                if let Some(base_list) = base_by_name.get(name) {
                    let unmatched_base: Vec<&BpfProgramRecord> = base_list
                        .iter()
                        .copied()
                        .filter(|bp| !current.bpf_programs.contains_key(&bp.id))
                        .collect();
                    let unmatched_cur: Vec<&BpfProgramRecord> = cur_list
                        .iter()
                        .copied()
                        .filter(|cp| !base.bpf_programs.contains_key(&cp.id))
                        .collect();
                    for (base_p, cur_p) in unmatched_base.into_iter().zip(unmatched_cur) {
                        if base_p.id != cur_p.id || base_p.tag_hex != cur_p.tag_hex {
                            replaced_ids.insert(cur_p.id);
                            replaced_ids.insert(base_p.id);
                            drifts.push(KernelDriftEvent {
                                domain: "bpf_program",
                                change: DriftChange::Replaced,
                                object_key: (*name).to_string(),
                                mitre_technique: "T1014",
                                severity: Severity::Critical,
                                summary: format!(
                                    "BPF program '{}' was replaced (id {} tag {} -> id {} tag {})",
                                    name, base_p.id, base_p.tag_hex, cur_p.id, cur_p.tag_hex
                                ),
                            });
                        }
                    }
                }
            }

            for (id, cur_p) in &current.bpf_programs {
                if !base.bpf_programs.contains_key(id) && !replaced_ids.contains(id) {
                    let sev = if cur_p.prog_type == Some(BPF_PROG_TYPE_LSM) {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    drifts.push(KernelDriftEvent {
                        domain: "bpf_program",
                        change: DriftChange::Added,
                        object_key: format!("prog:{}:{}", id, cur_p.name),
                        mitre_technique: "T1014",
                        severity: sev,
                        summary: format!(
                            "unexpected BPF program loaded: id={} name='{}' tag={}",
                            id, cur_p.name, cur_p.tag_hex
                        ),
                    });
                }
            }

            for (id, base_p) in &base.bpf_programs {
                if !current.bpf_programs.contains_key(id) && !replaced_ids.contains(id) {
                    let sev = if base_p.name.starts_with("warden_") {
                        Severity::Critical
                    } else {
                        Severity::Medium
                    };
                    drifts.push(KernelDriftEvent {
                        domain: "bpf_program",
                        change: DriftChange::Removed,
                        object_key: format!("prog:{}:{}", id, base_p.name),
                        mitre_technique: "T1562.001",
                        severity: sev,
                        summary: format!(
                            "baseline BPF program vanished: id={} name='{}'",
                            id, base_p.name
                        ),
                    });
                }
            }
        }

        // 3. BPF Maps: Added / Removed / Replaced (shape or id swap on named map)
        if base.completeness.bpf_maps_complete && current.completeness.bpf_maps_complete {
            let base_maps_by_name: BTreeMap<&str, &BpfMapRecord> = base
                .bpf_maps
                .values()
                .filter(|m| !m.name.is_empty())
                .map(|m| (m.name.as_str(), m))
                .collect();
            let cur_maps_by_name: BTreeMap<&str, &BpfMapRecord> = current
                .bpf_maps
                .values()
                .filter(|m| !m.name.is_empty())
                .map(|m| (m.name.as_str(), m))
                .collect();
            let mut replaced_map_ids = BTreeSet::new();

            for (name, cur_m) in &cur_maps_by_name {
                if let Some(base_m) = base_maps_by_name.get(name) {
                    if base_m != cur_m {
                        replaced_map_ids.insert(cur_m.id);
                        replaced_map_ids.insert(base_m.id);
                        drifts.push(KernelDriftEvent {
                            domain: "bpf_map",
                            change: DriftChange::Replaced,
                            object_key: (*name).to_string(),
                            mitre_technique: "T1014",
                            severity: Severity::Critical,
                            summary: format!(
                                "BPF map '{}' was replaced or altered (id {} -> id {})",
                                name, base_m.id, cur_m.id
                            ),
                        });
                    }
                }
            }
            for (id, cur_m) in &current.bpf_maps {
                if !base.bpf_maps.contains_key(id) && !replaced_map_ids.contains(id) {
                    drifts.push(KernelDriftEvent {
                        domain: "bpf_map",
                        change: DriftChange::Added,
                        object_key: format!("map:{}:{}", id, cur_m.name),
                        mitre_technique: "T1014",
                        severity: Severity::Medium,
                        summary: format!(
                            "new BPF map created since baseline: id={} name='{}' max_entries={}",
                            id, cur_m.name, cur_m.max_entries
                        ),
                    });
                }
            }
            for (id, base_m) in &base.bpf_maps {
                if !current.bpf_maps.contains_key(id) && !replaced_map_ids.contains(id) {
                    drifts.push(KernelDriftEvent {
                        domain: "bpf_map",
                        change: DriftChange::Removed,
                        object_key: format!("map:{}:{}", id, base_m.name),
                        mitre_technique: "T1562.001",
                        severity: Severity::High,
                        summary: format!(
                            "baseline BPF map removed: id={} name='{}'",
                            id, base_m.name
                        ),
                    });
                }
            }
        }

        // 4. BPF Links: Unexpected Attach / Detach / Retarget
        if base.completeness.bpf_links_complete && current.completeness.bpf_links_complete {
            for (id, cur_l) in &current.bpf_links {
                match base.bpf_links.get(id) {
                    None => drifts.push(KernelDriftEvent {
                        domain: "bpf_link",
                        change: DriftChange::Attached,
                        object_key: format!("link:{}:prog:{}", id, cur_l.prog_id),
                        mitre_technique: "T1014",
                        severity: Severity::High,
                        summary: format!(
                            "unexpected BPF link attached: link_id={} prog_id={}",
                            id, cur_l.prog_id
                        ),
                    }),
                    Some(base_l) if base_l.prog_id != cur_l.prog_id => {
                        drifts.push(KernelDriftEvent {
                            domain: "bpf_link",
                            change: DriftChange::Replaced,
                            object_key: format!("link:{}", id),
                            mitre_technique: "T1014",
                            severity: Severity::Critical,
                            summary: format!(
                                "BPF link {} was retargeted from prog_id {} to prog_id {}",
                                id, base_l.prog_id, cur_l.prog_id
                            ),
                        });
                    }
                    _ => {}
                }
            }
            for (id, base_l) in &base.bpf_links {
                if !current.bpf_links.contains_key(id) {
                    drifts.push(KernelDriftEvent {
                        domain: "bpf_link",
                        change: DriftChange::Detached,
                        object_key: format!("link:{}:prog:{}", id, base_l.prog_id),
                        mitre_technique: "T1562.001",
                        severity: Severity::Critical,
                        summary: format!(
                            "baseline BPF link unexpectedly detached: link_id={} prog_id={}",
                            id, base_l.prog_id
                        ),
                    });
                }
            }
        }

        // 5. LSM Hooks & Kernel Taint State Changes
        if base.completeness.lsm_complete && current.completeness.lsm_complete {
            if base.lsm_stack != current.lsm_stack {
                drifts.push(KernelDriftEvent {
                    domain: "lsm_hooks",
                    change: DriftChange::Changed,
                    object_key: "sys_kernel_security_lsm".to_string(),
                    mitre_technique: "T1562.001",
                    severity: Severity::Critical,
                    summary: format!(
                        "active LSM hook stack changed ({} -> {})",
                        base.lsm_stack.join(","),
                        current.lsm_stack.join(",")
                    ),
                });
            }
            if base.completeness.bpf_programs_complete
                && current.completeness.bpf_programs_complete
                && base.lsm_bpf_prog_ids != current.lsm_bpf_prog_ids
            {
                drifts.push(KernelDriftEvent {
                    domain: "lsm_hooks",
                    change: DriftChange::Changed,
                    object_key: "bpf_lsm_program_set".to_string(),
                    mitre_technique: "T1014",
                    severity: Severity::Critical,
                    summary: format!(
                        "attached BPF-LSM hook program set changed ({:?} -> {:?})",
                        base.lsm_bpf_prog_ids, current.lsm_bpf_prog_ids
                    ),
                });
            }
        }
        if let (Some(bt), Some(ct)) = (base.kernel_tainted, current.kernel_tainted) {
            if (ct & !bt) != 0 {
                drifts.push(KernelDriftEvent {
                    domain: "kernel_taint",
                    change: DriftChange::Changed,
                    object_key: format!("taint:{ct}"),
                    mitre_technique: "T1014",
                    severity: Severity::High,
                    summary: format!(
                        "kernel taint bitmask gained new flags since baseline (0x{bt:x} -> 0x{ct:x})"
                    ),
                });
            }
        }

        // Deduplicate already-reported drift keys across periodic ticks (bounded).
        drifts.retain(|d| {
            let dedup = format!("{}|{}|{}", d.domain, d.change.as_str(), d.object_key);
            if self.reported_keys.contains(&dedup) {
                return false;
            }
            if self.reported_keys.len() >= 4096 {
                let _ = self.reported_keys.pop_first();
            }
            self.reported_keys.insert(dedup)
        });

        KernelIntegrityReport {
            drifts,
            completeness: current.completeness.clone(),
        }
    }

    /// Poll live kernel state and compare against baseline in one call.
    pub fn poll_live(&mut self) -> KernelIntegrityReport {
        let snap = collect_live_kernel_snapshot();
        self.compare(&snap)
    }
}

/// Convert a [`KernelDriftEvent`] into a flat-ABI Warden [`Finding`] ready for
/// journal logging and Sentinel delivery.
pub fn drift_to_finding(drift: &KernelDriftEvent, ts_ns: u64) -> Finding {
    let event_type = match drift.domain {
        "kernel_module" => FindingType::ModuleLoad,
        "bpf_program" | "bpf_map" | "bpf_link" => FindingType::BpfLoad,
        _ => FindingType::SelfTamper,
    };
    Finding {
        source_ts_ns: ts_ns,
        event_type,
        severity: drift.severity,
        summary: format!(
            "kernel integrity drift [{} / {}]: {}",
            drift.domain,
            drift.change.as_str(),
            drift.summary
        ),
        detail: serde_json::json!({
            "reason": "kernel_integrity_drift",
            "domain": drift.domain,
            "change": drift.change.as_str(),
            "object_key": drift.object_key,
            "mitre_techniques": drift.mitre_technique,
        }),
        process: ProcessInfo {
            pid: 0,
            ppid: 0,
            uid: 0,
            comm: "kernel-integrity".to_string(),
            exe: None,
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
    }
}

/// Parse `/proc/modules` text into structured [`KernelModuleRecord`] entries.
pub fn parse_proc_modules(content: &str) -> BTreeMap<String, KernelModuleRecord> {
    let mut out = BTreeMap::new();
    for line in content.lines().take(MAX_SCAN_ITEMS) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let name = parts[0].to_string();
        let size_bytes = parts[1].parse::<u64>().unwrap_or(0);
        let refcount = parts[2].parse::<u64>().unwrap_or(0);
        let state = parts[4].to_string();
        let taint_markers = parts
            .iter()
            .skip(5)
            .find(|tok| tok.starts_with('(') && tok.ends_with(')'))
            .copied()
            .unwrap_or("")
            .to_string();
        out.insert(
            name.clone(),
            KernelModuleRecord {
                name,
                size_bytes,
                refcount,
                state,
                taint_markers,
            },
        );
    }
    out
}

/// Parse `/sys/kernel/security/lsm` comma-separated active LSM stack.
pub fn parse_lsm_stack(content: &str) -> Vec<String> {
    content
        .trim()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Collect a bounded live snapshot of kernel modules, BPF programs/maps/links,
/// active LSM hooks, and kernel taint bitmask.
pub fn collect_live_kernel_snapshot() -> KernelStateSnapshot {
    let mut snap = KernelStateSnapshot::default();

    // 1. /proc/modules
    if let Ok(text) = std::fs::read_to_string("/proc/modules") {
        snap.modules = parse_proc_modules(&text);
        snap.completeness.modules_complete = text.lines().count() <= MAX_SCAN_ITEMS;
    }

    // 2. /sys/kernel/security/lsm & /proc/sys/kernel/tainted
    if let Ok(text) = std::fs::read_to_string("/sys/kernel/security/lsm") {
        snap.lsm_stack = parse_lsm_stack(&text);
        snap.completeness.lsm_complete = true;
    }
    if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/tainted") {
        snap.kernel_tainted = text.trim().parse::<u64>().ok();
    }

    // 3. BPF programs
    let mut prog_ok = true;
    for (idx, item) in aya::programs::loaded_programs().enumerate() {
        if idx >= MAX_SCAN_ITEMS {
            prog_ok = false;
            break;
        }
        match item {
            Ok(info) => {
                let id = info.id();
                let prog_type = info.program_type().ok().map(|t| t as u32);
                if prog_type == Some(BPF_PROG_TYPE_LSM) {
                    snap.lsm_bpf_prog_ids.insert(id);
                }
                let tag_hex = format!("{:016x}", info.tag());
                snap.bpf_programs.insert(
                    id,
                    BpfProgramRecord {
                        id,
                        name: info.name_as_str().unwrap_or("").to_string(),
                        tag_hex,
                        prog_type,
                    },
                );
            }
            Err(_) => {
                prog_ok = false;
                break;
            }
        }
    }
    snap.completeness.bpf_programs_complete = prog_ok;

    // 4. BPF maps (metadata only)
    let mut map_ok = true;
    for (idx, item) in loaded_maps().enumerate() {
        if idx >= MAX_SCAN_ITEMS {
            map_ok = false;
            break;
        }
        match item {
            Ok(info) => {
                let id = info.id();
                snap.bpf_maps.insert(
                    id,
                    BpfMapRecord {
                        id,
                        name: info.name_as_str().unwrap_or("").to_string(),
                        map_type: info.map_type().ok().map(|m| m as u32),
                        key_size: info.key_size(),
                        value_size: info.value_size(),
                        max_entries: info.max_entries(),
                        flags: info.map_flags(),
                    },
                );
            }
            Err(_) => {
                map_ok = false;
                break;
            }
        }
    }
    snap.completeness.bpf_maps_complete = map_ok;

    // 5. BPF links
    let mut link_ok = true;
    for (idx, item) in aya::programs::loaded_links().enumerate() {
        if idx >= MAX_SCAN_ITEMS {
            link_ok = false;
            break;
        }
        match item {
            Ok(info) => {
                snap.bpf_links.insert(
                    info.id,
                    BpfLinkRecord {
                        id: info.id,
                        prog_id: info.prog_id,
                    },
                );
            }
            Err(_) => {
                link_ok = false;
                break;
            }
        }
    }
    snap.completeness.bpf_links_complete = link_ok;

    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_flags() -> SnapshotCompleteness {
        SnapshotCompleteness {
            modules_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: true,
        }
    }

    fn sample_baseline() -> KernelStateSnapshot {
        let mut s = KernelStateSnapshot {
            completeness: complete_flags(),
            lsm_stack: parse_lsm_stack("lockdown,capability,yama,apparmor,bpf"),
            kernel_tainted: Some(0),
            ..Default::default()
        };
        s.modules = parse_proc_modules(
            "ext4 1048576 2 - Live 0x0000000000000000\nwireguard 114688 0 - Live 0x0000000000000000\n",
        );
        s.bpf_programs.insert(
            10,
            BpfProgramRecord {
                id: 10,
                name: "warden_on_exec".to_string(),
                tag_hex: "aaaaaaaaaaaaaaaa".to_string(),
                prog_type: Some(5),
            },
        );
        s.bpf_programs.insert(
            11,
            BpfProgramRecord {
                id: 11,
                name: "warden_guard_file_open".to_string(),
                tag_hex: "bbbbbbbbbbbbbbbb".to_string(),
                prog_type: Some(BPF_PROG_TYPE_LSM),
            },
        );
        s.lsm_bpf_prog_ids.insert(11);
        s.bpf_maps.insert(
            20,
            BpfMapRecord {
                id: 20,
                name: "egress_policy".to_string(),
                map_type: Some(1),
                key_size: 28,
                value_size: 8,
                max_entries: 1024,
                flags: 0,
            },
        );
        s.bpf_links.insert(
            30,
            BpfLinkRecord {
                id: 30,
                prog_id: 11,
            },
        );
        s
    }

    #[test]
    fn detects_added_removed_replaced_kernel_objects_and_lsm_drift() {
        let base = sample_baseline();
        let mut mon = KernelIntegrityMonitor::new();
        mon.set_baseline(base.clone());

        // Identical snapshot -> zero drift
        assert!(mon.compare(&base).is_clean());

        // Mutated snapshot simulating rootkit activity:
        // 1) new tainted LKM, 2) BPF program replaced by tag/id, 3) link detached,
        // 4) new unexpected link attached, 5) LSM stack lost 'bpf', 6) kernel tainted
        let mut cur = base.clone();
        cur.modules.insert(
            "diamorphine".to_string(),
            KernelModuleRecord {
                name: "diamorphine".to_string(),
                size_bytes: 16384,
                refcount: 0,
                state: "Live".to_string(),
                taint_markers: "(OE)".to_string(),
            },
        );
        cur.bpf_programs.remove(&10);
        cur.bpf_programs.insert(
            99,
            BpfProgramRecord {
                id: 99,
                name: "warden_on_exec".to_string(),
                tag_hex: "deadbeefcafebabe".to_string(),
                prog_type: Some(5),
            },
        );
        cur.bpf_links.remove(&30);
        cur.bpf_links.insert(
            77,
            BpfLinkRecord {
                id: 77,
                prog_id: 99,
            },
        );
        cur.lsm_stack = parse_lsm_stack("lockdown,capability,yama,apparmor");
        cur.kernel_tainted = Some(0x1000);

        let report = mon.compare(&cur);
        assert!(report.drifts.iter().any(|d| d.domain == "kernel_module"
            && d.change == DriftChange::Added
            && d.severity == Severity::Critical));
        assert!(report
            .drifts
            .iter()
            .any(|d| d.domain == "bpf_program" && d.change == DriftChange::Replaced));
        assert!(report
            .drifts
            .iter()
            .any(|d| d.domain == "bpf_link" && d.change == DriftChange::Detached));
        assert!(report
            .drifts
            .iter()
            .any(|d| d.domain == "bpf_link" && d.change == DriftChange::Attached));
        assert!(report
            .drifts
            .iter()
            .any(|d| d.domain == "lsm_hooks" && d.change == DriftChange::Changed));
        assert!(report
            .drifts
            .iter()
            .any(|d| d.domain == "kernel_taint" && d.change == DriftChange::Changed));

        // Converting a drift event produces a valid flat Finding
        let f = drift_to_finding(&report.drifts[0], 1_000);
        assert!(f.detail.get("object_key").is_some());
    }

    #[test]
    fn incomplete_walk_never_raises_false_removed_alarms() {
        let base = sample_baseline();
        let mut mon = KernelIntegrityMonitor::new();
        mon.set_baseline(base);

        // Empty snapshot marked incomplete (e.g., unreadable /proc or EPERM on bpf())
        let empty_incomplete = KernelStateSnapshot::default();
        assert!(mon.compare(&empty_incomplete).is_clean());
    }

    #[test]
    fn end_to_end_drift_to_finding_carries_flat_metadata_and_mitre() {
        let drift = KernelDriftEvent {
            domain: "lsm_hooks",
            change: DriftChange::Changed,
            object_key: "sys_kernel_security_lsm".to_string(),
            mitre_technique: "T1562.001",
            severity: Severity::Critical,
            summary: "active LSM hook stack changed".to_string(),
        };
        let f = drift_to_finding(&drift, 123_456);
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.detail["mitre_techniques"], serde_json::json!("T1562.001"));
        assert_eq!(f.detail["domain"], serde_json::json!("lsm_hooks"));
    }
}

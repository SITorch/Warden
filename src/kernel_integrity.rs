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
    pub sysfs_modules_complete: bool,
    pub bpf_programs_complete: bool,
    pub bpf_maps_complete: bool,
    pub bpf_links_complete: bool,
    pub lsm_complete: bool,
    pub ftrace_complete: bool,
    pub kernel_tainted_complete: bool,
    pub hardening_sysctls_complete: bool,
}

impl SnapshotCompleteness {
    /// W8-M10: Returns true only when every kernel inventory walk completed
    /// without truncation or read failure.
    pub fn all_complete(&self) -> bool {
        self.modules_complete
            && self.sysfs_modules_complete
            && self.bpf_programs_complete
            && self.bpf_maps_complete
            && self.bpf_links_complete
            && self.lsm_complete
            && self.ftrace_complete
            && self.kernel_tainted_complete
            && self.hardening_sysctls_complete
    }

    pub fn incomplete_domains(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.modules_complete {
            out.push("modules");
        }
        if !self.sysfs_modules_complete {
            out.push("sysfs_modules");
        }
        if !self.bpf_programs_complete {
            out.push("bpf_programs");
        }
        if !self.bpf_maps_complete {
            out.push("bpf_maps");
        }
        if !self.bpf_links_complete {
            out.push("bpf_links");
        }
        if !self.lsm_complete {
            out.push("lsm");
        }
        if !self.ftrace_complete {
            out.push("ftrace");
        }
        if !self.kernel_tainted_complete {
            out.push("kernel_tainted");
        }
        if !self.hardening_sysctls_complete {
            out.push("hardening_sysctls");
        }
        out
    }
}

/// Chained cryptographic attestation digest over a point-in-time kernel
/// integrity snapshot so off-box verifiers can detect silent Ring-0 history
/// tampering or rollback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KernelAttestationDigest {
    pub seq: u64,
    pub prev_digest_hex: String,
    pub digest_hex: String,
    pub tainted_mask: Option<u64>,
    pub lockdown_mode: Option<String>,
    pub hidden_lkm_count: usize,
    pub ftrace_sensitive_count: usize,
}

/// Point-in-time inventory of the host's kernel extensibility surface.
#[derive(Debug, Clone, Default, Serialize)]
pub struct KernelStateSnapshot {
    pub modules: BTreeMap<String, KernelModuleRecord>,
    /// Loadable modules visible in `/sys/module/<name>` (those with a `refcnt`
    /// file, excluding built-ins) for cross-view DKOM hidden-LKM detection.
    pub sysfs_loadable_modules: BTreeSet<String>,
    pub bpf_programs: BTreeMap<u32, BpfProgramRecord>,
    pub bpf_maps: BTreeMap<u32, BpfMapRecord>,
    pub bpf_links: BTreeMap<u32, BpfLinkRecord>,
    pub lsm_stack: Vec<String>,
    pub lsm_bpf_prog_ids: BTreeSet<u32>,
    pub kernel_tainted: Option<u64>,
    /// Active kernel lockdown mode parsed from `/sys/kernel/security/lockdown`
    /// (e.g. `"none"`, `"integrity"`, `"confidentiality"`).
    pub lockdown_mode: Option<String>,
    /// Key hardening sysctls (`modules_disabled`, `kexec_load_disabled`,
    /// `unprivileged_bpf_disabled`, `ftrace_enabled`).
    pub hardening_sysctls: BTreeMap<String, String>,
    /// Sensitive kernel symbols currently carrying live ftrace trampolines
    /// from `/sys/kernel/tracing/enabled_functions` (detects ftrace rootkits).
    pub ftrace_sensitive_hooks: BTreeSet<String>,
    /// All symbols currently listed in `/sys/kernel/tracing/enabled_functions`
    /// for baseline diffing of non-allowlisted ftrace hooks.
    pub ftrace_enabled_functions: BTreeSet<String>,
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
    pub attestation: KernelAttestationDigest,
}

impl KernelIntegrityReport {
    #[allow(dead_code)]
    pub fn is_clean(&self) -> bool {
        self.drifts.is_empty() && self.completeness.all_complete()
    }
}

/// Stateful Kernel Integrity Monitor comparing periodic live snapshots against
/// a verified startup baseline.
#[derive(Debug, Default)]
pub struct KernelIntegrityMonitor {
    baseline: Option<KernelStateSnapshot>,
    reported_keys: BTreeSet<String>,
    attestation_seq: u64,
    prev_attestation_hex: String,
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
    /// Returns `true` if all kernel baseline domains were captured completely.
    pub fn capture_live_baseline(&mut self) -> bool {
        let snap = collect_live_kernel_snapshot();
        let complete = snap.completeness.all_complete();
        if !complete {
            log::warn!(
                "kernel_integrity: startup baseline incomplete ({:?}); missing domains will be backfilled on subsequent polls",
                snap.completeness
            );
        }
        self.set_baseline(snap);
        complete
    }

    /// R28-T1-02: Whether the stored baseline has complete coverage across all domains.
    pub fn baseline_complete(&self) -> bool {
        self.baseline
            .as_ref()
            .is_some_and(|b| b.completeness.all_complete())
    }

    /// Compare `current` against the stored baseline and return all newly
    /// detected Added / Removed / Replaced / Attach / Detach / LSM drifts.
    pub fn compare(&mut self, current: &KernelStateSnapshot) -> KernelIntegrityReport {
        // R28-T1-02: Backfill any kernel domain that was incomplete at startup as
        // soon as a complete poll succeeds, so an initial transient failure never
        // permanently disables drift detection for the lifetime of the daemon.
        if let Some(base) = &mut self.baseline {
            if !base.completeness.modules_complete && current.completeness.modules_complete {
                base.modules = current.modules.clone();
                base.completeness.modules_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup modules baseline");
            }
            if !base.completeness.ftrace_complete && current.completeness.ftrace_complete {
                base.ftrace_enabled_functions = current.ftrace_enabled_functions.clone();
                base.ftrace_sensitive_hooks = current.ftrace_sensitive_hooks.clone();
                base.completeness.ftrace_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup ftrace baseline");
            }
            if !base.completeness.bpf_programs_complete
                && current.completeness.bpf_programs_complete
            {
                base.bpf_programs = current.bpf_programs.clone();
                base.lsm_bpf_prog_ids = current.lsm_bpf_prog_ids.clone();
                base.completeness.bpf_programs_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup bpf_programs baseline");
            }
            if !base.completeness.bpf_maps_complete && current.completeness.bpf_maps_complete {
                base.bpf_maps = current.bpf_maps.clone();
                base.completeness.bpf_maps_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup bpf_maps baseline");
            }
            if !base.completeness.bpf_links_complete && current.completeness.bpf_links_complete {
                base.bpf_links = current.bpf_links.clone();
                base.completeness.bpf_links_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup bpf_links baseline");
            }
            if !base.completeness.lsm_complete && current.completeness.lsm_complete {
                base.lsm_stack = current.lsm_stack.clone();
                base.completeness.lsm_complete = true;
                log::info!("kernel_integrity: backfilled incomplete startup lsm baseline");
            }
            if base.kernel_tainted.is_none() && current.kernel_tainted.is_some() {
                base.kernel_tainted = current.kernel_tainted;
            }
            // R37-T2-08: Backfill sysfs_loadable_modules, lockdown_mode, and hardening_sysctls.
            if base.sysfs_loadable_modules.is_empty() && !current.sysfs_loadable_modules.is_empty()
            {
                base.sysfs_loadable_modules = current.sysfs_loadable_modules.clone();
            }
            if base.lockdown_mode.is_none() && current.lockdown_mode.is_some() {
                base.lockdown_mode = current.lockdown_mode.clone();
            }
            for (k, v) in &current.hardening_sysctls {
                base.hardening_sysctls
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }
        let Some(base) = &self.baseline else {
            return KernelIntegrityReport {
                drifts: Vec::new(),
                completeness: current.completeness.clone(),
                attestation: KernelAttestationDigest::default(),
            };
        };

        let mut drifts = Vec::new();

        // 1. Kernel Modules: Added / Removed / Replaced (RASA-070: Added/Replaced
        // still run on partial snapshots; only Removed requires full completeness).
        if base.completeness.modules_complete
            && (current.completeness.modules_complete || !current.modules.is_empty())
        {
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
            if current.completeness.modules_complete {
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
        }

        // 2. BPF Programs: Added / Removed / Replaced (grouping by truncated 15-char name)
        if base.completeness.bpf_programs_complete
            && (current.completeness.bpf_programs_complete || !current.bpf_programs.is_empty())
        {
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

            if current.completeness.bpf_programs_complete {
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
        }
        // 3. BPF Maps: Added / Removed / Replaced (RASA-070: Added/Replaced run
        // on partial snapshots; only Removed requires full completeness).
        if base.completeness.bpf_maps_complete
            && (current.completeness.bpf_maps_complete || !current.bpf_maps.is_empty())
        {
            // WRD-12: Group by map name into vectors so two distinct maps sharing
            // a 15-byte truncated kernel name never overwrite each other in a map.
            let mut base_maps_by_name: BTreeMap<&str, Vec<&BpfMapRecord>> = BTreeMap::new();
            for m in base.bpf_maps.values().filter(|m| !m.name.is_empty()) {
                base_maps_by_name
                    .entry(m.name.as_str())
                    .or_default()
                    .push(m);
            }
            let mut cur_maps_by_name: BTreeMap<&str, Vec<&BpfMapRecord>> = BTreeMap::new();
            for m in current.bpf_maps.values().filter(|m| !m.name.is_empty()) {
                cur_maps_by_name.entry(m.name.as_str()).or_default().push(m);
            }
            let mut replaced_map_ids = BTreeSet::new();

            for (name, cur_list) in &cur_maps_by_name {
                if let Some(base_list) = base_maps_by_name.get(name) {
                    if base_list.len() == 1 && cur_list.len() == 1 {
                        let base_m = base_list[0];
                        let cur_m = cur_list[0];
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
                    } else {
                        // R20-T1-09: Even when multiple maps share a 15-byte kernel name,
                        // detect Replaced maps by pairing removed base IDs with added cur IDs
                        // (or same-ID metadata mutation) instead of silently downgrading to Added/Removed.
                        let cur_by_id: BTreeMap<u32, &BpfMapRecord> =
                            cur_list.iter().map(|m| (m.id, *m)).collect();
                        let base_by_id: BTreeMap<u32, &BpfMapRecord> =
                            base_list.iter().map(|m| (m.id, *m)).collect();
                        let mut missing_base: Vec<&BpfMapRecord> = Vec::new();
                        let mut added_cur: Vec<&BpfMapRecord> = Vec::new();
                        for b in base_list {
                            match cur_by_id.get(&b.id) {
                                Some(c) if *c != *b => {
                                    replaced_map_ids.insert(b.id);
                                    drifts.push(KernelDriftEvent {
                                        domain: "bpf_map",
                                        change: DriftChange::Replaced,
                                        object_key: format!("{}:{}", name, b.id),
                                        mitre_technique: "T1014",
                                        severity: Severity::Critical,
                                        summary: format!(
                                            "BPF map '{}' (id {}) metadata was altered in place",
                                            name, b.id
                                        ),
                                    });
                                }
                                None => missing_base.push(b),
                                _ => {}
                            }
                        }
                        for c in cur_list {
                            if !base_by_id.contains_key(&c.id) {
                                added_cur.push(c);
                            }
                        }
                        for (b, c) in missing_base.iter().zip(added_cur.iter()) {
                            replaced_map_ids.insert(b.id);
                            replaced_map_ids.insert(c.id);
                            drifts.push(KernelDriftEvent {
                                domain: "bpf_map",
                                change: DriftChange::Replaced,
                                object_key: (*name).to_string(),
                                mitre_technique: "T1014",
                                severity: Severity::Critical,
                                summary: format!(
                                    "BPF map '{}' was replaced (id {} -> id {})",
                                    name, b.id, c.id
                                ),
                            });
                        }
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
            if current.completeness.bpf_maps_complete {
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
        }

        // 4. BPF Links: Unexpected Attach / Detach / Retarget (RASA-070:
        // Attached/Replaced run on partial snapshots; only Detached requires completeness).
        if base.completeness.bpf_links_complete
            && (current.completeness.bpf_links_complete || !current.bpf_links.is_empty())
        {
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
            if current.completeness.bpf_links_complete {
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
        }

        // 5. LSM Hooks & Kernel Taint State Changes
        if base.completeness.lsm_complete
            && current.completeness.lsm_complete
            && base.lsm_stack != current.lsm_stack
        {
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
        // R28-T1-03: Evaluate BPF-LSM program set drift independently of
        // `/sys/kernel/security/lsm` readability (`lsm_complete`).
        if base.completeness.bpf_programs_complete {
            if current.completeness.bpf_programs_complete {
                if base.lsm_bpf_prog_ids != current.lsm_bpf_prog_ids {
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
            } else {
                for &id in &current.lsm_bpf_prog_ids {
                    if !base.lsm_bpf_prog_ids.contains(&id) {
                        drifts.push(KernelDriftEvent {
                            domain: "lsm_hooks",
                            change: DriftChange::Attached,
                            object_key: format!("bpf_lsm_prog:{id}"),
                            mitre_technique: "T1014",
                            severity: Severity::Critical,
                            summary: format!(
                                "unexpected BPF-LSM hook program attached (id={id}) during partial scan"
                            ),
                        });
                    }
                }
            }
        }
        match (base.kernel_tainted, current.kernel_tainted) {
            (Some(bt), Some(ct)) => {
                let gained = ct & !bt;
                if gained != 0 {
                    let names = decode_taint_bits(gained);
                    let high_risk = (gained
                        & (TAINT_FORCED_MODULE
                            | TAINT_OOT_MODULE
                            | TAINT_UNSIGNED_MODULE
                            | TAINT_LIVEPATCH))
                        != 0;
                    drifts.push(KernelDriftEvent {
                        domain: "kernel_taint",
                        change: DriftChange::Changed,
                        object_key: format!("taint:{ct}"),
                        mitre_technique: "T1014",
                        severity: if high_risk { Severity::Critical } else { Severity::High },
                        summary: format!(
                            "kernel taint bitmask gained new flags since baseline (0x{bt:x} -> 0x{ct:x}; gained=[{}])",
                            names.join(",")
                        ),
                    });
                }
            }
            (Some(bt), None) => {
                drifts.push(KernelDriftEvent {
                    domain: "kernel_taint",
                    change: DriftChange::Changed,
                    object_key: format!("taint:0x{bt:x}->unreadable"),
                    mitre_technique: "T1562.001",
                    severity: Severity::High,
                    summary: format!(
                        "kernel taint bitmask became unreadable at runtime (was 0x{bt:x})"
                    ),
                });
            }
            _ => {}
        }

        // 7. Cross-view DKOM hidden LKM detection: `/sys/module/<name>/refcnt` vs `/proc/modules`.
        let mut hidden_lkm_count = 0usize;
        if current.completeness.modules_complete
            && (current.completeness.sysfs_modules_complete
                || !current.sysfs_loadable_modules.is_empty())
        {
            for mod_name in &current.sysfs_loadable_modules {
                if !current.modules.contains_key(mod_name) {
                    hidden_lkm_count += 1;
                    drifts.push(KernelDriftEvent {
                        domain: "hidden_lkm_dkom",
                        change: DriftChange::Added,
                        object_key: format!("dkom_lkm:{mod_name}"),
                        mitre_technique: "T1014",
                        severity: Severity::Critical,
                        summary: format!(
                            "potential DKOM hidden kernel module `{mod_name}`: present in /sys/module with refcnt but absent from /proc/modules"
                        ),
                    });
                }
            }
        }

        // 8. Live ftrace syscall/security-hook hijacking detection (catches non-BPF ftrace rootkits).
        if base.completeness.ftrace_complete
            && (current.completeness.ftrace_complete || !current.ftrace_sensitive_hooks.is_empty())
        {
            for sym in &current.ftrace_sensitive_hooks {
                if !base.ftrace_sensitive_hooks.contains(sym) {
                    drifts.push(KernelDriftEvent {
                        domain: "ftrace_hook",
                        change: DriftChange::Attached,
                        object_key: format!("ftrace:{sym}"),
                        mitre_technique: "T1014",
                        severity: Severity::Critical,
                        summary: format!(
                            "new live ftrace trampoline attached to sensitive kernel symbol `{sym}` (possible ftrace rootkit)"
                        ),
                    });
                }
            }
            for sym in &current.ftrace_enabled_functions {
                if !base.ftrace_enabled_functions.contains(sym)
                    && !current.ftrace_sensitive_hooks.contains(sym)
                {
                    drifts.push(KernelDriftEvent {
                        domain: "ftrace_hook",
                        change: DriftChange::Attached,
                        object_key: format!("ftrace_fn:{sym}"),
                        mitre_technique: "T1014",
                        severity: Severity::High,
                        summary: format!(
                            "new non-allowlisted live ftrace hook attached to kernel symbol `{sym}`"
                        ),
                    });
                }
            }
        }

        // 9. Kernel lockdown & security sysctl weakening detection (RC7-273).
        let lockdown_rank = |mode: Option<&str>| -> Option<u8> {
            match mode {
                Some("confidentiality") => Some(2),
                Some("integrity") => Some(1),
                Some("none") => Some(0),
                _ => None,
            }
        };
        match (
            &base.lockdown_mode,
            &current.lockdown_mode,
            lockdown_rank(base.lockdown_mode.as_deref()),
            lockdown_rank(current.lockdown_mode.as_deref()),
        ) {
            (Some(base_ld), Some(cur_ld), Some(br), Some(cr)) if cr < br => {
                drifts.push(KernelDriftEvent {
                    domain: "kernel_lockdown",
                    change: DriftChange::Changed,
                    object_key: format!("lockdown:{base_ld}->{cur_ld}"),
                    mitre_technique: "T1562.001",
                    severity: Severity::Critical,
                    summary: format!(
                        "kernel lockdown mode weakened at runtime ({base_ld} -> {cur_ld})"
                    ),
                });
            }
            (Some(base_ld), None, _, _) => {
                drifts.push(KernelDriftEvent {
                    domain: "kernel_lockdown",
                    change: DriftChange::Changed,
                    object_key: format!("lockdown:{base_ld}->unreadable"),
                    mitre_technique: "T1562.001",
                    severity: Severity::High,
                    summary: format!(
                        "kernel lockdown mode became unreadable at runtime (was {base_ld})"
                    ),
                });
            }
            _ => {}
        }
        for (k, base_v) in &base.hardening_sysctls {
            match current.hardening_sysctls.get(k) {
                Some(cur_v) if cur_v != base_v => {
                    drifts.push(KernelDriftEvent {
                        domain: "kernel_sysctl",
                        change: DriftChange::Changed,
                        object_key: format!("sysctl:{k}:{base_v}->{cur_v}"),
                        mitre_technique: "T1562.001",
                        severity: Severity::High,
                        summary: format!(
                            "kernel hardening sysctl `{k}` changed at runtime ({base_v} -> {cur_v})"
                        ),
                    });
                }
                None => {
                    drifts.push(KernelDriftEvent {
                        domain: "kernel_sysctl",
                        change: DriftChange::Changed,
                        object_key: format!("sysctl:{k}:{base_v}->unreadable"),
                        mitre_technique: "T1562.001",
                        severity: Severity::High,
                        summary: format!(
                            "kernel hardening sysctl `{k}` became unreadable at runtime (was {base_v})"
                        ),
                    });
                }
                _ => {}
            }
        }

        // WRD-12 / WARDEN-V6-16: Emit a High `integrity_coverage_gap` drift event
        // whenever BPF enumeration hits the MAX_SCAN_ITEMS truncation ceiling
        // (distinct from an empty EPERM/unreadable walk).
        let bpf_truncated = (!current.completeness.bpf_programs_complete
            && current.bpf_programs.len() >= MAX_SCAN_ITEMS)
            || (!current.completeness.bpf_maps_complete
                && current.bpf_maps.len() >= MAX_SCAN_ITEMS)
            || (!current.completeness.bpf_links_complete
                && current.bpf_links.len() >= MAX_SCAN_ITEMS);
        if bpf_truncated {
            drifts.push(KernelDriftEvent {
                domain: "integrity_coverage_gap",
                change: DriftChange::Changed,
                severity: Severity::High,
                object_key: "bpf_inventory_cap".to_string(),
                mitre_technique: "T1562.001",
                summary: format!(
                    "BPF inventory scan truncated at MAX_SCAN_ITEMS ({MAX_SCAN_ITEMS}): progs={} maps={} links={}",
                    current.bpf_programs.len(),
                    current.bpf_maps.len(),
                    current.bpf_links.len()
                ),
            });
        }
        // W8-M10 & W8-L06: Always emit a deduplicated `integrity_coverage_gap`
        // drift event and warning whenever non-BPF or any kernel snapshot walk
        // (including modules_complete, sysfs_modules_complete, ftrace_complete)
        // is incomplete — even if BPF truncation also occurred.
        let non_bpf_incomplete = !current.completeness.modules_complete
            || !current.completeness.sysfs_modules_complete
            || !current.completeness.ftrace_complete
            || !current.completeness.lsm_complete;
        if (!bpf_truncated && !current.completeness.all_complete()) || non_bpf_incomplete {
            let missing = current.completeness.incomplete_domains();
            log::warn!(
                "kernel_integrity: incomplete snapshot coverage gap in: {}",
                missing.join(", ")
            );
            drifts.push(KernelDriftEvent {
                domain: "integrity_coverage_gap",
                change: DriftChange::Changed,
                severity: Severity::Medium,
                object_key: format!("incomplete:{}", missing.join(",")),
                mitre_technique: "T1562.001",
                summary: format!(
                    "kernel integrity scan incomplete (coverage gap in: {}) — removal drift checks partially skipped",
                    missing.join(", ")
                ),
            });
        }

        // Deduplicate already-reported drift keys across periodic ticks (bounded).
        // WRD-12: Include a short hash of `d.summary` so a subsequent state change
        // on the same object_key (e.g., a second BPF-LSM hook mutation) is never suppressed.
        drifts.retain(|d| {
            let sig = crate::hmac::hex(&crate::hmac::sha256(d.summary.as_bytes()));
            let dedup = format!(
                "{}|{}|{}|{}",
                d.domain,
                d.change.as_str(),
                d.object_key,
                &sig[..12]
            );
            if self.reported_keys.contains(&dedup) {
                return false;
            }
            if self.reported_keys.len() >= 4096 {
                let _ = self.reported_keys.pop_first();
            }
            self.reported_keys.insert(dedup)
        });

        let attestation = self.advance_attestation(current, hidden_lkm_count);

        KernelIntegrityReport {
            drifts,
            completeness: current.completeness.clone(),
            attestation,
        }
    }

    /// Poll live kernel state and compare against baseline in one call.
    pub fn poll_live(&mut self) -> KernelIntegrityReport {
        let snap = collect_live_kernel_snapshot();
        self.compare(&snap)
    }

    /// Compute and chain a deterministic SHA-256 attestation digest over the
    /// live kernel integrity snapshot for off-box tamper-evidence.
    fn advance_attestation(
        &mut self,
        snap: &KernelStateSnapshot,
        hidden_lkm_count: usize,
    ) -> KernelAttestationDigest {
        self.attestation_seq = self.attestation_seq.saturating_add(1);
        let prev = if self.prev_attestation_hex.is_empty() {
            "0000000000000000000000000000000000000000000000000000000000000000".to_string()
        } else {
            self.prev_attestation_hex.clone()
        };
        let mut payload = String::with_capacity(512);
        payload.push_str(&format!(
            "seq={}|prev={}|taint={:?}|lockdown={:?}|hidden={}|complete={},{},{},{},{},{},{}|counts={},{},{},{}|",
            self.attestation_seq,
            prev,
            snap.kernel_tainted,
            snap.lockdown_mode,
            hidden_lkm_count,
            snap.completeness.modules_complete,
            snap.completeness.sysfs_modules_complete,
            snap.completeness.bpf_programs_complete,
            snap.completeness.bpf_maps_complete,
            snap.completeness.bpf_links_complete,
            snap.completeness.ftrace_complete,
            snap.completeness.lsm_complete,
            snap.modules.len(),
            snap.bpf_programs.len(),
            snap.bpf_maps.len(),
            snap.bpf_links.len(),
        ));
        for (name, m) in &snap.modules {
            payload.push_str(&format!("m:{}:{}:{};", name, m.size_bytes, m.taint_markers));
        }
        for name in &snap.sysfs_loadable_modules {
            payload.push_str("sm:");
            payload.push_str(name);
            payload.push(';');
        }
        for (id, p) in &snap.bpf_programs {
            payload.push_str(&format!(
                "p:{id}:{}:{}:{};",
                p.prog_type.map_or(-1, |v| v as i64),
                p.name,
                p.tag_hex
            ));
        }
        for (id, bm) in &snap.bpf_maps {
            payload.push_str(&format!(
                "bm:{id}:{}:{};",
                bm.map_type.map_or(-1, |v| v as i64),
                bm.name
            ));
        }
        for (id, bl) in &snap.bpf_links {
            payload.push_str(&format!("bl:{id}:{};", bl.prog_id));
        }
        for lsm in &snap.lsm_stack {
            payload.push_str("lsm:");
            payload.push_str(lsm);
            payload.push(';');
        }
        for id in &snap.lsm_bpf_prog_ids {
            payload.push_str(&format!("lpid:{id};"));
        }
        for (k, v) in &snap.hardening_sysctls {
            payload.push_str(&format!("sys:{k}={v};"));
        }
        for sym in &snap.ftrace_sensitive_hooks {
            payload.push_str("f:");
            payload.push_str(sym);
            payload.push(';');
        }
        let digest = crate::hmac::sha256(payload.as_bytes());
        let mut digest_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut digest_hex, "{b:02x}");
        }
        self.prev_attestation_hex = digest_hex.clone();
        KernelAttestationDigest {
            seq: self.attestation_seq,
            prev_digest_hex: prev,
            digest_hex,
            tainted_mask: snap.kernel_tainted,
            lockdown_mode: snap.lockdown_mode.clone(),
            hidden_lkm_count,
            ftrace_sensitive_count: snap.ftrace_sensitive_hooks.len(),
        }
    }
}

pub const TAINT_FORCED_MODULE: u64 = 1 << 1;
pub const TAINT_CRAP: u64 = 1 << 10;
pub const TAINT_OOT_MODULE: u64 = 1 << 12;
pub const TAINT_UNSIGNED_MODULE: u64 = 1 << 13;
pub const TAINT_LIVEPATCH: u64 = 1 << 15;

/// Decode Linux kernel taint bitmask into human-readable flag names.
pub fn decode_taint_bits(mask: u64) -> Vec<&'static str> {
    let table: [(u64, &'static str); 7] = [
        (1 << 0, "TAINT_PROPRIETARY_MODULE"),
        (TAINT_FORCED_MODULE, "TAINT_FORCED_MODULE"),
        (1 << 2, "TAINT_CPU_OUT_OF_SPEC"),
        (TAINT_CRAP, "TAINT_CRAP"),
        (TAINT_OOT_MODULE, "TAINT_OOT_MODULE"),
        (TAINT_UNSIGNED_MODULE, "TAINT_UNSIGNED_MODULE"),
        (TAINT_LIVEPATCH, "TAINT_LIVEPATCH"),
    ];
    let mut out = Vec::new();
    for (bit, name) in table {
        if (mask & bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() && mask != 0 {
        out.push("TAINT_OTHER");
    }
    out
}

/// Parse active lockdown mode from `/sys/kernel/security/lockdown`, e.g.
/// `"[none] integrity confidentiality"` -> `Some("none")`.
///
/// Exactly one bracketed token must be present. Malformed multi-bracket input
/// such as `"[integrity] [none]"` is rejected rather than silently picking the
/// first bracketed token.
pub fn parse_lockdown_mode(content: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for tok in content.split_whitespace() {
        let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        if inner.is_empty()
            || !inner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return None;
        }
        if found.is_some() {
            return None;
        }
        found = Some(inner.to_string());
    }
    found
}

/// Sensitive kernel symbols commonly targeted by ftrace-based LKM rootkits.
const SENSITIVE_FTRACE_PATTERNS: &[&str] = &[
    "getdents",
    "filldir",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "udp4_seq_show",
    "udp6_seq_show",
    "commit_creds",
    "security_file_open",
    "security_bprm_check",
    "sys_kill",
    "bpf_prog_load",
    "load_module",
    "execve",
    "openat",
    "ptrace",
    "sys_bpf",
    "cap_capable",
    "prepare_creds",
    "override_creds",
    "security_task_",
    "security_inode_",
    "security_socket_",
    "security_bpf",
    "vfs_read",
    "vfs_write",
    "init_module",
    "finit_module",
];

/// Extract sensitive hooked symbols from `/sys/kernel/tracing/enabled_functions`.
pub fn parse_ftrace_sensitive_hooks(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in content.lines().take(MAX_SCAN_ITEMS * 4) {
        let Some(sym) = line.split_whitespace().next() else {
            continue;
        };
        if SENSITIVE_FTRACE_PATTERNS
            .iter()
            .any(|pat| sym.contains(pat))
        {
            out.insert(sym.to_string());
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

/// Extract all symbols listed in `/sys/kernel/tracing/enabled_functions`
/// (bounded) for baseline diffing of non-allowlisted ftrace hooks.
pub fn parse_ftrace_enabled_functions(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in content.lines().take(MAX_SCAN_ITEMS * 4) {
        let Some(sym) = line.split_whitespace().next() else {
            continue;
        };
        out.insert(sym.to_string());
        if out.len() >= MAX_SCAN_ITEMS {
            break;
        }
    }
    out
}

/// Convert a [`KernelDriftEvent`] into a flat-ABI Warden [`Finding`] ready for
/// journal logging and WardenCloud delivery.
pub fn drift_to_finding(drift: &KernelDriftEvent, ts_ns: u64) -> Finding {
    let event_type = match drift.domain {
        "kernel_module" => FindingType::ModuleLoad,
        "bpf_program" | "bpf_map" | "bpf_link" => FindingType::BpfLoad,
        "integrity_coverage_gap" => FindingType::SelfDegraded,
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

    // Magic-verified, O_NOFOLLOW reads for kernel pseudo-files so a root
    // bind-mount over `/sys/kernel/security/lockdown` or a hardening sysctl
    // cannot spoof the baseline and suppress tamper drift events.
    const SECURITYFS_MAGIC: i64 = 0x7363_6673;
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    const SYSFS_MAGIC: i64 = 0x6265_6572;
    const TRACEFS_MAGIC: i64 = 0x7472_6163;
    const DEBUGFS_MAGIC: i64 = 0x6462_6720;
    const MAX_MODULES_BYTES: usize = 4 * 1024 * 1024;

    // 1. /proc/modules
    if let Some(text) = crate::os_hardening::read_verified_kernel_text(
        std::path::Path::new("/proc/modules"),
        MAX_MODULES_BYTES,
        PROC_SUPER_MAGIC,
    ) {
        snap.modules = parse_proc_modules(&text);
        snap.completeness.modules_complete = text.lines().count() <= MAX_SCAN_ITEMS;
    }

    // 2. /sys/kernel/security/lsm & /proc/sys/kernel/tainted
    if let Some(text) = crate::os_hardening::read_verified_kernel_text(
        std::path::Path::new("/sys/kernel/security/lsm"),
        64 * 1024,
        SECURITYFS_MAGIC,
    ) {
        snap.lsm_stack = parse_lsm_stack(&text);
        snap.completeness.lsm_complete = true;
    }
    if let Some(text) = crate::os_hardening::read_verified_kernel_text(
        std::path::Path::new("/proc/sys/kernel/tainted"),
        64,
        PROC_SUPER_MAGIC,
    ) {
        snap.kernel_tainted = text.trim().parse::<u64>().ok();
        snap.completeness.kernel_tainted_complete = snap.kernel_tainted.is_some();
    }

    // 2b. /sys/module/<name>/refcnt cross-view for DKOM hidden-LKM detection.
    // Verify /sys/module is a real sysfs directory before traversing it so a
    // bind-mounted substitute cannot hide modules from this cross-view.
    if crate::os_hardening::dir_is_verified_fs(std::path::Path::new("/sys/module"), SYSFS_MAGIC) {
        if let Ok(entries) = std::fs::read_dir("/sys/module") {
            // R28-T1-06: Separate total /sys/module directory walk cap (including built-ins)
            // from loadable-module set size, and verify `refcnt` with O_NOFOLLOW + SYSFS_MAGIC.
            const MAX_SYSFS_MODULE_WALK: usize = 8192;
            let mut ok = true;
            let mut walked = 0usize;
            for entry in entries {
                walked += 1;
                if walked > MAX_SYSFS_MODULE_WALK
                    || snap.sysfs_loadable_modules.len() >= MAX_SCAN_ITEMS
                {
                    ok = false;
                    break;
                }
                if let Ok(ent) = entry {
                    let Ok(ft) = ent.file_type() else {
                        continue;
                    };
                    if !ft.is_dir() {
                        continue;
                    }
                    let refcnt_path = ent.path().join("refcnt");
                    if crate::os_hardening::read_verified_kernel_text(&refcnt_path, 64, SYSFS_MAGIC)
                        .is_some()
                    {
                        if let Some(name) = ent.file_name().to_str() {
                            snap.sysfs_loadable_modules.insert(name.to_string());
                        }
                    }
                }
            }
            snap.completeness.sysfs_modules_complete = ok;
        }
    }

    // 2c. Kernel lockdown mode & hardening sysctls (verified no-follow reads).
    if let Some(text) = crate::os_hardening::read_verified_kernel_text(
        std::path::Path::new("/sys/kernel/security/lockdown"),
        256,
        SECURITYFS_MAGIC,
    ) {
        snap.lockdown_mode = parse_lockdown_mode(&text);
    }
    let hardening_sysctl_paths = [
        ("modules_disabled", "/proc/sys/kernel/modules_disabled"),
        (
            "kexec_load_disabled",
            "/proc/sys/kernel/kexec_load_disabled",
        ),
        (
            "unprivileged_bpf_disabled",
            "/proc/sys/kernel/unprivileged_bpf_disabled",
        ),
        ("ftrace_enabled", "/proc/sys/kernel/ftrace_enabled"),
    ];
    let mut sysctls_all_read = true;
    for (name, path) in hardening_sysctl_paths {
        if let Some(text) = crate::os_hardening::read_verified_kernel_text(
            std::path::Path::new(path),
            64,
            PROC_SUPER_MAGIC,
        ) {
            snap.hardening_sysctls
                .insert(name.to_string(), text.trim().to_string());
        } else {
            sysctls_all_read = false;
        }
    }
    snap.completeness.hardening_sysctls_complete = sysctls_all_read;

    // 2d. /sys/kernel/tracing/enabled_functions (bounded no-follow read with
    // fstatfs verification against tracefs/debugfs, so a bind-mounted regular
    // file cannot hide ftrace hooks from tamper drift).
    if let Some(bytes) = crate::os_hardening::read_verified_kernel_prefix_any(
        std::path::Path::new("/sys/kernel/tracing/enabled_functions"),
        512 * 1024,
        &[TRACEFS_MAGIC, DEBUGFS_MAGIC],
    ) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            snap.ftrace_sensitive_hooks = parse_ftrace_sensitive_hooks(text);
            snap.ftrace_enabled_functions = parse_ftrace_enabled_functions(text);
            // WARDEN-V6-16 + R20-T1-10: Mark ftrace_complete = false if the 512 KiB
            // read cap, line cap, sensitive-hook cap (256), or enabled-function cap truncated results.
            snap.completeness.ftrace_complete = bytes.len() < 512 * 1024
                && text.lines().count() <= MAX_SCAN_ITEMS * 4
                && snap.ftrace_sensitive_hooks.len() < 256
                && snap.ftrace_enabled_functions.len() < MAX_SCAN_ITEMS;
        }
    }

    // R28-T1-01: Helper to distinguish transient ENOENT (short-lived BPF object
    // exited between GET_NEXT_ID and GET_INFO_BY_FD) from fatal EPERM/EACCES.
    fn is_transient_enoent<E: std::error::Error + 'static>(err: &E) -> bool {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
        while let Some(e) = cur {
            if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                if io_err.kind() == std::io::ErrorKind::NotFound
                    || io_err.raw_os_error() == Some(libc::ENOENT)
                {
                    return true;
                }
            }
            cur = e.source();
        }
        // Fallback string match for wrapped aya syscall errors without io::Error source.
        let msg = err.to_string();
        msg.contains("No such file or directory") || msg.contains("os error 2")
    }
    const MAX_TRANSIENT_SKIPS: usize = 64;

    // 3. BPF programs
    let mut prog_ok = true;
    let mut prog_enoent_skips = 0usize;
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
            Err(e) if is_transient_enoent(&e) && prog_enoent_skips < MAX_TRANSIENT_SKIPS => {
                prog_enoent_skips += 1;
                continue;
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
    let mut map_enoent_skips = 0usize;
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
            Err(e) if is_transient_enoent(&e) && map_enoent_skips < MAX_TRANSIENT_SKIPS => {
                map_enoent_skips += 1;
                continue;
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
    let mut link_enoent_skips = 0usize;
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
            Err(e) if is_transient_enoent(&e) && link_enoent_skips < MAX_TRANSIENT_SKIPS => {
                link_enoent_skips += 1;
                continue;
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
            sysfs_modules_complete: true,
            bpf_programs_complete: true,
            bpf_maps_complete: true,
            bpf_links_complete: true,
            lsm_complete: true,
            ftrace_complete: true,
            kernel_tainted_complete: true,
            hardening_sysctls_complete: true,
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
        // W8-M10: Must NOT raise false Removed/Detached alarms, AND must NOT report is_clean() == true.
        let empty_incomplete = KernelStateSnapshot::default();
        let rep = mon.compare(&empty_incomplete);
        assert!(
            !rep.is_clean(),
            "W8-M10: incomplete snapshot must never report is_clean()"
        );
        assert!(
            !rep.drifts
                .iter()
                .any(|d| matches!(d.change, DriftChange::Removed | DriftChange::Detached)),
            "incomplete walk must not raise false Removed/Detached alarms"
        );
        assert!(
            rep.drifts
                .iter()
                .any(|d| d.domain == "integrity_coverage_gap"),
            "W8-M10: incomplete walk must emit integrity_coverage_gap status"
        );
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

    #[test]
    fn detects_dkom_hidden_lkm_ftrace_hijack_lockdown_weakening_and_chains_attestation() {
        let mut base = KernelStateSnapshot::default();
        base.completeness.modules_complete = true;
        base.completeness.sysfs_modules_complete = true;
        base.completeness.ftrace_complete = true;
        base.kernel_tainted = Some(0);
        base.lockdown_mode = Some("integrity".to_string());
        base.hardening_sysctls
            .insert("unprivileged_bpf_disabled".into(), "2".into());

        let mut mon = KernelIntegrityMonitor::new();
        mon.set_baseline(base.clone());

        let mut cur = base.clone();
        // 1. DKOM hidden LKM: visible in /sys/module/diamorphine/refcnt but unlinked from /proc/modules
        cur.sysfs_loadable_modules.insert("diamorphine".to_string());
        // 2. Sticky taint gained TAINT_UNSIGNED_MODULE | TAINT_OOT_MODULE
        cur.kernel_tainted = Some(TAINT_UNSIGNED_MODULE | TAINT_OOT_MODULE);
        // 3. Ftrace rootkit hooked __x64_sys_getdents64
        cur.ftrace_sensitive_hooks = parse_ftrace_sensitive_hooks(
            "__x64_sys_getdents64 (1) R I D
normal_kernel_func (1)
",
        );
        // 4. Lockdown weakened & sysctl changed
        cur.lockdown_mode = parse_lockdown_mode("[none] integrity confidentiality");
        cur.hardening_sysctls
            .insert("unprivileged_bpf_disabled".into(), "0".into());

        let rep1 = mon.compare(&cur);
        assert!(rep1
            .drifts
            .iter()
            .any(|d| d.domain == "hidden_lkm_dkom" && d.severity == Severity::Critical));
        assert!(rep1
            .drifts
            .iter()
            .any(|d| d.domain == "ftrace_hook" && d.object_key == "ftrace:__x64_sys_getdents64"));
        assert!(rep1
            .drifts
            .iter()
            .any(|d| d.domain == "kernel_lockdown" && d.severity == Severity::Critical));
        assert!(rep1.drifts.iter().any(|d| d.domain == "kernel_sysctl"));
        assert!(rep1
            .drifts
            .iter()
            .any(|d| d.domain == "kernel_taint" && d.severity == Severity::Critical));
        assert_eq!(rep1.attestation.seq, 1);
        assert_eq!(rep1.attestation.hidden_lkm_count, 1);
        assert_eq!(rep1.attestation.ftrace_sensitive_count, 1);
        assert_eq!(rep1.attestation.digest_hex.len(), 64);

        let rep2 = mon.compare(&cur);
        assert_eq!(rep2.attestation.seq, 2);
        assert_eq!(
            rep2.attestation.prev_digest_hex,
            rep1.attestation.digest_hex
        );
        assert_ne!(rep2.attestation.digest_hex, rep1.attestation.digest_hex);
    }

    #[test]
    fn wave7_taint_sysctl_vanish_and_expanded_ftrace_hooks() {
        let mut base = sample_baseline();
        base.kernel_tainted = Some(0);
        base.hardening_sysctls
            .insert("modules_disabled".to_string(), "1".to_string());
        base.ftrace_enabled_functions = parse_ftrace_enabled_functions("existing_fn (1)\n");
        let mut mon = KernelIntegrityMonitor::new();
        mon.set_baseline(base);

        let mut cur = sample_baseline();
        cur.kernel_tainted = None;
        cur.completeness.kernel_tainted_complete = false;
        cur.hardening_sysctls.clear();
        cur.completeness.hardening_sysctls_complete = false;
        let ftrace_text = "__x64_sys_execve (1)\nprepare_creds (1)\nfinit_module (1)\nmy_custom_hook (1)\nexisting_fn (1)\n";
        cur.ftrace_sensitive_hooks = parse_ftrace_sensitive_hooks(ftrace_text);
        cur.ftrace_enabled_functions = parse_ftrace_enabled_functions(ftrace_text);

        let rep = mon.compare(&cur);
        assert!(
            rep.drifts.iter().any(|d| d.domain == "kernel_taint"
                && d.severity == Severity::High
                && d.mitre_technique == "T1562.001"),
            "kernel_tainted Some->None must emit High SelfTamper T1562.001"
        );
        assert!(
            rep.drifts.iter().any(|d| d.domain == "kernel_sysctl"
                && d.severity == Severity::High
                && d.mitre_technique == "T1562.001"),
            "hardening_sysctls Some->None must emit High SelfTamper T1562.001"
        );
        assert!(cur.ftrace_sensitive_hooks.contains("__x64_sys_execve"));
        assert!(cur.ftrace_sensitive_hooks.contains("prepare_creds"));
        assert!(cur.ftrace_sensitive_hooks.contains("finit_module"));
        assert!(
            rep.drifts
                .iter()
                .any(|d| d.domain == "ftrace_hook" && d.object_key == "ftrace_fn:my_custom_hook"),
            "new non-allowlisted ftrace function must trigger drift"
        );
        assert!(
            !rep.drifts
                .iter()
                .any(|d| d.object_key == "ftrace_fn:existing_fn"),
            "baseline ftrace function must not re-alert"
        );
        assert!(!cur.completeness.all_complete());
        let inc = cur.completeness.incomplete_domains();
        assert!(inc.contains(&"kernel_tainted"));
        assert!(inc.contains(&"hardening_sysctls"));
    }
}

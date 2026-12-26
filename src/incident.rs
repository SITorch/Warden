//! incident.rs — Unified Attack Story & Incident Correlator (CrowdStrike /
//! SentinelOne-style alert-to-incident grouping across multi-hop process lineage).
//!
//! Instead of flooding SOC analysts with 30 isolated alerts from one intrusion,
//! `IncidentCorrelator` links related findings across an actor and its multi-hop
//! ancestry into a single bounded `IncidentRecord` (`INC-000001`), tracks MITRE
//! coverage, peak severity, and generates a tailored SOC remediation playbook.

use std::collections::HashMap;

use serde::Serialize;

use crate::detect::{Finding, FindingType, Severity};

/// Upper bound on simultaneously tracked incidents (V6-18).
pub const MAX_ACTIVE_INCIDENTS: usize = 512;
const INCIDENT_IDLE_TTL_NS: u64 = 600_000_000_000; // 10 minutes
const MAX_TIMELINE_EVENTS: usize = 32;

/// One correlated event in an incident's attack story timeline.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntry {
    pub ts_ns: u64,
    pub pid: u32,
    pub comm: String,
    pub event_type: &'static str,
    pub severity: &'static str,
    pub reason: String,
}

/// Unified multi-alert incident story maintained in memory.
#[derive(Debug, Clone, Serialize)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub root_pid: u32,
    pub root_comm: String,
    pub peak_severity: Severity,
    pub finding_count: usize,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub mitre_techniques: Vec<String>,
    pub timeline: Vec<TimelineEntry>,
    pub recommended_playbook: Vec<&'static str>,
}

/// Compact flat-ABI summary returned for embedding into `Finding.detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentLink {
    pub incident_id: String,
    pub finding_count: usize,
    pub playbook_code: &'static str,
}

/// Bounded alert-to-incident correlator keyed by process lineage root.
#[derive(Debug, Default)]
pub struct IncidentCorrelator {
    next_id: u64,
    incidents: HashMap<String, IncidentRecord>,
    /// Maps any participating `(pid, starttime)` -> `incident_id` for PID-reuse-safe lineage join.
    pid_to_incident: HashMap<(u32, Option<u64>), String>,
    /// Secondary index `pid -> latest (pid, starttime)` key for ancestor lookups that only carry PID.
    latest_pid_key: HashMap<u32, (u32, Option<u64>)>,
}

impl IncidentCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn get_incident(&self, id: &str) -> Option<&IncidentRecord> {
        self.incidents.get(id)
    }

    /// Snapshot of the bounded-index sizes `(incidents, pid_to_incident,
    /// latest_pid_key)`. Exposed for the V6-18 regression test, which asserts the
    /// secondary PID indexes stay capped under sustained PID churn.
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn index_sizes(&self) -> (usize, usize, usize) {
        (
            self.incidents.len(),
            self.pid_to_incident.len(),
            self.latest_pid_key.len(),
        )
    }

    /// Correlate a newly emitted `Finding` (and its multi-hop `ancestor_pids`)
    /// into an existing or newly created `IncidentRecord`.
    pub fn correlate(&mut self, finding: &Finding, ancestor_pids: &[u32]) -> IncidentLink {
        let ts_ns = finding.source_ts_ns;
        let reason = finding
            .detail
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let mitre = finding
            .detail
            .get("mitre_techniques")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Look up existing active incident via current (pid, starttime) or any multi-hop ancestor.
        let proc_key = (finding.process.pid, finding.process.starttime);
        let mut existing_id: Option<String> = self
            .pid_to_incident
            .get(&proc_key)
            .or_else(|| {
                if finding.process.starttime.is_none() {
                    self.latest_pid_key
                        .get(&finding.process.pid)
                        .and_then(|k| self.pid_to_incident.get(k))
                } else {
                    None
                }
            })
            .cloned();
        if existing_id.is_none() {
            for &anc in ancestor_pids {
                if let Some(anc_key) = self.latest_pid_key.get(&anc) {
                    // R31-T2-04: Never join incidents solely on an unanchored `(anc, None)`
                    // ancestor key (prevents cross-incident corruption on PID reuse).
                    if anc_key.1.is_none() {
                        continue;
                    }
                    if let (Some(anc_st), Some(child_st)) = (anc_key.1, finding.process.starttime) {
                        if anc_st > child_st {
                            continue;
                        }
                    }
                    if let Some(id) = self.pid_to_incident.get(anc_key) {
                        existing_id = Some(id.clone());
                        break;
                    }
                }
            }
        }

        // Verify the found incident hasn't expired past the 10-minute idle window.
        if let Some(ref id) = existing_id {
            if let Some(inc) = self.incidents.get(id) {
                if ts_ns > 0
                    && inc.last_seen_ns > 0
                    && ts_ns.saturating_sub(inc.last_seen_ns) > INCIDENT_IDLE_TTL_NS
                {
                    existing_id = None;
                }
            } else {
                existing_id = None;
            }
        }

        let inc_id = match existing_id {
            Some(id) => id,
            None => {
                if self.incidents.len() >= MAX_ACTIVE_INCIDENTS {
                    self.evict_oldest(ts_ns);
                }
                self.next_id = self.next_id.saturating_add(1);
                let id = format!("INC-{:06}", self.next_id);
                let root_pid = ancestor_pids.last().copied().unwrap_or(finding.process.pid);
                self.incidents.insert(
                    id.clone(),
                    IncidentRecord {
                        incident_id: id.clone(),
                        root_pid,
                        root_comm: finding.process.comm.clone(),
                        peak_severity: finding.severity,
                        finding_count: 0,
                        first_seen_ns: ts_ns,
                        last_seen_ns: ts_ns,
                        mitre_techniques: Vec::new(),
                        timeline: Vec::new(),
                        recommended_playbook: Vec::new(),
                    },
                );
                id
            }
        };

        // Link current `(pid, starttime)` and ancestors to this incident ID.
        if finding.process.pid > 1 {
            self.pid_to_incident.insert(proc_key, inc_id.clone());
            // R38-T2-03: Never let an unanchored `(pid, None)` overwrite an anchored `(pid, Some(st))`.
            let keep_anchored = proc_key.1.is_none()
                && self
                    .latest_pid_key
                    .get(&finding.process.pid)
                    .is_some_and(|k| k.1.is_some());
            if !keep_anchored {
                self.latest_pid_key.insert(finding.process.pid, proc_key);
            }
        }
        for &anc in ancestor_pids {
            if anc > 1 {
                let Some((p, Some(anc_st))) = self.latest_pid_key.get(&anc).copied() else {
                    // R31-T2-04: Do not bind unanchored `(anc, None)` supervisor/ancestor keys.
                    continue;
                };
                if let Some(child_st) = finding.process.starttime {
                    if anc_st > child_st {
                        // Recycled PID in cache is strictly newer than child; do not
                        // alias this incident onto an unrelated successor process.
                        continue;
                    }
                }
                let anc_key = (p, Some(anc_st));
                // R31-T2-04: Never overwrite an ancestor binding already pointing to another live incident.
                let already_live = self.pid_to_incident.get(&anc_key).is_some_and(|existing| {
                    self.incidents.get(existing).is_some_and(|inc| {
                        ts_ns == 0
                            || inc.last_seen_ns == 0
                            || ts_ns.saturating_sub(inc.last_seen_ns) <= INCIDENT_IDLE_TTL_NS
                    })
                });
                if !already_live {
                    self.pid_to_incident.insert(anc_key, inc_id.clone());
                }
            }
        }

        let playbook_code = select_playbook_code(finding.event_type, &reason);
        let finding_count = if let Some(inc) = self.incidents.get_mut(&inc_id) {
            inc.finding_count = inc.finding_count.saturating_add(1);
            inc.last_seen_ns = inc.last_seen_ns.max(ts_ns);
            let promotes_severity = finding.severity > inc.peak_severity;
            if promotes_severity {
                inc.peak_severity = finding.severity;
            }
            // R21-T2-01: Bound `mitre_techniques` per incident to prevent unbounded growth.
            const MAX_MITRE_TECHNIQUES: usize = 64;
            for tech in mitre.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if inc.mitre_techniques.len() >= MAX_MITRE_TECHNIQUES {
                    break;
                }
                if !inc.mitre_techniques.iter().any(|t| t == tech) {
                    inc.mitre_techniques.push(tech.to_string());
                }
            }
            if inc.timeline.len() < MAX_TIMELINE_EVENTS {
                inc.timeline.push(TimelineEntry {
                    ts_ns,
                    pid: finding.process.pid,
                    comm: finding.process.comm.clone(),
                    event_type: finding.event_type.as_str(),
                    severity: finding.severity.as_str(),
                    reason,
                });
            }
            if promotes_severity || inc.recommended_playbook.is_empty() {
                inc.recommended_playbook = playbook_steps(playbook_code);
            }
            inc.finding_count
        } else {
            1
        };

        // WARDEN-V6-18: Enforce secondary PID index caps unconditionally on every
        // correlate() call so high PID churn within < MAX_ACTIVE_INCIDENTS cannot
        // grow `pid_to_incident` or `latest_pid_key` without bound.
        self.prune_pid_maps();

        IncidentLink {
            incident_id: inc_id,
            finding_count,
            playbook_code,
        }
    }

    fn prune_pid_maps(&mut self) {
        let live = &self.incidents;
        self.pid_to_incident.retain(|_, id| live.contains_key(id));
        let max_pid_entries = MAX_ACTIVE_INCIDENTS * 4;
        if self.pid_to_incident.len() > max_pid_entries {
            let excess = self.pid_to_incident.len() - max_pid_entries;
            // Prune entries belonging to the oldest/stalest incidents first (falling
            // back deterministically to `(pid, starttime)`) instead of evicting low
            // long-lived PIDs blindly.
            // R31-T2-05: Preserve High/Critical live incident PID links ahead of
            // lower-severity or stale links when pruning pid_to_incident.
            let mut keys: Vec<(Severity, u64, (u32, Option<u64>))> = self
                .pid_to_incident
                .iter()
                .map(|(k, id)| match self.incidents.get(id) {
                    Some(inc) => (inc.peak_severity, inc.last_seen_ns, *k),
                    None => (Severity::Info, 0, *k),
                })
                .collect();
            keys.sort_unstable();
            for (_, _, k) in keys.into_iter().take(excess) {
                self.pid_to_incident.remove(&k);
            }
        }
        let pid_map = &self.pid_to_incident;
        self.latest_pid_key
            .retain(|_, key| pid_map.contains_key(key));
    }

    fn evict_oldest(&mut self, now_ns: u64) {
        // R31-T2-05: Never unconditionally purge zero-timestamp telemetry/self-degraded
        // incidents (`last_seen_ns == 0`); let severity-weighted eviction handle capacity.
        if now_ns > 0 {
            self.incidents.retain(|_, inc| {
                inc.last_seen_ns == 0
                    || now_ns.saturating_sub(inc.last_seen_ns) <= INCIDENT_IDLE_TTL_NS
            });
        }
        if self.incidents.len() >= MAX_ACTIVE_INCIDENTS {
            // RASA-081: Evict lowest peak_severity first, breaking ties by oldest last_seen_ns.
            if let Some(oldest) = self
                .incidents
                .iter()
                .min_by_key(|(_, inc)| (inc.peak_severity, inc.last_seen_ns))
                .map(|(k, _)| k.clone())
            {
                self.incidents.remove(&oldest);
            }
        }
        self.prune_pid_maps();
    }
}

fn select_playbook_code(kind: FindingType, reason: &str) -> &'static str {
    if reason.contains("ransom")
        || reason.contains("recovery")
        || reason.contains("shadow_copy")
        || reason.contains("backup_destroy")
        || reason.contains("boot_config")
        || reason.contains("mass_encryption")
        || reason.contains("wipe_or_shred")
    {
        "PB-RANSOMWARE-CONTAIN"
    } else if matches!(kind, FindingType::C2Beaconing)
        || reason.contains("c2")
        || reason.contains("beacon")
    {
        "PB-C2-QUARANTINE"
    } else if matches!(kind, FindingType::BpfLoad | FindingType::ModuleLoad)
        || reason.contains("rootkit")
        || reason.contains("kernel_threat")
    {
        "PB-KERNEL-ROOTKIT-ISOLATE"
    } else if matches!(kind, FindingType::MountEscape) || reason.contains("container") {
        "PB-CONTAINER-EVICT"
    } else if reason.contains("webshell") || reason.contains("web_proxy") {
        "PB-WEB-SHELL-ERADICATE"
    } else if reason.contains("ai_agent")
        || reason.contains("k8s_")
        || reason.contains("imds")
        || reason.contains("cloud_")
        || reason.contains("mcp_")
        || reason.contains("llm_")
    {
        "PB-CLOUD-CRED-ROTATE"
    } else {
        "PB-STANDARD-TRIAGE"
    }
}

fn playbook_steps(code: &'static str) -> Vec<&'static str> {
    match code {
        "PB-RANSOMWARE-CONTAIN" => vec![
            "1. Isolate host/cgroup immediately and snapshot volatile memory.",
            "2. Terminate offending process tree via pidfd-anchored responder.",
            "3. Verify offline/immutable backups before initiating recovery.",
        ],
        "PB-C2-QUARANTINE" => vec![
            "1. Arm TTL egress quarantine for destination IP in egress_policy.",
            "2. Capture process lineage, open sockets, and /proc/<pid>/exe hash.",
            "3. Hunt convergent_actors across fleet via SIEM/OCSF query.",
        ],
        "PB-KERNEL-ROOTKIT-ISOLATE" => vec![
            "1. Treat host kernel trust as compromised; drain workloads.",
            "2. Export tamper-evident audit_chain off-box immediately.",
            "3. Re-image host from verified golden image; do not trust in-place cleanup.",
        ],
        "PB-CONTAINER-EVICT" => vec![
            "1. Cordon Kubernetes node and evict/quarantine offending k8s_pod_uid.",
            "2. Rotate mounted ServiceAccount tokens and node credentials.",
        ],
        "PB-WEB-SHELL-ERADICATE" => vec![
            "1. Quarantine dropped web-shell file and inspect reverse-proxy configs.",
            "2. Trace upstream HTTP request logs matching finding timestamp.",
        ],
        "PB-CLOUD-CRED-ROTATE" => vec![
            "1. Immediately revoke exposed IAM/K8s/SSH credentials.",
            "2. Restrict AI agent / MCP server filesystem & egress sandbox.",
        ],
        _ => vec![
            "1. Review process_lineage, mitre_techniques, and audit_chain.",
            "2. Escalate to containment if multi-tactic kill_chain is present.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::ProcessInfo;

    fn mk_f(pid: u32, ppid: u32, kind: FindingType, reason: &str, ts_ns: u64) -> Finding {
        Finding {
            event_type: kind,
            severity: Severity::High,
            summary: "test".to_string(),
            source_ts_ns: ts_ns,
            process: ProcessInfo {
                pid,
                ppid,
                uid: 33,
                comm: "worker".to_string(),
                exe: Some("/usr/bin/worker".to_string()),
                cmdline: None,
                cgroup: None,
                starttime: Some(10),
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({"reason": reason, "mitre_techniques": "T1059"}),
        }
    }

    #[test]
    fn groups_multi_hop_findings_into_one_incident_story_with_playbook() {
        let mut corr = IncidentCorrelator::new();
        let f1 = mk_f(
            2000,
            1000,
            FindingType::ProcessCreation,
            "shell_in_app_cgroup",
            1_000_000_000,
        );
        let l1 = corr.correlate(&f1, &[1000]);
        assert_eq!(l1.incident_id, "INC-000001");
        assert_eq!(l1.finding_count, 1);

        // Descendant process 2005 with ancestor 2000 joins the SAME incident!
        let f2 = mk_f(
            2005,
            2000,
            FindingType::C2Beaconing,
            "rotating_c2_beaconing",
            5_000_000_000,
        );
        let l2 = corr.correlate(&f2, &[2000, 1000]);
        assert_eq!(l2.incident_id, "INC-000001");
        assert_eq!(l2.finding_count, 2);
        assert_eq!(l2.playbook_code, "PB-C2-QUARANTINE");

        let inc = corr.get_incident("INC-000001").unwrap();
        assert_eq!(inc.timeline.len(), 2);
        assert!(!inc.recommended_playbook.is_empty());
    }
}

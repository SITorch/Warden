//! file checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a destructive file operation (rename / unlink). Three rules, most to
    /// least specific, over the affected leaf name the kernel captured:
    ///
    /// 1. **Watched name** — a rename/unlink touching an operator-marked sensitive
    ///    name (a keystore, `.env`, an audit log). This is a targeted-tamper signal
    ///    and fires for ANY actor, ignoring the app-cgroup narrowing: destroying the
    ///    crown jewels matters whoever does it. Critical.
    /// 2. **Ransom extension** — a rename INTO a known encryptor marker
    ///    (`report.docx` → `report.docx.locked`). High-confidence single-event
    ///    conviction. Critical.
    /// 3. **Modification burst** — one actor performing `burst_threshold`
    ///    destructive ops within `burst_window_secs`, the behavioural signature of
    ///    an encryptor churning a directory even when its extension isn't known.
    ///    Critical, and the one file rule that (optionally) kills.
    ///
    /// Rules 2 and 3 are subject to app-cgroup attribution (like exec/egress): a
    /// package manager or a build legitimately churns files, so box-wide they'd be
    /// noise. Rule 1 is not — a watched-name hit is always surfaced.
    ///
    /// Returns None when nothing matches (the common case: a routine rename/unlink).
    pub(super) fn judge_file(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.file_rules;
        let op = FileOp::from_u32(e.aux);
        let name = e.filename.clone();
        let name_l = name.to_ascii_lowercase();

        // D4 + RASA-006: the daemon's own writes to its spool, replay ledger, heartbeat
        // sequence and audit head are bookkeeping, not host file tamper.
        if self.is_own_state_path(&name) {
            let file_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            let file_actor_st = self.process_engine.borrow().starttime_of_pid(e.actor_pid);
            if self.is_verified_self_actor(e.actor_pid, file_actor_st, None, file_k_ino) {
                return None;
            }
        }

        // Rule 1: a watched sensitive name, for ANY actor. Substring match so an
        // operator can list "shadow" and catch "/etc/shadow"'s leaf "shadow".
        let watched = !name.is_empty()
            && rules
                .watch_names
                .iter()
                .any(|w| name_l.contains(&w.to_ascii_lowercase()));

        if watched {
            let proc = self.enrich(e);
            let op_str = op.map(|o| o.as_str()).unwrap_or("modify");
            return Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::FileTamper,
                severity: Severity::Critical,
                summary: format!(
                    "sensitive-file tamper: pid {} ({}) {}d watched file {}",
                    proc.pid, proc.comm, op_str, name
                ),
                detail: serde_json::json!({
                    "reason": "watched_name",
                    "operation": op_str,
                    "filename": name,
                    "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                }),
                process: proc,
                target_pid: None,
                wants_kill: self.cfg.respond.kill_ransomware,
            });
        }

        // WARDEN-V6-07: Host-wide high-confidence detectors MUST run before the
        // `app_files_only` scope gate (matching `judge_connect`'s placement of
        // `analyze_cloud_imds_connect`), so actors outside `[app].cgroup_contains`
        // (or hosts without `cgroup_contains`) cannot bypass persistence-rename,
        // canary/ransomware lifecycle, Cloud/AI secret, or webshell detections.

        let stage = match op {
            Some(FileOp::Rename) => FileOpStage::Rename,
            Some(FileOp::Unlink) => FileOpStage::Unlink,
            None => FileOpStage::Create,
        };
        // The rename/unlink hooks stamped the victim inode, and the rename event
        // names the destination — so this is the only identity that still names
        // a canary the actor is renaming away from. Without it, `match_canary`
        // compares the destination path and misses the source entirely.
        let file_id = e.file_inode.map(|i| FileId {
            dev: i.dev,
            ino: i.ino,
        });
        let proc = self.enrich(e);
        let actor_starttime = self
            .process_engine
            .borrow()
            .starttime_of_pid(e.actor_pid)
            .or(proc.starttime);
        let in_app_cgroup = self.actor_in_app_cgroup(&proc);
        let in_app_scope =
            !rules.app_files_only || (!self.cfg.app.cgroup_contains.is_empty() && in_app_cgroup);
        // R26-T2-02: The kernel emits a companion `old_dentry` record tagged with
        // WARDEN_FILE_F_SRC_PATH on renames so watch_names / secret-move checks stay
        // blind-free. Skip burst counting, ransomware extension matching, lifecycle
        // double-counting, and persistence-destination classification on that source record.
        let is_rename_src =
            op == Some(FileOp::Rename) && (e.aux & crate::events::WARDEN_FILE_F_SRC_PATH) != 0;
        let matched_ransom_ext = if op == Some(FileOp::Rename) && !is_rename_src && !name.is_empty()
        {
            rules
                .ransom_extensions
                .iter()
                .find(|ext| name_l.ends_with(&ext.to_ascii_lowercase()))
        } else {
            None
        };
        let burst_count = if !is_rename_src && in_app_scope && rules.burst_threshold > 0 {
            self.record_and_count_burst_for(
                e.actor_pid,
                actor_starttime,
                e.ts_ns,
                rules.burst_window_secs,
            )
        } else {
            0
        };
        let burst_hit = rules.burst_threshold > 0 && burst_count >= rules.burst_threshold as usize;
        let scoped_ransom_signal = in_app_scope && (matched_ransom_ext.is_some() || burst_hit);
        let scoped_ransom_kill = self.cfg.respond.kill_ransomware && scoped_ransom_signal;

        // V9-H03 + RC7-111: Evaluate ALL file-level rules and rank candidates by
        // `(severity, specificity)` so lower-severity rules (e.g. `persistence_rename`,
        // `cloud_ai`, `web_tier`) never shadow a Critical `ransom_extension` or
        // `modification_burst` kill/alert, while preserving `FindingType::NewService`
        // + `wants_kill` when a persistence rename carries ransomware indicators.
        let rw_obs = if is_rename_src {
            None
        } else {
            self.ransomware.borrow_mut().observe_file_lifecycle(
                e.actor_pid,
                actor_starttime,
                stage,
                &name,
                file_id,
                e.ts_ns,
            )
        };
        let mut candidates: Vec<(Severity, u8, Finding)> = Vec::new();

        if op == Some(FileOp::Rename) && !is_rename_src && !name.is_empty() {
            if let Some(ren_f) = crate::blind_spots::classify_rename_into_persistence("", &name) {
                let rw_kill = scoped_ransom_kill
                    || (self.cfg.respond.kill_ransomware
                        && rw_obs
                            .as_ref()
                            .is_some_and(|rw| rw.canary_hit || rw.severity >= Severity::High));
                let eff_sev = if scoped_ransom_signal {
                    Severity::Critical
                } else {
                    match rw_obs.as_ref() {
                        Some(rw) if rw.severity > ren_f.severity => rw.severity,
                        _ if rw_kill && ren_f.severity < Severity::High => Severity::High,
                        _ => ren_f.severity,
                    }
                };
                let summary = if let Some(ref rw) = rw_obs {
                    format!(
                        "persistence rename-into-path + ransomware ({}, {}): pid {} ({}) renamed into {}",
                        ren_f.mitre, rw.indicator, proc.pid, proc.comm, name
                    )
                } else if scoped_ransom_signal {
                    format!(
                        "persistence rename-into-path + ransomware ({}): pid {} ({}) renamed into {}",
                        ren_f.mitre, proc.pid, proc.comm, name
                    )
                } else {
                    format!(
                        "persistence rename-into-path ({}): pid {} ({}) renamed into {}",
                        ren_f.mitre, proc.pid, proc.comm, name
                    )
                };
                let rank = if scoped_ransom_signal || rw_obs.is_some() || rw_kill {
                    96
                } else {
                    85
                };
                candidates.push((
                    eff_sev,
                    rank,
                    Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::NewService,
                        severity: eff_sev,
                        summary,
                        detail: serde_json::json!({
                            "reason": ren_f.kind,
                            "operation": "rename",
                            "filename": name,
                            "mitre_techniques": ren_f.mitre,
                            "matched_tags": ren_f.matched_tags,
                            "matched_ransom_extension": matched_ransom_ext,
                            "ransomware_indicator": rw_obs.as_ref().map(|rw| rw.indicator),
                            "ransomware_kill_triggered": rw_kill,
                            "no_new_privs": crate::blind_spots::read_proc_no_new_privs(proc.pid),
                            "in_app_cgroup": in_app_cgroup,
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: rw_kill,
                    },
                ));
            }
        }

        if let Some(rw) = rw_obs {
            let rw_kill = (self.cfg.respond.kill_ransomware
                && matches!(rw.severity, Severity::High | Severity::Critical))
                || scoped_ransom_kill;
            let rank = if rw.canary_hit { 98 } else { 88 };
            candidates.push((
                rw.severity,
                rank,
                Finding {
                    source_ts_ns: e.ts_ns,
                    event_type: FindingType::FileTamper,
                    severity: rw.severity,
                    summary: format!(
                        "ransomware defense ({}): pid {} ({}) — {} ({})",
                        rw.mitre_technique, proc.pid, proc.comm, rw.summary, name
                    ),
                    detail: serde_json::json!({
                        "reason": rw.indicator,
                        "operation": op.map(|o| o.as_str()).unwrap_or("modify"),
                        "filename": name,
                        "mitre_techniques": rw.mitre_technique,
                        "in_app_cgroup": in_app_cgroup,
                    }),
                    process: proc.clone(),
                    target_pid: None,
                    wants_kill: rw_kill,
                },
            ));
        }

        {
            let (canon_hops_ca, _) = self.process_engine.borrow().ancestry(&proc);
            if let Some(ca_file) = analyze_cloud_ai_file_access(&name, &proc, &canon_hops_ca) {
                let ca_kill = scoped_ransom_kill;
                candidates.push((
                    ca_file.severity,
                    82,
                    Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::FileTamper,
                        severity: ca_file.severity,
                        summary: format!(
                            "cloud/AI secret file access ({}): pid {} ({}) — {} ({})",
                            ca_file.mitre_technique, proc.pid, proc.comm, ca_file.summary, name
                        ),
                        detail: serde_json::json!({
                            "reason": ca_file.id,
                            "operation": op.map(|o| o.as_str()).unwrap_or("modify"),
                            "filename": name,
                            "mitre_techniques": ca_file.mitre_technique,
                            "in_app_cgroup": in_app_cgroup,
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: ca_kill,
                    },
                ));
            }
        }

        if let Some(web_sig) = analyze_web_enterprise_threat(&name, &e.comm) {
            let web_kill = scoped_ransom_kill;
            candidates.push((
                web_sig.severity,
                80,
                Finding {
                    source_ts_ns: e.ts_ns,
                    event_type: FindingType::FileTamper,
                    severity: web_sig.severity,
                    summary: format!(
                        "web-tier enterprise threat ({}): pid {} ({}) — {} ({})",
                        web_sig.mitre_technique, proc.pid, proc.comm, web_sig.summary, name
                    ),
                    detail: serde_json::json!({
                        "reason": web_sig.indicator,
                        "operation": op.map(|o| o.as_str()).unwrap_or("modify"),
                        "filename": name,
                        "mitre_techniques": web_sig.mitre_technique,
                        "in_app_cgroup": in_app_cgroup,
                    }),
                    process: proc.clone(),
                    target_pid: None,
                    wants_kill: web_kill,
                },
            ));
        }

        if in_app_scope {
            // Rule 2: a rename INTO a known ransom extension/suffix.
            if let Some(ext) = matched_ransom_ext {
                candidates.push((
                    Severity::Critical,
                    95,
                    Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::FileTamper,
                        severity: Severity::Critical,
                        summary: format!(
                            "ransomware marker: pid {} ({}) renamed a file to {}",
                            proc.pid, proc.comm, name
                        ),
                        detail: serde_json::json!({
                            "reason": "ransom_extension",
                            "operation": "rename",
                            "filename": name,
                            "matched_extension": ext,
                            "in_app_cgroup": in_app_cgroup,
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: self.cfg.respond.kill_ransomware,
                    },
                ));
            }

            // Rule 3: the behavioural burst.
            if burst_hit {
                candidates.push((
                    Severity::Critical,
                    92,
                    Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::FileTamper,
                        severity: Severity::Critical,
                        summary: format!(
                            "mass file modification: pid {} ({}) performed {} destructive file ops in {}s",
                            proc.pid, proc.comm, burst_count, rules.burst_window_secs
                        ),
                        detail: serde_json::json!({
                            "reason": "modification_burst",
                            "operation": op.map(|o| o.as_str()).unwrap_or("modify"),
                            "ops_in_window": burst_count,
                            "window_secs": rules.burst_window_secs,
                            "last_filename": name,
                            "in_app_cgroup": in_app_cgroup,
                        }),
                        process: proc,
                        target_pid: None,
                        wants_kill: self.cfg.respond.kill_ransomware,
                    },
                ));
            }
        }

        if candidates.is_empty() {
            return None;
        }
        let any_wants_kill = candidates.iter().any(|(_, _, f)| f.wants_kill);
        let winner_idx = candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, (sev, rank, _))| (*sev, *rank))
            .map(|(i, _)| i)
            .unwrap_or(0);
        let mut winner = candidates.swap_remove(winner_idx).2;
        winner.wants_kill = winner.wants_kill || any_wants_kill;
        Some(winner)
    }
}

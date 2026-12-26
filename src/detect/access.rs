//! access checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a WARDEN_ACCESS record — the one ENFORCING kind. Unlike every judge
    /// above, the kernel has ALREADY made the security decision by the time this
    /// runs: the BPF-LSM guard matched the accessed inode against its per-inode
    /// policy, found the actor unauthorised for a denied intent, and either
    /// returned -EPERM (armed) or allowed it through (shadow). So there is no
    /// allowlist to re-apply and no context to second-guess here — every record
    /// that reached userspace is by construction a policy-relevant event. This
    /// function's whole job is to phrase it: an ARMED denial is the real incident
    /// (an unauthorised actor was blocked touching a guarded file — an intruder,
    /// an insider, root itself if not permitted); a SHADOW would-deny is the same
    /// access observed but allowed through, the pre-arming dry run that tells the
    /// operator exactly what arming will block before they flip it.
    ///
    /// The decode already reduced the five overloaded ABI slots into `e.access`;
    /// if it's somehow absent (a malformed record), there is nothing to judge.
    pub(super) fn judge_access(&self, e: &Event) -> Option<Finding> {
        let a = e.access.as_ref()?;
        // W8-M61 / V9-M01: Restrict `FileOpStage::Write` strictly to events carrying
        // `WARDEN_INTENT_WRITE` (or explicit Unlink/Rename/Setattr hooks). Read-only
        // `Open`/`Mmap`/`Permission` accesses must NEVER be accounted as `Write`
        // (which otherwise triggers false host-wide `mass_file_modification` alerts
        // on benign backup/monitoring readers).
        let rw_stage = match a.hook {
            crate::events::AccessHook::Unlink => Some(FileOpStage::Unlink),
            crate::events::AccessHook::Rename => Some(FileOpStage::Rename),
            crate::events::AccessHook::Setattr => Some(FileOpStage::Truncate),
            crate::events::AccessHook::Mount => Some(FileOpStage::Write),
            crate::events::AccessHook::Open
            | crate::events::AccessHook::Mmap
            | crate::events::AccessHook::Permission
            | crate::events::AccessHook::Mprotect
            | crate::events::AccessHook::Getattr => {
                if (a.intent & crate::events::WARDEN_INTENT_WRITE) != 0 {
                    Some(FileOpStage::Write)
                } else {
                    None
                }
            }
        };
        // V9-M01: Never suppress `FileAccessDenied` when `a.denied == true`.
        if !a.denied {
            if let Some(stage) = rw_stage {
                let actor_st = self.process_engine.borrow().starttime_of_pid(e.actor_pid);
                if let Some(rw) = self.ransomware.borrow_mut().observe_file_lifecycle(
                    e.actor_pid,
                    actor_st,
                    stage,
                    "",
                    Some(FileId {
                        dev: a.dev,
                        ino: a.ino,
                    }),
                    e.ts_ns,
                ) {
                    let proc = self.enrich_metadata(e);
                    if rw.canary_hit {
                        return Some(Finding {
                            source_ts_ns: e.ts_ns,
                            event_type: FindingType::FileTamper,
                            severity: Severity::Critical,
                            summary: format!(
                                "canary decoy tampered ({}): pid {} ({}) touched canary inode (dev={}, ino={}) via {}",
                                rw.mitre_technique, proc.pid, proc.comm, a.dev, a.ino, a.hook.as_str()
                            ),
                            detail: serde_json::json!({
                                "reason": rw.indicator,
                                "mitre_techniques": rw.mitre_technique,
                                "hook": a.hook.as_str(),
                                "guarded_dev": a.dev,
                                "guarded_ino": a.ino,
                                "canary_hit": true,
                                "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                            }),
                            process: proc,
                            target_pid: None,
                            wants_kill: self.cfg.respond.kill_ransomware,
                        });
                    }
                    // W8-M61: Surface non-canary ransomware assessments (e.g. abnormal_truncate_burst,
                    // mass_file_modification) from judge_access instead of silently discarding them
                    // after observe_file_lifecycle has already consumed their alert cooldown.
                    return Some(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::FileTamper,
                        severity: rw.severity,
                        summary: format!(
                            "ransomware behavior ({}, {}): pid {} ({}) — {} (ops={}, distinct_files={}, truncates={})",
                            rw.indicator,
                            rw.mitre_technique,
                            proc.pid,
                            proc.comm,
                            rw.summary,
                            rw.ops_in_window,
                            rw.distinct_files,
                            rw.truncate_ops
                        ),
                        detail: serde_json::json!({
                            "reason": rw.indicator,
                            "mitre_techniques": rw.mitre_technique,
                            "hook": a.hook.as_str(),
                            "guarded_dev": a.dev,
                            "guarded_ino": a.ino,
                            "canary_hit": false,
                            "ops_in_window": rw.ops_in_window,
                            "distinct_files": rw.distinct_files,
                            "truncate_ops": rw.truncate_ops,
                            "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                        }),
                        process: proc,
                        target_pid: None,
                        wants_kill: self.cfg.respond.kill_ransomware,
                    });
                }
            }
        }

        // A sensitive-file observation is a DIFFERENT claim from a would-deny.
        // The kernel stamped WARDEN_ACCESS_OBSERVED only when the matched policy
        // had no denied intent for this actor; access was allowed and nothing
        // was blocked. It is metadata-only: the BPF program never sees file
        // contents and the judge never reads argv. Keep this branch ahead of
        // the legacy denied/shadow branch so an observation can never be
        // mislabelled as an access-denied finding.
        if a.observed && !a.denied && !a.would_deny {
            let proc = self.enrich_metadata(e);
            // W8-M47: `allow_root` only exempts actual root (uid 0), never non-root actors.
            let authorized = proc.uid == a.authorized_uid || (a.allow_root && e.actor_uid == 0);
            let severity = if authorized {
                Severity::Low
            } else {
                Severity::Medium
            };
            // Phase 6: the kernel's intent bits are evidence of a *requested*
            // modification, never of bytes having changed. Keep the claim and
            // the non-claim in the same object so a downstream consumer cannot
            // upgrade "opened for write" into "wrote secret data".
            let write_intent = a.intent & WARDEN_INTENT_WRITE != 0;
            return Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::SensitiveFileObserved,
                severity,
                summary: format!(
                    "sensitive-file {} observed (NOT denied): pid {} ({}) uid {} {} a \
                     configured sensitive inode (dev={}, ino={}); authorized uid is {}",
                    if write_intent {
                        "write intent"
                    } else {
                        "access"
                    },
                    proc.pid,
                    proc.comm,
                    proc.uid,
                    a.hook.as_str(),
                    a.dev,
                    a.ino,
                    a.authorized_uid
                ),
                detail: serde_json::json!({
                    "reason": "sensitive_file_observed",
                    "observed": true,
                    "denied": false,
                    "semantics": "access was allowed; this is observation, not enforcement",
                    "hook": a.hook.as_str(),
                    "intent": a.intent_str(),
                    "modification_intent_observed": write_intent,
                    "confirmed_modification": false,
                    "modification_claim": if write_intent {
                        "OBSERVED_INTENT_NOT_CONFIRMED_WRITE"
                    } else {
                        "NO_WRITE_INTENT_OBSERVED"
                    },
                    "guarded_dev": a.dev,
                    "guarded_ino": a.ino,
                    "authorized_uid": a.authorized_uid,
                    "actor_uid": proc.uid,
                    "allow_root_policy": a.allow_root,
                    "metadata_only": true,
                    "file_contents_read": false,
                    "privacy": { "cmdline": null },
                }),
                process: proc,
                target_pid: None,
                wants_kill: false,
            });
        }

        let proc = self.enrich(e);

        // An armed denial is High: it is a confirmed, unauthorised touch of a
        // guarded file that Warden actively blocked — the crown-jewels tripwire
        // firing. A shadow would-deny is the identical access left un-blocked;
        // it is Medium because it is not (yet) prevention, but it is a true
        // preview of what arming denies, and an operator watching the shadow
        // stream is watching real unauthorised access to a guarded inode.
        let (severity, verb) = if a.denied {
            (Severity::High, "DENIED")
        } else {
            (Severity::Medium, "would deny (shadow)")
        };

        let summary = format!(
            "guarded-file access {}: pid {} ({}) tried to {} a guarded inode \
             (dev={}, ino={})",
            verb,
            proc.pid,
            proc.comm,
            a.hook.as_str(),
            a.dev,
            a.ino,
        );

        Some(Finding {
            source_ts_ns: e.ts_ns,
            event_type: FindingType::AccessDenied,
            severity,
            summary,
            detail: serde_json::json!({
                "reason": if a.denied { "guarded_access_denied" } else { "guarded_access_shadow" },
                "hook": a.hook.as_str(),
                "intent": a.intent_str(),
                "denied": a.denied,
                "guarded_dev": a.dev,
                "guarded_ino": a.ino,
                "authorized_uid": a.authorized_uid,
                "actor_uid": proc.uid,
            }),
            process: proc,
            target_pid: None,
            // The kernel is the responder here: an armed guard has already returned
            // -EPERM in-kernel, which is a cleaner, earlier block than killing the
            // process after the fact. So Warden's userspace responder never kills on
            // an ACCESS finding — the denial IS the response.
            wants_kill: false,
        })
    }
}

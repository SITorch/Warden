//! creds checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a privilege change. The kernel already filtered to genuine RAISES
    /// (euid crossing into root, or newly-effective capabilities); this decides
    /// whether *this* raise, by *this* actor, is an incident or the box's normal
    /// setuid plumbing.
    ///
    /// Returns None (benign) when: privesc detection is app-scoped and this actor
    /// isn't the app (or we can't attribute — same silence as exec/connect); the
    /// actor is one of the expected privilege daemons (`sudo`/`sshd`/…) whose job
    /// is to change credentials; or the raise is a pure capability gain and
    /// capability-gain flagging is disabled.
    ///
    /// A web worker turning into root is the textbook post-exploitation step, so
    /// an unexplained root transition inside the app is Critical; a capability
    /// gain without full root is High.
    pub(super) fn judge_creds(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.cred_rules;
        let proc = self.enrich(e);

        // The transition, folded out of the wire slots during decode. A CREDS
        // event without it is malformed — decline rather than guess.
        let change = e.creds.as_ref()?;
        // RC7-185: `target_pid == 2` is stamped by `do_warden_on_commit_creds` when
        // a task transitions from a non-initial user namespace into `init_user_ns`.
        let init_userns_escape = (e.target_pid & crate::events::WARDEN_CREDS_USERNS_MASK) == 2;

        // Attribution first, mirroring judge_connect: with app_privesc_only, a
        // raise that isn't from the app cgroup is someone's login, not the worker
        // being pivoted. If we can't identify the app at all, every `sudo` on the
        // box would be a false positive, so we stay silent.
        let staging_root_jump = change.to_root()
            && !change.user_ns_changed
            && (proc.exe.as_deref().is_some_and(is_staging_or_ephemeral_exe)
                || is_staging_or_ephemeral_exe(&e.filename));
        // A staging-binary root jump is Critical, but it must not mask the richer
        // `uid_to_root` finding (comm/name-spoof evidence and the authorization
        // hint) for an actor that is already judged. Build it lazily and use it
        // only where the ordinary path would otherwise stay silent: outside the
        // app scope, or behind a comm-based expected-privilege match whose
        // executable is staging. An operator-pinned `expected_privilege_exes`
        // path remains an explicit authorization even if it lives in staging.
        let staging_finding = |proc: &ProcessInfo| -> Finding {
            let exe_label = proc
                .exe
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or(&e.filename);
            Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::PrivilegeChange,
                severity: Severity::Critical,
                summary: format!(
                    "staging/ephemeral binary privilege escalation (T1068): pid {} ({}) at {} jumped uid {} -> 0",
                    proc.pid, proc.comm, exe_label, change.old_uid
                ),
                detail: serde_json::json!({
                    "reason": "staging_binary_privesc",
                    "mitre_techniques": "T1068,T1548",
                    "old_uid": change.old_uid,
                    "new_uid": change.new_uid,
                    "exe": exe_label,
                    "cap_gained": format!("{:#x}", change.gained_caps()),
                }),
                process: proc.clone(),
                target_pid: None,
                wants_kill: false,
            }
        };
        if rules.app_privesc_only && !init_userns_escape {
            let have_app_cgroup = !self.cfg.app.cgroup_contains.is_empty();
            if !have_app_cgroup || !self.actor_in_app_cgroup(&proc) {
                return staging_root_jump.then(|| staging_finding(&proc));
            }
        }

        // The setuid plumbing of a normal login changes credentials as its whole
        // purpose; a raise attributed to one of those comms is expected, even in
        // the app cgroup. An exploit almost never routes its escalation through
        // `sudo`, so suppressing these narrows noise, not coverage.
        //
        // W2K-30a: `comm` is a string the process gave itself with
        // `prctl(PR_SET_NAME)`, so it is evidence of identity only when the
        // executable we read is the binary that name belongs to. Matching on the
        // name alone let any attacker escalate, call their process `sudo`, and be
        // silent. So: `expected_privilege_exes` (paths the operator pinned) is the
        // strongest answer; the name agreeing with the readable path is the
        // configured-free one; and where no exe could be read the name still
        // carries the raise, which is the weaker posture `--check` names.
        let exe = proc.exe.as_deref();
        let comm_expected = rules.expected_privilege_comms.iter().any(|c| c == &e.comm);
        // W8-M69: When `expected_privilege_exes` is non-empty, it is authoritative
        // (no `expected_privilege_comms` fallback, and deleted executables never match).
        let expected_actor = if !rules.expected_privilege_exes.is_empty() {
            let k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            exe.is_some_and(|path| {
                !path.ends_with(" (deleted)")
                    && rules
                        .expected_privilege_exes
                        .iter()
                        .any(|allowed| allowed == path)
                    && actor_exe_matches_host_binding(
                        path,
                        proc.pid,
                        proc.cgroup.as_deref(),
                        k_ino,
                        self.fabricated.is_some(),
                    )
            })
        } else {
            // W8-HI-07: Even if an operator explicitly clears `expected_privilege_exes`,
            // never suppress privilege escalation on basename-only agreement (e.g.
            // `/tmp/sudo`): require a verified, root-owned host binary bound to the
            // host filesystem.
            let k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            comm_expected
                && name_agrees_with_exe(&e.comm, exe)
                && exe.is_some_and(|path| {
                    is_verified_host_root_binary(path, k_ino, self.fabricated.is_some())
                        && actor_exe_matches_host_binding(
                            path,
                            proc.pid,
                            proc.cgroup.as_deref(),
                            k_ino,
                            self.fabricated.is_some(),
                        )
                })
        };
        if expected_actor && !init_userns_escape {
            // An operator-pinned executable path is an explicit authorization,
            // even when it lives in staging. A comm-only match, however, must not
            // let a staging binary wear an expected name and hide the root jump.
            if !rules.expected_privilege_exes.is_empty() || !staging_root_jump {
                return None;
            }
            return Some(staging_finding(&proc));
        }
        // The shape the old rule swallowed: an expected name worn by a binary that
        // is not that name's program.
        let name_spoofed = comm_expected && exe.is_some();

        let became_root = change.to_root();
        let gained = change.gained_caps();

        // A pure capability gain (no root transition) is only a finding when the
        // operator opted into capability-gain flagging. The case is named rather
        // than inlined: clippy's nonminimal_bool rule (gated in CI) rejects the
        // negated-conjunction spelling of this same test.
        let cap_gain_flagged =
            (gained != 0 || change.non_eff_cap_gain) && rules.flag_capability_gain;
        if !became_root && !cap_gain_flagged && !init_userns_escape {
            return None;
        }

        let gained_names = cap_names(gained);
        // W8-M03 + RC7-185: Unprivileged `unshare(CLONE_NEWUSER)` grants capabilities
        // scoped only to a new user namespace, EXCEPT when `init_userns_escape` is
        // true (`old_user_ns != init_user_ns -> new == init_user_ns`), which is always
        // a Critical container/namespace escape.
        let cross_user_ns_caps_only = change.user_ns_changed && !became_root && !init_userns_escape;
        let (severity, summary) = if init_userns_escape {
            (
                Severity::Critical,
                format!(
                    "init_user_ns credential escape (T1611): pid {} ({}) entered initial user namespace",
                    proc.pid, proc.comm
                ),
            )
        } else if became_root {
            (
                Severity::Critical,
                format!(
                    "privilege escalation: pid {} ({}) became root inside the application",
                    proc.pid, proc.comm
                ),
            )
        } else if cross_user_ns_caps_only {
            (
                Severity::Low,
                format!(
                    "user-namespace capability grant: pid {} ({}) gained {} in a new user namespace",
                    proc.pid,
                    proc.comm,
                    if gained_names.is_empty() {
                        "new capabilities"
                    } else {
                        &gained_names
                    }
                ),
            )
        } else {
            (
                Severity::High,
                format!(
                    "capability escalation: pid {} ({}) gained {} inside the application",
                    proc.pid,
                    proc.comm,
                    if gained_names.is_empty() {
                        "new capabilities"
                    } else {
                        &gained_names
                    }
                ),
            )
        };
        // "sudo became root" reads very differently once the binary behind the name
        // is shown, and the name is the part the operator was relying on.
        let summary = if name_spoofed {
            format!(
                "{summary} — its comm is {:?}, which is on the expected-privilege list, \
                 but its executable is {}",
                e.comm,
                exe.unwrap_or_default()
            )
        } else {
            summary
        };

        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::PrivilegeChange,
            severity,
            summary,
            detail: serde_json::json!({
                "reason": if init_userns_escape { "init_userns_escape" } else if became_root { "uid_to_root" } else if cross_user_ns_caps_only { "user_ns_capability_gain" } else { "capability_gain" },
                "init_userns_escape": init_userns_escape,
                "user_ns_changed": change.user_ns_changed,
                "old_uid": change.old_uid,
                "new_uid": change.new_uid,
                "gained_caps": gained_names,
                "cap_old": format!("{:#018x}", change.cap_old),
                "cap_new": format!("{:#018x}", change.cap_new),
                "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                "comm_expected": comm_expected,
                "name_spoofed": name_spoofed,
                "actor_exe": exe,
                "how_to_authorize": if name_spoofed {
                    "pin this program's absolute executable path in \
                     [cred_rules].expected_privilege_exes — its comm is settable by \
                     the process itself"
                } else {
                    ""
                },
            }),
            process: proc,
            target_pid: None,
            wants_kill: self.cfg.respond.kill_privilege_escalation && !cross_user_ns_caps_only,
        })
    }
}

impl Detector {
    /// Is the actor the kind of binary whose job is to change credentials?
    /// This is evidence for TAGKING the new audit stream, never for suppressing
    /// the legacy `judge_creds` path. The executable (operator-pinned, or a comm
    /// that agrees with the readable executable) is required so a process that
    /// calls itself `sudo` cannot silently downgrade its own audit record.
    pub(super) fn expected_privilege_actor(&self, proc: &ProcessInfo) -> bool {
        let rules = &self.cfg.cred_rules;
        let exe = proc.exe.as_deref();
        // W8-M69: When `expected_privilege_exes` is non-empty, it is authoritative
        // (no `expected_privilege_comms` fallback, and deleted executables never match).
        if !rules.expected_privilege_exes.is_empty() {
            return exe.is_some_and(|path| {
                !path.ends_with(" (deleted)")
                    && rules
                        .expected_privilege_exes
                        .iter()
                        .any(|allowed| allowed == path)
                    && actor_exe_matches_host_binding(
                        path,
                        proc.pid,
                        proc.cgroup.as_deref(),
                        None,
                        self.fabricated.is_some(),
                    )
            });
        }
        let comm_expected = rules
            .expected_privilege_comms
            .iter()
            .any(|c| c == &proc.comm);
        comm_expected
            && name_agrees_with_exe(&proc.comm, exe)
            && exe.is_some_and(|path| {
                is_verified_host_root_binary(path, None, self.fabricated.is_some())
                    && actor_exe_matches_host_binding(
                        path,
                        proc.pid,
                        proc.cgroup.as_deref(),
                        None,
                        self.fabricated.is_some(),
                    )
            })
    }

    /// Is this actor inside the new stream's configured scope? The legacy rule
    /// treats "no app cgroup configured" as judge-everything; the new audit
    /// stream does not, because without an app identity every login on the box
    /// would become an audit finding. Silence here is a scope decision, not a
    /// claim that nothing happened.
    pub(super) fn in_credential_scope(&self, proc: &ProcessInfo) -> bool {
        if !self.cfg.credential_detection.app_only {
            return true;
        }
        !self.cfg.app.cgroup_contains.is_empty() && self.actor_in_app_cgroup(proc)
    }

    /// Retain a set*id RESULT as bounded evidence for a later committed state.
    /// The key is exactly `(actor pid, kernel thread id)` from the two records;
    /// only the pid comes from the shared `Event`, and it is never used alone.
    pub(super) fn remember_credential_attempt(&self, e: &Event, a: &CredAttempt) {
        let rules = &self.cfg.credential_detection;
        let window_ns = rules
            .attempt_correlation_window_secs
            .saturating_mul(1_000_000_000);
        let mut attempts = self.cred_attempts.borrow_mut();
        let mut order = self.cred_attempts_order.borrow_mut();
        while let Some(&(ts, key)) = order.front() {
            if e.ts_ns.saturating_sub(ts) <= window_ns {
                break;
            }
            order.pop_front();
            if attempts.get(&key).is_some_and(|v| v.ts_ns == ts) {
                attempts.remove(&key);
            }
        }
        let key = (e.actor_pid, a.thread_id);
        let same_ts = attempts.get(&key).is_some_and(|v| v.ts_ns == e.ts_ns);
        attempts.insert(
            key,
            AttemptEvidence {
                attempt: a.clone(),
                ts_ns: e.ts_ns,
            },
        );
        // R17-T3-01: Avoid pushing duplicate (ts_ns, key) tuples under coarse/virtualized
        // clocks where multiple attempts for the same thread share identical timestamps.
        if !same_ts {
            order.push_back((e.ts_ns, key));
        }
        // A zero limit would otherwise mean "keep one"; honour an operator who
        // asked for no retention as a one-slot key rather than panicking or
        // growing forever.
        let max = rules.attempt_max_threads.max(1);
        while attempts.len() > max {
            let Some((ts, old_key)) = order.pop_front() else {
                break;
            };
            if attempts.get(&old_key).is_some_and(|v| v.ts_ns == ts) {
                attempts.remove(&old_key);
            }
        }
        // REG-01 / R8-M-13 / R17-T3-01: Repeated intra-window updates to the same
        // (pid, tid) keep attempts.len() <= max while appending stale tuples to `order`.
        // Periodically compact and deduplicate `order` so `order.len() <= attempts.len()`.
        let compact_threshold = max.saturating_mul(4).max(64);
        if order.len() > compact_threshold {
            let mut seen = std::collections::HashSet::with_capacity(attempts.len());
            order.retain(|&(ts, k)| {
                attempts.get(&k).is_some_and(|v| v.ts_ns == ts) && seen.insert((ts, k))
            });
        }
    }

    /// Consume RESULT records that precede this committed state on the SAME
    /// thread. Matching requires both halves of the key and the configured
    /// time window. Consumption prevents one attempt from being claimed by
    /// every later state change; an unmatched attempt ages out on the next
    /// insertion or state judgement.
    pub(super) fn correlated_credential_attempts(
        &self,
        e: &Event,
        thread_id: u32,
    ) -> Vec<serde_json::Value> {
        let window_ns = self
            .cfg
            .credential_detection
            .attempt_correlation_window_secs
            .saturating_mul(1_000_000_000);
        let mut attempts = self.cred_attempts.borrow_mut();
        let mut order = self.cred_attempts_order.borrow_mut();
        while let Some(&(ts, key)) = order.front() {
            if e.ts_ns.saturating_sub(ts) <= window_ns {
                break;
            }
            order.pop_front();
            if attempts.get(&key).is_some_and(|v| v.ts_ns == ts) {
                attempts.remove(&key);
            }
        }
        let key = (e.actor_pid, thread_id);
        let matches = attempts.get(&key).is_some_and(|v| {
            v.attempt.phase == WARDEN_CRED_ATTEMPT_RESULT
                && e.ts_ns >= v.ts_ns
                && e.ts_ns.saturating_sub(v.ts_ns) <= window_ns
        });
        if !matches {
            return Vec::new();
        }
        let Some(v) = attempts.remove(&key) else {
            return Vec::new();
        };
        vec![serde_json::json!({
            "hook": v.attempt.hook_str(),
            "flags": v.attempt.flags,
            "lsm_return": v.attempt.ret,
            "lsm_approved": v.attempt.ret >= 0,
            "thread_id": v.attempt.thread_id,
            "result_to_state_ns": e.ts_ns.saturating_sub(v.ts_ns),
        })]
    }

    /// Judge a verified `commit_creds` state change. This is the audit stream:
    /// it reports drops, saved-ID-only changes and capability-set narrowing as
    /// well as raises, and it never consults the responder. The word "verified"
    /// is literal — these are before/after values read from the credentials the
    /// kernel was about to install, not a syscall's requested arguments.
    pub(super) fn judge_cred_state(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.credential_detection;
        if !rules.enabled || !rules.state_emit {
            return None;
        }
        let snap = e.cred_state.as_ref()?;
        let proc = self.enrich_metadata(e);
        // RC7-185: `target_pid == 2` is stamped by `do_warden_on_commit_creds`
        // when a credential transition escapes from a non-initial user namespace
        // back to `init_user_ns`. Never drop or downgrade to Low.
        let init_userns_escape = (e.target_pid & crate::events::WARDEN_CREDS_USERNS_MASK) == 2;
        if !init_userns_escape && !self.in_credential_scope(&proc) {
            return None;
        }
        let agent_ns = current_user_ns_inum();
        let (scope, appears_initial) = namespace_scope(snap, agent_ns);
        let same_scope_as_agent = init_userns_escape || scope == "same_namespace_as_agent";
        // Deliberately no "host root" claim: an agent in a container may itself
        // be in a non-initial user namespace, and UID 0 there is not host root.
        // RASA-037: Treat transitions into root via euid, fsuid, uid, or suid
        // identically so fsuid=0 DAC bypasses never downgrade to Severity::Low.
        let root_in_agent_scope = (snap.new_uids.euid == 0 && snap.old_uids.euid != 0)
            || (snap.new_uids.fsuid == 0 && snap.old_uids.fsuid != 0)
            || (snap.new_uids.uid == 0 && snap.old_uids.uid != 0)
            || (snap.new_uids.suid == 0 && snap.old_uids.suid != 0);
        let sensitive_mask = sensitive_cap_mask(&rules.sensitive_capabilities);
        let gained = |set: usize| snap.gained_in(set);
        let gained_eff = gained(CAP_SET_EFFECTIVE);
        let gained_per = gained(CAP_SET_PERMITTED);
        let gained_inh = gained(CAP_SET_INHERITABLE);
        let gained_bset = gained(CAP_SET_BOUNDING);
        let gained_amb = gained(CAP_SET_AMBIENT);
        let sensitive_eff = cap_names(gained_eff & sensitive_mask);
        let sensitive_per = cap_names(gained_per & sensitive_mask);
        let sensitive_amb = cap_names(gained_amb & sensitive_mask);
        let any_sensitive =
            !(sensitive_eff.is_empty() && sensitive_per.is_empty() && sensitive_amb.is_empty());
        let nsupp_gained = snap.new_nsupp > snap.old_nsupp;
        let securebits_changed = snap.old_securebits != snap.new_securebits;
        let ns_changed = snap.change_mask & WARDEN_CRED_CHANGE_NS != 0;
        let expected = rules.report_expected_plumbing && self.expected_privilege_actor(&proc);
        let exec_ctx = executable_context(proc.exe.as_deref(), rules.executable_context);
        let attempts = self.correlated_credential_attempts(e, snap.thread_id);

        let mut severity = if init_userns_escape || (root_in_agent_scope && same_scope_as_agent) {
            Severity::Critical
        } else if root_in_agent_scope || any_sensitive {
            Severity::High
        } else if gained_eff != 0
            || gained_per != 0
            || gained_amb != 0
            || nsupp_gained
            || securebits_changed
            || ns_changed
        {
            Severity::Medium
        } else {
            // Drops, saved/filesystem-ID-only changes and inherited/bounding
            // narrowing are still part of the audit trail, but they are not an
            // escalation on their own.
            Severity::Low
        };
        if expected && !init_userns_escape {
            // Routine sudo/su/sshd plumbing stays visible in the new stream,
            // but at the bottom of the ladder. The legacy judge still drops it
            // entirely; this branch changes no enforcement behaviour.
            severity = Severity::Low;
        }

        let transition = if root_in_agent_scope {
            if same_scope_as_agent {
                "euid became 0 in the agent's user namespace"
            } else {
                "euid became 0 in a different user namespace"
            }
        } else if any_sensitive {
            "sensitive capability granted"
        } else if gained_eff != 0 || gained_per != 0 || gained_amb != 0 {
            "capability set widened"
        } else if ns_changed {
            "credential scope changed"
        } else if nsupp_gained {
            "supplementary groups added"
        } else if securebits_changed {
            "securebits changed"
        } else {
            "credential state adjusted"
        };
        let summary = format!(
            "verified credential state change: pid {} ({}) {transition}; \
             kernel thread {} (process-level actor pid {}); scope={scope}",
            proc.pid, proc.comm, snap.thread_id, proc.pid
        );

        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::PrivilegeChange,
            severity,
            summary,
            detail: serde_json::json!({
                "reason": "credential_state_committed",
                "init_userns_escape": init_userns_escape,
                "snapshot_version": snap.version,
                "committed": true,
                "report_only": true,
                "change_mask": change_mask_names(snap.change_mask),
                "change_mask_bits": format!("{:#x}", snap.change_mask),
                "thread_id": snap.thread_id,
                "thread_id_scope": "kernel thread that committed the change; not the process pid",
                "uid_before": snap.old_uids,
                "uid_after": snap.new_uids,
                "gid_before": snap.old_gids,
                "gid_after": snap.new_gids,
                "capability_sets_before": {
                    "effective": format!("{:#018x}", snap.old_caps[CAP_SET_EFFECTIVE]),
                    "permitted": format!("{:#018x}", snap.old_caps[CAP_SET_PERMITTED]),
                    "inheritable": format!("{:#018x}", snap.old_caps[CAP_SET_INHERITABLE]),
                    "bounding": format!("{:#018x}", snap.old_caps[CAP_SET_BOUNDING]),
                    "ambient": format!("{:#018x}", snap.old_caps[CAP_SET_AMBIENT]),
                },
                "capability_sets_after": {
                    "effective": format!("{:#018x}", snap.new_caps[CAP_SET_EFFECTIVE]),
                    "permitted": format!("{:#018x}", snap.new_caps[CAP_SET_PERMITTED]),
                    "inheritable": format!("{:#018x}", snap.new_caps[CAP_SET_INHERITABLE]),
                    "bounding": format!("{:#018x}", snap.new_caps[CAP_SET_BOUNDING]),
                    "ambient": format!("{:#018x}", snap.new_caps[CAP_SET_AMBIENT]),
                },
                "gained_capabilities": {
                    "effective": cap_names(gained_eff),
                    "permitted": cap_names(gained_per),
                    "inheritable": cap_names(gained_inh),
                    "bounding": cap_names(gained_bset),
                    "ambient": cap_names(gained_amb),
                },
                "sensitive_capabilities_gained": {
                    "effective": sensitive_eff,
                    "permitted": sensitive_per,
                    "ambient": sensitive_amb,
                },
                "securebits_before": snap.old_securebits,
                "securebits_after": snap.new_securebits,
                "supplementary_groups_before": snap.old_nsupp,
                "supplementary_groups_after": snap.new_nsupp,
                "user_namespace": {
                    "scope": scope,
                    "user_ns_inum": snap.user_ns_inum,
                    "parent_user_ns_inum": snap.parent_user_ns_inum,
                    "agent_user_ns_inum": agent_ns,
                    "appears_initial": appears_initial,
                    "same_scope_as_agent": same_scope_as_agent,
                    "host_root_claim": false,
                },
                "executable_context": exec_ctx,
                "correlated_attempts": attempts,
                "attempt_is_commitment": false,
                "expected_privilege_plumbing": expected,
                "no_new_privs": "not observable from the available BTF/vmlinux.h; no claim made",
                "privacy": {
                    "cmdline": null,
                    "file_contents_read": false,
                    "xattr_values_read": false,
                },
            }),
            process: proc,
            target_pid: None,
            wants_kill: false,
        })
    }

    /// Judge a set*id LSM attempt. An ENTRY is an attempt only; a RESULT is the
    /// LSM's verdict on that attempt, NOT proof the syscall succeeded or that
    /// `commit_creds` installed anything. A committed state is reported only by
    /// [`Self::judge_cred_state`], correlated on `(actor pid, thread id)`.
    pub(super) fn judge_cred_attempt(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.credential_detection;
        if !rules.enabled || !rules.attempt_emit {
            return None;
        }
        let a = e.cred_attempt.as_ref()?;
        let proc = self.enrich_metadata(e);
        if !self.in_credential_scope(&proc) {
            return None;
        }
        if a.phase == WARDEN_CRED_ATTEMPT_RESULT {
            self.remember_credential_attempt(e, a);
            // An approved LSM check is too common to deserve its own finding;
            // its value is the correlation evidence it contributes to a later
            // verified state. A REJECTED check is a distinct attempt outcome
            // worth reporting even though no transition was committed.
            if a.ret >= 0 {
                return None;
            }
        }
        let expected = rules.report_expected_plumbing && self.expected_privilege_actor(&proc);
        let sensitive =
            cap_names(a.new_cap_eff & sensitive_cap_mask(&rules.sensitive_capabilities));
        let requested_root = a.new_uids.euid == 0 && e.actor_uid != 0;
        let rejected = a.phase == WARDEN_CRED_ATTEMPT_RESULT && a.ret < 0;
        let mut severity = if rejected {
            Severity::Medium
        } else if requested_root || !sensitive.is_empty() {
            Severity::Low
        } else {
            Severity::Info
        };
        if expected {
            severity = Severity::Info;
        }
        let outcome = match a.phase {
            WARDEN_CRED_ATTEMPT_ENTRY => {
                "LSM check entered; no credential change committed by this record".to_string()
            }
            _ if a.ret < 0 => format!(
                "LSM check rejected the proposed credential change ({})",
                a.ret
            ),
            _ => "LSM check approved the proposal; no credential change committed by this record"
                .to_string(),
        };
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::PrivilegeChange,
            severity,
            summary: format!(
                "set*id attempt: pid {} ({}) {} via {}; thread {} — {outcome}",
                proc.pid,
                proc.comm,
                a.phase_str(),
                a.hook_str(),
                a.thread_id
            ),
            detail: serde_json::json!({
                "reason": if rejected { "setid_attempt_rejected" } else { "setid_attempt_observed" },
                "committed": false,
                "report_only": true,
                "phase": a.phase_str(),
                "hook": a.hook_str(),
                "flags": a.flags,
                "lsm_return": if a.phase == WARDEN_CRED_ATTEMPT_RESULT { Some(a.ret) } else { None },
                "lsm_approved": a.phase == WARDEN_CRED_ATTEMPT_RESULT && a.ret >= 0,
                "requested_uids": a.new_uids,
                "requested_gids": a.new_gids,
                "requested_effective_caps": format!("{:#018x}", a.new_cap_eff),
                "sensitive_caps_requested": sensitive,
                "supplementary_groups_requested": a.ngroups,
                "thread_id": a.thread_id,
                "thread_id_scope": "kernel thread that entered the LSM check; not the process pid",
                "correlation_rule": "same actor pid AND same thread id AND within the configured window",
                "expected_privilege_plumbing": expected,
                "privacy": {
                    "cmdline": null,
                    "file_contents_read": false,
                },
            }),
            process: proc,
            target_pid: None,
            wants_kill: false,
        })
    }
}

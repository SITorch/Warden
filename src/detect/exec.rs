//! exec checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge an in-kernel anonymous-EXEC or RWX `mprotect`/`mmap` transition (`T1055`/`T1620`).
    /// Never exempts by spoofable `comm` alone: requires a verified, non-deleted
    /// executable path inside a standard system/runtime directory.
    /// R36-T2-01: Shared trusted-host JIT RWX exemption check used consistently
    /// by `judge_mprotect` and `observe_taint_lineage`.
    pub(super) fn is_exempt_trusted_jit_mprotect(&self, e: &Event, proc: &ProcessInfo) -> bool {
        let is_file_mmap = e.filename == "mmap_file_rwx";
        let is_memfd_mmap = e.filename == "mmap_memfd_exec";
        // R45-T2-02: Fail closed when proc.cgroup is unreadable (None) so an
        // unattributed app/container JIT process never qualifies for host exemption.
        if is_file_mmap
            || is_memfd_mmap
            || proc.cgroup.is_none()
            || self.cfg.app.cgroup_contains.is_empty()
            || self.actor_in_app_cgroup(proc)
        {
            return false;
        }
        proc.exe.as_deref().is_some_and(|exe| {
            let cexe = canonicalize_lexical_path(exe);
            let in_trusted_dir = cexe.starts_with("/usr/bin/")
                || cexe.starts_with("/usr/lib/")
                || cexe.starts_with("/usr/local/bin/")
                || cexe.starts_with("/opt/")
                || cexe.starts_with("/snap/");
            if !in_trusted_dir {
                return false;
            }
            let base = basename(&cexe).to_ascii_lowercase();
            let is_jit = matches!(
                base.as_str(),
                "node" | "java" | "dotnet" | "chrome" | "firefox" | "pypy3" | "bun" | "deno"
            );
            let k_ino = e.actor_exe_file.map(|id| ExeIdentity {
                dev: id.dev,
                ino: id.ino,
            });
            is_jit && self.verify_trusted_host_actor(exe, proc.pid, proc.cgroup.as_deref(), k_ino)
        })
    }

    pub(super) fn judge_mprotect(&self, e: &Event) -> Option<Finding> {
        let proc = self.enrich(e);
        let rwx = (e.aux & 0x2) != 0;
        let is_anon_mmap = e.filename == "mmap_anon_rwx";
        let is_file_mmap = e.filename == "mmap_file_rwx";
        let is_memfd_mmap = e.filename == "mmap_memfd_exec";
        // R26-T2-01 / R36-T2-01: Shared trusted-JIT exemption helper used by both
        // `judge_mprotect` and `observe_taint_lineage`.
        if self.is_exempt_trusted_jit_mprotect(e, &proc) {
            return None;
        }
        let kind_label = if is_anon_mmap {
            "anonymous mmap RWX W^X violation"
        } else if is_file_mmap {
            "file-backed/memfd mmap RWX W^X violation"
        } else if is_memfd_mmap {
            "memfd/tmpfs/unlinked mmap PROT_EXEC"
        } else if rwx {
            "RWX W^X violation"
        } else {
            "anonymous PROT_EXEC"
        };
        let summary = format!(
            "in-memory executable protection ({kind_label}) by pid {} ({}) — reqprot=0x{:x}",
            proc.pid, proc.comm, e.aux
        );
        Some(Finding {
            source_ts_ns: e.ts_ns,
            event_type: FindingType::ProcessCreation,
            severity: if rwx {
                Severity::Critical
            } else {
                Severity::High
            },
            summary,
            detail: serde_json::json!({
                "reason": if rwx { "mprotect_rwx_violation" } else { "mprotect_anon_exec" },
                "memory_op": if is_anon_mmap {
                    "mmap_anon_rwx"
                } else if is_file_mmap {
                    "mmap_file_rwx"
                } else if is_memfd_mmap {
                    "mmap_memfd_exec"
                } else {
                    "mprotect"
                },
                "mitre_techniques": "T1055,T1620",
                "mprotect_reqprot": e.aux,
            }),
            process: proc,
            target_pid: None,
            wants_kill: false,
        })
    }
}

impl Detector {
    pub(super) fn judge_exec(&self, e: &Event) -> Option<Finding> {
        let proc = self.enrich(e);
        self.judge_exec_with(e, &proc)
    }

    /// The judging half of [`Self::judge_exec`], with the process evidence handed
    /// in rather than read from this host's `/proc`. Split out because the exe
    /// axis is the one W2K-15 moves onto and the test process's own exe is not a
    /// shell — without this seam the strongest identity would have been the only
    /// one no test could exercise.
    pub(super) fn judge_exec_with(&self, e: &Event, proc: &ProcessInfo) -> Option<Finding> {
        if self.process_engine.borrow().get_active(proc.pid).is_none() {
            let k_inode = e.actor_exe_file.map(|id| ExeInode {
                dev: id.dev,
                ino: id.ino,
            });
            let _ = self.process_engine.borrow_mut().upsert_process(
                proc,
                LifecycleTransition::Exec,
                k_inode,
                e.ts_ns,
            );
        }
        // The `(deleted)` suffix is stripped before matching so a fileless shell
        // is still recognised as a shell by name; `deleted_exe` below reports it
        // with the higher severity that outranks the name match.
        let exe = proc.exe.as_deref().map(exe_identity);
        let matched = self.shell_identity(e, exe);
        // RASA-032 + RC7-269: Honour kernel-stamped unlinked/memfd/ramfs/hugetlbfs
        // exec flags immediately so short-lived fileless executions never evade
        // detection when `/proc/<pid>/exe` disappears before enrich().
        let kernel_fileless = (e.aux
            & (crate::events::WARDEN_EXEC_F_UNLINKED
                | crate::events::WARDEN_EXEC_F_MEMFD
                | crate::events::WARDEN_EXEC_F_RAMFS
                | crate::events::WARDEN_EXEC_F_HUGETLB))
            != 0;
        let deleted_exe = self.cfg.exec_rules.flag_deleted_exe
            && (kernel_fileless
                || proc
                    .exe
                    .as_deref()
                    .map(|p| p.ends_with("(deleted)"))
                    .unwrap_or(false));

        // A configured app cgroup narrows both context rules to app-spawned
        // processes. With no app cgroup set, we can't attribute, so we stay quiet
        // on plain shells (they're normal on a dev box) and only escalate
        // deleted-exe — exactly as judge_connect/judge_creds/judge_file do with
        // an empty cgroup.
        let have_app_cgroup = !self.cfg.app.cgroup_contains.is_empty();
        let from_app = have_app_cgroup && self.actor_in_app_cgroup(proc);
        let shell_from_app = from_app && matched.is_some();
        let exec_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        let staged = if from_app && !self.exe_allowlisted_for_event(proc, exec_k_ino) {
            self.staged_in_untrusted_dir(e, exe)
        } else {
            None
        };
        let staged_from_app = staged.is_some();

        let threat = analyze_exec_behavior(proc, e.filename.as_str());
        let (canon_hops, _) = self.process_engine.borrow().ancestry(proc);
        let active_ancestors = &canon_hops;
        let cloud_ai = analyze_cloud_ai_threat(proc, active_ancestors).or_else(|| {
            self.recon_burst
                .borrow_mut()
                .observe_exec(proc, active_ancestors, e.ts_ns)
        });
        let recovery_wipe = analyze_recovery_inhibition(proc);
        let custom_rule =
            self.rule_engine
                .borrow()
                .evaluate(FindingType::ProcessCreation, proc, None);
        let cmdline_domains = proc
            .cmdline
            .as_deref()
            .map(extract_domains_from_cmdline)
            .unwrap_or_default();
        // RC7-271: Evaluate ALL cmdline domains and keep the highest-severity hit
        // across both IoC domain matching and DGA/tunneling behavioral signals.
        let ioc_domain_hit = cmdline_domains
            .iter()
            .filter_map(|d| self.ioc_engine.borrow().match_domain(d))
            .max_by_key(|m| m.severity);
        let mut cmdline_dns_threat: Option<crate::dpi_meta::DpiIntelAlert> = None;
        for d in &cmdline_domains {
            if let Some(alert) = self
                .dpi_engine
                .borrow_mut()
                .observe_cmdline_domain(proc, d, e.ts_ns)
            {
                if cmdline_dns_threat
                    .as_ref()
                    .is_none_or(|prev| alert.severity > prev.severity)
                {
                    cmdline_dns_threat = Some(alert);
                }
            }
        }
        // Binary provenance lineage correlation consumes only verified names:
        // natural hop exe basenames or explicit synthetic placeholders, never
        // the spoofable `comm` of a natural hop.
        let ancestor_comms: Vec<String> = active_ancestors
            .iter()
            .filter_map(|h| h.verified_name().map(str::to_string))
            .collect();
        let (prov_rec, prov_alert) =
            self.provenance
                .borrow_mut()
                .evaluate_execution(proc, &ancestor_comms, self.self_pid);
        let ioc_sha256_hit = prov_rec
            .as_ref()
            .and_then(|pr| pr.sha256.as_deref())
            .and_then(|digest| self.ioc_engine.borrow().match_sha256(digest));
        let exec_anomaly = self.anomaly.borrow_mut().observe_event(proc, true, e.ts_ns);
        let lineage_alert = classify_lineage_hops(proc, active_ancestors);

        if !shell_from_app
            && !staged_from_app
            && !deleted_exe
            && !threat.is_suspicious()
            && cloud_ai.is_none()
            && recovery_wipe.is_none()
            && custom_rule.is_none()
            && ioc_domain_hit.is_none()
            && ioc_sha256_hit.is_none()
            && cmdline_dns_threat.is_none()
            && prov_alert.is_none()
            && lineage_alert.is_none()
            && exec_anomaly.is_none()
        {
            return None;
        }

        // W8-M71: Collect all triggered exec signals into a candidate list, pick the
        // highest-(severity, specificity) winner so Critical signals are never
        // downgraded by lower-severity shell/staging rules, OR `wants_kill` across
        // all triggered candidates, and record secondary reasons in `detail`.
        let mut candidates: Vec<(Severity, u8, String, &str, bool)> = Vec::new();
        if deleted_exe {
            candidates.push((
                Severity::Critical,
                100,
                format!(
                    "fileless execution: pid {} ({}) runs a binary deleted from disk",
                    proc.pid, proc.comm
                ),
                "deleted_exe",
                self.cfg.respond.kill_reverse_shell,
            ));
        }
        if let Some(ref hash_hit) = ioc_sha256_hit {
            candidates.push((
                hash_hit.severity,
                95,
                format!(
                    "threat-intel binary SHA-256 IoC ({}): pid {} ({}) matched {} ({})",
                    hash_hit.mitre_technique,
                    proc.pid,
                    proc.comm,
                    hash_hit.threat_actor,
                    &hash_hit.indicator[..12.min(hash_hit.indicator.len())]
                ),
                "ioc_sha256_match",
                false,
            ));
        }
        if let Some(ref pa) = prov_alert {
            candidates.push((
                pa.severity,
                90,
                format!(
                    "binary provenance threat ({}): pid {} ({}) — {}",
                    pa.mitre_technique, proc.pid, proc.comm, pa.summary
                ),
                pa.kind,
                false,
            ));
        }
        if let Some(ref rw) = recovery_wipe {
            candidates.push((
                rw.severity,
                88,
                format!(
                    "backup/recovery destruction ({}): pid {} ({}) — {}",
                    rw.mitre_technique, proc.pid, proc.comm, rw.summary
                ),
                rw.indicator,
                false,
            ));
        }
        if let Some(ref ca) = cloud_ai {
            candidates.push((
                ca.severity,
                86,
                format!(
                    "cloud/AI-agent threat ({}): pid {} ({}) — {}",
                    ca.mitre_technique, proc.pid, proc.comm, ca.summary
                ),
                ca.id,
                false,
            ));
        }
        if let Some(ref ioc_m) = ioc_domain_hit {
            candidates.push((
                ioc_m.severity,
                84,
                format!(
                    "threat-intel domain IoC ({}): pid {} ({}) referenced {} ({})",
                    ioc_m.mitre_technique, proc.pid, proc.comm, ioc_m.indicator, ioc_m.threat_actor
                ),
                "ioc_domain_match",
                false,
            ));
        }
        if let Some(ref rule_m) = custom_rule {
            candidates.push((
                rule_m.severity,
                82,
                format!(
                    "custom rule {} ({}): pid {} ({}) — {}",
                    rule_m.rule_id, rule_m.mitre_technique, proc.pid, proc.comm, rule_m.rule_name
                ),
                "custom_rule_match",
                false,
            ));
        }
        if let Some(primary) = threat.primary_signal() {
            candidates.push((
                primary.severity,
                80,
                format!(
                    "advanced behavioral threat ({}): pid {} ({}) — {}",
                    primary.mitre_technique, proc.pid, proc.comm, primary.summary
                ),
                primary.id,
                false,
            ));
        }
        if shell_from_app {
            candidates.push((
                Severity::High,
                75,
                format!(
                    "app-context shell spawn: {} (pid {}) exec'd inside the application",
                    proc.comm, proc.pid
                ),
                "shell_in_app_cgroup",
                self.cfg.respond.kill_reverse_shell,
            ));
        }
        if staged_from_app {
            let path = staged.unwrap_or(e.filename.as_str());
            candidates.push((
                Severity::Medium,
                70,
                format!(
                    "app-context exec from a staging area: pid {} ({}) ran {path} from a \
                     location any local user can write into",
                    proc.pid, proc.comm
                ),
                "untrusted_exe_location",
                false,
            ));
        }
        if let Some(ref dns_sig) = cmdline_dns_threat {
            candidates.push((
                dns_sig.severity,
                65,
                format!(
                    "DGA/DNS-tunneling domain in command line ({}): pid {} ({}) — {} ({})",
                    dns_sig.mitre_technique,
                    proc.pid,
                    proc.comm,
                    dns_sig.summary,
                    dns_sig.domain.as_deref().unwrap_or("unknown")
                ),
                dns_sig.kind,
                false,
            ));
        }
        if let Some(ref lin_al) = lineage_alert {
            candidates.push((
                Severity::High,
                60,
                format!(
                    "suspicious multi-hop service lineage ({}): pid {} ({}) spawned under {} (depth {})",
                    lin_al.mitre_technique, proc.pid, proc.comm, lin_al.root_service, lin_al.depth
                ),
                lin_al.pattern,
                false,
            ));
        }
        if let Some(ref anom) = exec_anomaly {
            candidates.push((
                anom.severity,
                50,
                format!(
                    "behavioral baseline anomaly ({}): pid {} ({}) — {}",
                    anom.mitre_technique, proc.pid, proc.comm, anom.summary
                ),
                anom.kind,
                false,
            ));
        }
        if candidates.is_empty() {
            return None;
        }
        let wants_kill = candidates.iter().any(|c| c.4);
        let winner_idx = candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, c)| (c.0, c.1))
            .map(|(i, _)| i)
            .unwrap_or(0);
        let secondary_reasons: Vec<&str> = candidates
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != winner_idx)
            .map(|(_, c)| c.3)
            .collect();
        let (mut severity, _, summary, reason, _) = candidates.swap_remove(winner_idx);

        if let Some(threat_sev) = threat.max_severity {
            if threat_sev > severity {
                severity = threat_sev;
            }
        }

        let mut detail = serde_json::json!({
            "reason": reason,
            "filename": e.filename,
            "in_app_cgroup": from_app,
        });
        if !secondary_reasons.is_empty() {
            detail["secondary_reasons"] = serde_json::json!(secondary_reasons);
        }
        if let Some((matched_by, name)) = matched {
            detail["matched_by"] = serde_json::json!(matched_by);
            detail["matched_name"] = serde_json::json!(name);
        }
        if let Some(path) = staged {
            detail["staged_path"] = serde_json::json!(path);
        }
        if let Some(ref pr) = prov_rec {
            detail["binary_trust_tier"] = serde_json::json!(pr.trust_tier.as_str());
            detail["ima_status"] = serde_json::json!(pr.ima_status.as_str());
            detail["fs_verity_enabled"] =
                serde_json::json!(pr.fs_verity == FsVerityStatus::Enabled);
            if let Some(ref h) = pr.sha256 {
                detail["exe_sha256"] = serde_json::json!(h);
            }
            if let Some(ref bid) = pr.elf_build_id {
                detail["elf_build_id"] = serde_json::json!(bid);
            }
            if let Some(ref pkg) = pr.package_owner {
                detail["package_owner"] = serde_json::json!(pkg);
            }
        }
        if let Some(ref pa) = prov_alert {
            detail["provenance_lineage_risk"] = serde_json::json!(pa.lineage_risk);
            if let Some(obj) = detail.as_object_mut() {
                merge_mitre_technique(obj, pa.mitre_technique);
            }
        }
        if let Some(obj) = detail.as_object_mut() {
            if let Some(ref hash_hit) = ioc_sha256_hit {
                obj.insert("ioc_match".to_string(), serde_json::json!(hash_hit));
                merge_mitre_technique(obj, &hash_hit.mitre_technique);
            }
            if let Some(ref ioc_m) = ioc_domain_hit {
                merge_mitre_technique(obj, &ioc_m.mitre_technique);
            }
            if let Some(ref rw) = recovery_wipe {
                merge_mitre_technique(obj, rw.mitre_technique);
            }
            if let Some(ref ca) = cloud_ai {
                merge_mitre_technique(obj, ca.mitre_technique);
            }
            if let Some(ref rule_m) = custom_rule {
                obj.insert(
                    "custom_rule_id".to_string(),
                    serde_json::json!(rule_m.rule_id),
                );
                merge_mitre_technique(obj, &rule_m.mitre_technique);
            }
            for sig in &threat.signals {
                merge_mitre_technique(obj, sig.mitre_technique);
            }
            if let Some(ref dns_sig) = cmdline_dns_threat {
                merge_mitre_technique(obj, dns_sig.mitre_technique);
            }
            if let Some(ref lin_al) = lineage_alert {
                merge_mitre_technique(obj, lin_al.mitre_technique);
            }
            if let Some(ref anom) = exec_anomaly {
                merge_mitre_technique(obj, anom.mitre_technique);
            }
        }
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::ProcessCreation,
            severity,
            summary,
            detail,
            process: proc.clone(),
            target_pid: None,
            wants_kill,
        })
    }

    pub(super) fn judge_signal(&self, e: &Event) -> Option<Finding> {
        // A supervisor signalling the process it spawned is terminating its own
        // child — systemd restarting a unit, Docker reaping a timed-out
        // healthcheck, a pool parent recycling a worker. The kernel answers
        // "is the sender the victim's real parent?" at the hook, the only moment
        // both tasks still exist; the tripwire's threat is a signal from OUTSIDE
        // the process tree. Silencing this also keeps an armed responder from
        // killing the supervisor (e.g. containerd-shim) over a routine restart.
        if e.signal_from_parent {
            return None;
        }
        // Otherwise a signal aimed at a protected pid is only *emitted* by the
        // kernel when the target is protected — so reaching here means some process
        // signalled a protected pid. Whether it aimed at someone else (an attack) or
        // at its own process (a death) is decided below; an outside lethal signal is
        // critical.
        //
        // "Protected" here is the kernel's pid-keyed claim, so it is checked
        // against the start time the map was written with first (W2K-10): a
        // recycled number aimed at something innocent is not a takedown.
        if !self.target_is_protected(e.target_pid) {
            return None;
        }
        let proc = self.enrich(e);
        let sig = e.aux;
        // The responder's arm list. W2K-36 left this five-number list exactly as it
        // found it, even though the severity table below is now wider: whether
        // SIGINT or SIGHUP should also be able to kill a process is a posture
        // decision the owner makes, not a defect this stage fixes. See W2K-42.
        let arming = matches!(
            sig as i32,
            libc::SIGKILL | libc::SIGTERM | libc::SIGSTOP | libc::SIGQUIT | libc::SIGABRT
        );
        // W2K-04 — the two things the kernel only tells us at the hook.
        //
        // `signal_delivery` is the si_code class: which call aimed the signal. It is
        // evidence, not a verdict input, and it matters because the shapes differ:
        // `kill(2)` is a command, `sigqueue(3)` is a program with a payload, and `tkill`
        // is also how `raise()`/`abort()` deliver. Userspace cannot reconstruct any of
        // it later — the siginfo is gone. The three classes whose names describe a
        // kernel mechanism (`timer_claimed`, `mqueue_claimed`, `sigio_claimed`) describe
        // a number a SENDER chose instead: -2, -3 and -5 are not reserved to the kernel,
        // and for two of the three the kernel's own delivery demonstrably skips this
        // hook — timer expiry goes through `posixtimer_send_sigqueue()` and fasync
        // through `send_sigio_to_task()` → `do_send_sig_info()`, neither of which calls
        // `check_kill_permission()` (and no kernel caller using `send_sig_info()` does
        // either). A record naming a mechanism can therefore not be attributed to it.
        // Reading one is a lead worth chasing, not proof of a timer.
        //
        // What the class is NOT is a way to tell a kernel-generated signal apart: no
        // kernel-generated signal reaches this sensor at all. `check_kill_permission()`
        // in kernel/signal.c returns before calling the LSM hook unless
        // `si_fromuser(info)` holds, and that means `si_code <= 0`
        // (SI_FROMUSER in uapi/asm-generic/siginfo.h). So a protected process that
        // takes a SIGSEGV/SIGBUS/SIGFPE produces no SIGNAL record, and the OOM
        // killer's SEND_SIG_PRIV is filtered by the sentinel test in the hook itself.
        // The audit's premise for W2K-04 was half wrong, and the header says so with
        // its sources; what is left to fix is the case that really does arrive —
        // below.
        let delivery = e.signal_delivery.unwrap_or(SignalDelivery::User);
        // The reachable misjudgement: the victim aimed the blow at ITSELF. A Rust
        // panic in the signer aborts, glibc's abort() tgkill-s its own thread group,
        // and a process can `kill(getpid(), SIGTERM)` just as easily as anyone else —
        // so a protected process on its way out is recorded with actor == target. That
        // is a death worth reporting and a bad reason to arm a responder: the pid is
        // already going, and killing a recycled number afterwards hits whatever lives
        // there next. Severity drops to Medium and the kill request is withheld; the
        // finding itself is never silenced, because whatever made the guardian abort is
        // exactly what an operator wants to see.
        //
        // An external actor is unaffected: `actor_pid` is the sender's tgid measured
        // in the same namespace as `target_pid`, so no one but the victim's own
        // process can produce this shape — including a privileged one.
        //
        // One exception, and it is the kernel's fault rather than the sender's: the
        // usbfs completion path calls this hook from whatever context took the
        // completion (`kill_pid_usb_asyncio`), so on an SI_ASYNCIO-shaped record the
        // actor may name no sender at all and `actor == target` is an accident of
        // which CPU ran. That class therefore cannot prove self-termination, and an
        // attacker naming -4 in `rt_sigqueueinfo` gets the same conservative answer.
        let self_directed = e.actor_pid == e.target_pid && delivery.actor_names_the_sender();
        // Warden installs SIGHUP -> reload and SIGTERM/SIGINT -> orderly shutdown in
        // main's signal block. A SIGHUP at the agent's own pid therefore does not stop
        // the sensor; it is the documented reload path. Nobody else's handler set is
        // knowable from a hook record, so this stays restricted to the one target whose
        // handlers this binary can state.
        let own_reload =
            !self_directed && sig as i32 == libc::SIGHUP && e.target_pid == self.self_pid;
        // The second authorized sender, and the one W2K-36 was about: pid 1. The hook
        // read the sender's tgid out of its task struct, so no other process can wear
        // that number, and what reaches a protected pid from pid 1 with a userspace
        // siginfo is the service manager stopping or reloading a unit — including the
        // shape the parent exemption cannot cover, where the protected process sits in
        // the unit's cgroup but is not pid 1's own child.
        let init_controlled = !self_directed && e.actor_pid == 1;
        // Severity now follows what the number DOES, with the two identities above
        // taken off the table. An outside signal whose default action is to terminate or
        // freeze the target is a takedown attempt at Critical; a number the kernel would
        // ignore or use to resume a stopped task is not a blow at all, and is Info
        // rather than silence so the operator still sees who poked the guardian.
        let effect = signal_effect(sig);
        let severity = if self_directed {
            Severity::Medium
        } else if own_reload || init_controlled {
            Severity::Low
        } else if effect.stops_the_target() {
            Severity::Critical
        } else {
            Severity::Info
        };
        // W2K-36 and W2K-41 asked for the same thing: keep the record, say WHY it is
        // what it says. `reason` is the machine-readable verdict and `authorization`
        // is the human-readable basis, spelled from what this host could verify — the
        // pid the kernel read off the sender's own task, and the executable the kernel
        // read off /proc. A comm alone never earns a demotion.
        let (reason, authorization) = if self_directed {
            (
                "self_termination",
                format!(
                    "the sender and the target are the same process; {}",
                    identity_note(&proc)
                ),
            )
        } else if own_reload {
            (
                "own_reload_path",
                format!(
                    "SIGHUP at Warden's own pid, whose handler reloads the config instead of \
                     stopping the sensor; {}",
                    identity_note(&proc)
                ),
            )
        } else if init_controlled {
            (
                "service_control",
                format!(
                    "sent by pid 1, the service manager that owns this unit's cgroup; {}",
                    identity_note(&proc)
                ),
            )
        } else {
            (
                if effect.stops_the_target() {
                    "unauthorized_signal"
                } else {
                    "inert_signal"
                },
                format!("no authorization basis found; {}", identity_note(&proc)),
            )
        };
        // The backend stores detail values truncated at its own cap; clamping here keeps
        // the sentence whole rather than cut mid-word.
        let authorization: String = authorization.chars().take(500).collect();
        let summary = if self_directed {
            format!(
                "protected pid {} aimed {} at itself via {} — a self-termination, not an outside \
                 takedown",
                e.target_pid,
                signal_name(sig),
                delivery.as_str()
            )
        } else if init_controlled {
            format!(
                "service control: pid 1 ({}) sent {} to protected pid {} via {} — unit teardown, \
                 not an outside takedown",
                proc.comm,
                signal_name(sig),
                e.target_pid,
                delivery.as_str()
            )
        } else if own_reload {
            format!(
                "reload: pid {} ({}) sent {} to Warden's own pid {} via {} — the handler reloads \
                 the config",
                proc.pid,
                proc.comm,
                signal_name(sig),
                e.target_pid,
                delivery.as_str()
            )
        } else if effect.stops_the_target() {
            format!(
                "takedown attempt: pid {} ({}) sent {} to protected pid {} via {}",
                proc.pid,
                proc.comm,
                signal_name(sig),
                e.target_pid,
                delivery.as_str()
            )
        } else {
            format!(
                "control traffic: pid {} ({}) sent {} to protected pid {} via {} — a signal the \
                 kernel would not act on",
                proc.pid,
                proc.comm,
                signal_name(sig),
                e.target_pid,
                delivery.as_str()
            )
        };
        // `endpoint:self_tamper` is the only host slot WardenCloud's allowlist accepts for
        // a signal against a protected pid, so every verdict travels inside the record:
        // the severity alone cannot distinguish a crash from a `kill -9`, and a summary
        // alone cannot say who was allowed to send it.
        let detail = serde_json::json!({
            "signal": signal_name(sig),
            "signal_num": sig,
            "target_pid": e.target_pid,
            "delivery": delivery.as_str(),
            "signal_effect": effect.as_str(),
            "reason": reason,
            "authorization": authorization,
        });
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::SelfTamper,
            severity,
            summary,
            detail,
            process: proc,
            target_pid: Some(e.target_pid),
            // The counter-kill stays gated on the five numbers it has always been armed
            // for, and now also refuses the two senders with an authorization basis:
            // nothing here widens what enforcement may do, only what it claims.
            //
            // `!own_reload` is redundant today and kept on purpose: the class is only
            // reachable for SIGHUP, and SIGHUP is not one of the five armed numbers, so
            // no signal can both be a reload request and ask for a kill. It becomes
            // load-bearing the moment W2K-42 widens the list, which is exactly why
            // `the_responders_arm_list_is_exactly_the_five_numbers_it_has_always_been`
            // pins the list rather than leaving it to be noticed later.
            wants_kill: !self_directed
                && !own_reload
                && !init_controlled
                && arming
                && self.cfg.respond.kill_takedown_attacker,
        })
    }

    /// Judge a ptrace of a protected pid. The kernel LSM hook
    /// `security_ptrace_access_check` fires for TWO distinct classes, told apart
    /// solely by the `mode` bits it carries (recorded in `e.aux`):
    ///   * PTRACE_MODE_ATTACH (0x02) — a real attach / inject / cross-process
    ///     memory access: PTRACE_ATTACH, PTRACE_SEIZE, process_vm_readv/writev,
    ///     open(/proc/<pid>/mem). This is the T7/T8 inspect-and-inject signal the
    ///     sensor exists for (in-memory key theft, code injection into the signer).
    ///   * PTRACE_MODE_READ (0x01, no 0x02) — a /proc metadata read:
    ///     /proc/<pid>/maps, environ, fd, stat. fuser/journald/systemd do this
    ///     constantly to attribute files and supervise pids, which is what flooded
    ///     the live journal with 192 benign High "inspection attempt" lines.
    ///
    /// So: an ATTACH always fires High (the headline threat). A pure READ fires
    /// only when the actor is NOT a known benign scanner — then at Medium, because
    /// a READ of the protected process's /proc/<pid>/environ or maps by an unknown
    /// actor is credential-recon worth surfacing, but a lower tier than injection.
    /// Benign scanners (`ptrace_rules.benign_reader_comms`) reading /proc are
    /// silent. The kernel stays a dumb recorder; the mode+actor policy lives here,
    /// mirroring judge_creds (expected_privilege_comms) and judge_bpf (allow_loaders).
    ///
    /// W2K-41 added the third tier, and it is deliberately a demotion rather than a
    /// suppression: a READ whose reader's executable AND cgroup both resolved, with
    /// `[app] cgroup_contains` configured, and which is not inside the application's own
    /// cgroup, records at Info. The record still ships, so a host that turns out to have
    /// been probed can be replayed; what changed is only how loudly it is called. A name
    /// in `benign_reader_comms` buys silence and can be extended by anyone who renames a
    /// binary to `ps`, which is why the tier below needs evidence a process cannot choose.
    pub(super) fn judge_ptrace(&self, e: &Event) -> Option<Finding> {
        const PTRACE_MODE_ATTACH: u32 = 0x02;
        let is_attach = e.aux & PTRACE_MODE_ATTACH != 0;

        // The guardian supervising the processes it protects is not an intrusion.
        // Only READs from the verified live daemon identity are exempt: an ATTACH
        // or a reused-PID / impersonated actor still surfaces (RASA-006).
        let ptrace_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        let ptrace_actor_st = self.process_engine.borrow().starttime_of_pid(e.actor_pid);
        if !is_attach
            && self.is_verified_self_actor(e.actor_pid, ptrace_actor_st, None, ptrace_k_ino)
        {
            return None;
        }
        // W2K-10: same pid-keyed caveat as the signal path — the kernel fires for
        // the *number*, so confirm the number still belongs to a protected
        // process before calling this an inspection attempt.
        if !self.target_is_protected(e.target_pid) {
            return None;
        }
        let proc = self.enrich(e);
        if !is_attach
            && self.is_verified_self_actor(
                e.actor_pid,
                proc.starttime,
                proc.exe.as_deref(),
                ptrace_k_ino,
            )
        {
            return None;
        }

        // Read-only /proc introspection is silent for routine readers (scanner
        // daemons walking /proc, the container runtime joining namespaces); any
        // other actor reading the protected process surfaces at Medium as recon.
        if !is_attach && self.benign_reader_for_proc(&e.comm, &proc, ptrace_k_ino) {
            return None;
        }

        // W2K-41: a READ is not something to silence by name without a trust argument,
        // but it is not the same event as an ATTACH either. The lowest tier is earned by
        // four facts, each of which the kernel rather than the process supplied: the
        // reader's executable resolved, its cgroup resolved, the operator declared which
        // cgroup is the application, and the reader is NOT inside it. A reader inside the
        // app's own cgroup is the application poking at its neighbour and stays where it
        // was; so does any reader whose identity could not be read, because "unreadable"
        // is not evidence of good behaviour.
        let reader_verified = proc.exe.is_some()
            && proc.cgroup.is_some()
            && !self.cfg.app.cgroup_contains.is_empty()
            && !self.actor_in_app_cgroup(&proc)
            && !proc.exe.as_deref().is_some_and(is_staging_or_ephemeral_exe);
        let (reason, note) = if is_attach {
            (
                "ptrace_attach",
                "an attach/inject request is never excused by who sent it",
            )
        } else if reader_verified {
            (
                "verified_external_reader",
                "the reader's executable and cgroup both resolved, and it is not inside the \
                 application's own cgroup",
            )
        } else if proc.exe.is_none() || proc.cgroup.is_none() {
            (
                "unverified_reader",
                "the reader's identity could not be read, which is not evidence of good \
                 behaviour",
            )
        } else if self.actor_in_app_cgroup(&proc) {
            (
                "in_app_reader",
                "the reader sits inside the application's own cgroup",
            )
        } else {
            (
                "app_cgroup_unconfigured",
                "[app] cgroup_contains is empty, so no reader can be shown to be outside the \
                 application",
            )
        };
        let authorization: String = format!("{note}; {}", identity_note(&proc))
            .chars()
            .take(500)
            .collect();
        // The demotion is a READ-only thing. An ATTACH earns High whatever its reader's
        // identity says, and must not be worded as routine observation on the way.
        let routine_read = reader_verified && !is_attach;
        let severity = if is_attach {
            Severity::High
        } else if routine_read {
            Severity::Info
        } else {
            Severity::Medium
        };
        let verb = if is_attach { "attach to" } else { "read" };
        let summary = if routine_read {
            format!(
                "routine observation: pid {} ({}) read protected pid {} through /proc",
                proc.pid, proc.comm, e.target_pid
            )
        } else {
            format!(
                "inspection attempt: pid {} ({}) tried to {} protected pid {}",
                proc.pid, proc.comm, verb, e.target_pid
            )
        };
        let (target_comm, target_exe) = self
            .process_engine
            .borrow()
            .get_active(e.target_pid)
            .map(|c| (Some(c.comm.clone()), c.exe.clone()))
            .unwrap_or_else(|| {
                let tc = if e.target_pid == self.self_pid {
                    Some("warden".to_string())
                } else {
                    None
                };
                (tc, self.proc_reader.exe(e.target_pid))
            });
        let mut ptrace_detail = serde_json::json!({
            "ptrace_mode": e.aux,
            "is_attach": is_attach,
            "target_pid": e.target_pid,
            "reason": reason,
            "authorization": authorization,
        });
        if let Some(tc) = target_comm {
            ptrace_detail["target_comm"] = serde_json::json!(tc);
        }
        if let Some(te) = target_exe {
            ptrace_detail["target_exe"] = serde_json::json!(te);
        }
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::SelfTamper,
            severity,
            summary,
            detail: ptrace_detail,
            process: proc,
            target_pid: Some(e.target_pid),
            // Only a real attach is a takedown candidate; a /proc read never kills.
            wants_kill: is_attach && self.cfg.respond.kill_takedown_attacker,
        })
    }
}

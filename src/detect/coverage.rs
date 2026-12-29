//! coverage checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// WZ-11: Live runtime integration for `IoUringBehavioralGuard`,
    /// `RansomwareBehaviorEngine`, and `analyze_credential_abuse`.
    pub(super) fn evaluate_coverage_upgrade(
        &self,
        e: &Event,
        exit_anchor: Option<u64>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if e.kind == Kind::ProcFork {
            // RC7-253: Propagate io_uring ring-holder state across fork/clone so child
            // processes inheriting a ring FD keep post-ring RWX/C2 correlation.
            if e.target_pid > 1 {
                let pe = self.process_engine.borrow();
                if let Some(parent_st) = pe.starttime_of_pid(e.actor_pid) {
                    let child_rec = pe.get_active(e.target_pid);
                    let child_st = child_rec
                        .and_then(|r| r.key.starttime())
                        .or_else(|| self.proc_reader.starttime(e.target_pid))
                        .unwrap_or(e.ts_ns);
                    let child_exe = child_rec.and_then(|r| r.exe.as_deref());
                    self.io_uring_guard.borrow_mut().on_fork(
                        e.actor_pid,
                        parent_st,
                        e.target_pid,
                        child_st,
                        child_exe,
                        e.ts_ns,
                    );
                }
            }
            return findings;
        }
        if matches!(e.kind, Kind::ConnectResult | Kind::Flow) {
            return findings;
        }
        if e.kind == Kind::ProcExit {
            let resolved_starttime = exit_anchor.or_else(|| {
                self.process_engine
                    .borrow()
                    .get_active(e.actor_pid)
                    .and_then(|r| r.key.starttime())
            });
            self.io_uring_guard
                .borrow_mut()
                .on_exit(e.actor_pid, resolved_starttime);
            self.dpi_engine
                .borrow_mut()
                .on_proc_exit(e.actor_pid, resolved_starttime);
            // Reclaim exited PID entries across bounded stateful engines with
            // (pid, starttime) anchoring so dead short-lived PIDs neither bloat
            // RAM nor evict live actors.
            // R22-T2-07: On anchored exit, only evict the matching (pid, st) anchor.
            match resolved_starttime {
                Some(st) => {
                    let mut pe = self.proc_evidence.borrow_mut();
                    pe.remove(&(e.actor_pid, st));
                    let mut pt = self.provenance_tier_cache.borrow_mut();
                    pt.remove(&(e.actor_pid, st));
                }
                None => {
                    self.proc_evidence
                        .borrow_mut()
                        .retain(|(pid, _), _| *pid != e.actor_pid);
                    self.provenance_tier_cache
                        .borrow_mut()
                        .retain(|(pid, _), _| *pid != e.actor_pid);
                }
            }
            let same_anchor = resolved_starttime.is_none()
                || self.file_burst_anchors.borrow().get(&e.actor_pid).copied()
                    == resolved_starttime;
            if same_anchor {
                self.file_bursts.borrow_mut().remove(&e.actor_pid);
                self.file_burst_anchors.borrow_mut().remove(&e.actor_pid);
            }
            self.ransomware
                .borrow_mut()
                .on_exit(e.actor_pid, resolved_starttime);
            self.ransomware_behavior
                .borrow_mut()
                .on_exit(e.actor_pid, resolved_starttime);
            self.exfil_correlator
                .borrow_mut()
                .on_exit(e.actor_pid, resolved_starttime);
            self.unknown_malware
                .borrow_mut()
                .on_exit(e.actor_pid, resolved_starttime);
            return findings;
        }
        let proc = self.enrich(e);
        // W8-L10: Avoid conflating distinct unreadable-`/proc` processes under a
        // shared `(pid, 0)` key: fall back to the cached canonical starttime from
        // `process_engine`, and if still unavailable use a per-event high-bit key
        // so unrelated `None`-starttime processes never merge state.
        let resolved_starttime = proc.starttime.or_else(|| {
            self.process_engine
                .borrow()
                .get_active(e.actor_pid)
                .and_then(|r| r.key.starttime())
        });
        let starttime = resolved_starttime.unwrap_or_else(|| {
            // W8-L10: Derive a deterministic high-bit fallback key from
            // (ppid, uid, comm, exe) so distinct unreadable-`/proc` processes
            // never conflate under `(pid, 0)` while same-process events still correlate.
            let mut h: u64 = 0xcbf29ce484222325;
            for b in proc
                .ppid
                .to_le_bytes()
                .into_iter()
                .chain(proc.uid.to_le_bytes())
                .chain(proc.comm.as_bytes().iter().copied())
                .chain(proc.exe.as_deref().unwrap_or("").as_bytes().iter().copied())
            {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            (1u64 << 63) | (h & 0x7fff_ffff_ffff_ffff)
        });
        let exe_opt = proc.exe.as_deref();
        let mut high_entropy_or_multidir = false;
        let mut persistence_or_cred = false;

        match e.kind {
            Kind::BpfLoad if e.filename == "io_uring_create" => {
                if let Some(esc) = self
                    .io_uring_guard
                    .borrow_mut()
                    .record_ring_create_with_flags(
                        e.actor_pid,
                        starttime,
                        exe_opt,
                        e.aux,
                        e.bpf_prog_type.unwrap_or(0),
                        e.ts_ns,
                    )
                {
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::BpfLoad,
                        severity: esc.severity,
                        summary: esc.summary,
                        detail: serde_json::json!({
                            "reason": esc.reason,
                            "mitre_techniques": esc.mitre,
                            "total_rings": esc.total_rings,
                            "engine": "io_uring_behavioral_guard",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
            }
            Kind::BpfLoad if e.filename == "io_uring_fd_receive" => {
                if let Some(esc) = self.io_uring_guard.borrow_mut().record_fd_receive(
                    e.actor_pid,
                    starttime,
                    exe_opt,
                    e.ts_ns,
                ) {
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::BpfLoad,
                        severity: esc.severity,
                        summary: esc.summary,
                        detail: serde_json::json!({
                            "reason": esc.reason,
                            "mitre_techniques": esc.mitre,
                            "total_rings": esc.total_rings,
                            "engine": "io_uring_behavioral_guard",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
            }
            Kind::Mprotect | Kind::Connect => {
                let is_rwx = e.kind == Kind::Mprotect;
                let is_ext_connect = e.kind == Kind::Connect
                    && e.dest.as_deref().is_some_and(|d| {
                        crate::detect::split_ip_port(d)
                            .0
                            .as_deref()
                            .and_then(crate::net_canon::parse_canonical_ip)
                            .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
                    });
                if let Some(esc) = self.io_uring_guard.borrow_mut().record_post_ring_activity(
                    e.actor_pid,
                    starttime,
                    is_rwx,
                    is_ext_connect,
                ) {
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::BpfLoad,
                        severity: esc.severity,
                        summary: esc.summary,
                        detail: serde_json::json!({
                            "reason": esc.reason,
                            "mitre_techniques": esc.mitre,
                            "total_rings": esc.total_rings,
                            "engine": "io_uring_behavioral_guard",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
            }
            Kind::File | Kind::Service if !e.filename.is_empty() => {
                // D4: skip the behavioural engines for the daemon's own state
                // writes (same narrow pid+state-dir guard as `judge_file`).
                if e.actor_pid == self.self_pid && self.is_own_state_path(&e.filename) {
                    return findings;
                }
                // W8-M55: Enforce [service_rules].allow_paths consistently for Kind::Service
                // and NEVER decode Kind::Service e.aux via FileOp::from_u32 (ServiceOp::Create == 1 == FileOp::Rename!).
                if e.kind == Kind::Service
                    && self
                        .cfg
                        .service_rules
                        .allow_paths
                        .iter()
                        .any(|p| has_path_prefix(&e.filename, p))
                {
                    return findings;
                }
                let (is_rename, is_unlink) = if e.kind == Kind::File {
                    let op = FileOp::from_u32(e.aux);
                    (
                        matches!(op, Some(FileOp::Rename)),
                        matches!(op, Some(FileOp::Unlink)),
                    )
                } else {
                    (false, false)
                };
                if e.kind == Kind::Service {
                    persistence_or_cred = true;
                }
                // Content-level & rename/symlink persistence blind-spot closers (Stage 2)
                if is_rename {
                    if let Some(pf) =
                        crate::blind_spots::classify_rename_into_persistence("", &e.filename)
                    {
                        persistence_or_cred = true;
                        findings.push(Finding {
                            source_ts_ns: e.ts_ns,
                            event_type: FindingType::PersistenceChain,
                            severity: pf.severity,
                            summary: pf.summary,
                            detail: serde_json::json!({
                                "reason": pf.kind,
                                "mitre": pf.mitre,
                                "filename": e.filename,
                                "matched_tags": pf.matched_tags,
                                "engine": "persistence_content_inspector",
                            }),
                            process: proc.clone(),
                            target_pid: None,
                            wants_kill: false,
                        });
                    }
                }
                // W8-M56: Strictly gate persistence content inspection on opt-in
                // `service_rules.inspect_content_safe` and record truncation status.
                const PERSIST_INSPECT_CAP: usize = 64 * 1024;
                if self.cfg.service_rules.inspect_content_safe
                    && !is_unlink
                    && crate::blind_spots::is_persistence_artifact_path(&e.filename)
                {
                    if let Some(bytes) = crate::blind_spots::read_bounded_regular_nofollow(
                        &e.filename,
                        PERSIST_INSPECT_CAP + 1,
                    ) {
                        let content_truncated = bytes.len() > PERSIST_INSPECT_CAP;
                        let view = if content_truncated {
                            &bytes[..PERSIST_INSPECT_CAP]
                        } else {
                            &bytes[..]
                        };
                        if let Some(pf) =
                            crate::blind_spots::inspect_persistence_content_safe(&e.filename, view)
                        {
                            persistence_or_cred = true;
                            findings.push(Finding {
                                source_ts_ns: e.ts_ns,
                                event_type: FindingType::PersistenceChain,
                                severity: pf.severity,
                                summary: pf.summary,
                                detail: serde_json::json!({
                                    "reason": pf.kind,
                                    "mitre_techniques": pf.mitre,
                                    "filename": e.filename,
                                    "matched_tags": pf.matched_tags,
                                    "content_truncated": content_truncated,
                                    "engine": "persistence_content_inspector",
                                }),
                                process: proc.clone(),
                                target_pid: None,
                                wants_kill: false,
                            });
                        }
                    }
                }
                if e.kind == Kind::File {
                    let sample_entropy = if !is_unlink
                        && e.filename.starts_with('/')
                        && !crate::blind_spots::is_privacy_refused_path(&e.filename)
                        && !crate::blind_spots::is_persistence_artifact_path(&e.filename)
                    {
                        crate::blind_spots::read_bounded_regular_nofollow(&e.filename, 4096)
                            .filter(|b| b.len() >= 256)
                            .map(|b| crate::coverage_upgrade::shannon_entropy(&b))
                    } else {
                        None
                    };
                    if sample_entropy.is_some_and(|ent| ent >= 7.2) {
                        high_entropy_or_multidir = true;
                    }
                    if let Some(alert) = self.ransomware_behavior.borrow_mut().observe_file_op(
                        e.actor_pid,
                        starttime,
                        exe_opt,
                        &e.filename,
                        is_rename,
                        is_unlink,
                        sample_entropy,
                        e.ts_ns,
                    ) {
                        high_entropy_or_multidir = true;
                        findings.push(Finding {
                            source_ts_ns: e.ts_ns,
                            event_type: FindingType::FileTamper,
                            severity: alert.severity,
                            summary: alert.summary,
                            detail: serde_json::json!({
                                "reason": alert.reason,
                                "mitre_techniques": alert.mitre,
                                "distinct_dirs": alert.distinct_dirs,
                                "ops_in_window": alert.ops_in_window,
                                "filename": e.filename,
                                "engine": "ransomware_behavior_engine",
                            }),
                            process: proc.clone(),
                            target_pid: None,
                            wants_kill: self.cfg.respond.kill_ransomware,
                        });
                    }
                }
            }
            Kind::Exec | Kind::Creds | Kind::CredAttempt | Kind::CredState => {
                let attempted_root_raise =
                    matches!(e.kind, Kind::Creds | Kind::CredAttempt | Kind::CredState)
                        && e.actor_uid != 0;
                if attempted_root_raise {
                    persistence_or_cred = true;
                    if let Some(esc) = self
                        .io_uring_guard
                        .borrow_mut()
                        .record_post_ring_sensitive_op(
                            e.actor_pid,
                            starttime,
                            "privilege_raise_after_io_uring_create",
                        )
                    {
                        findings.push(Finding {
                            source_ts_ns: e.ts_ns,
                            event_type: FindingType::PrivilegeChange,
                            severity: esc.severity,
                            summary: esc.summary,
                            detail: serde_json::json!({
                                "reason": esc.reason,
                                "mitre_techniques": esc.mitre,
                                "total_rings": esc.total_rings,
                                "engine": "io_uring_behavioral_guard",
                            }),
                            process: proc.clone(),
                            target_pid: None,
                            wants_kill: false,
                        });
                    }
                }
                let nnp = if attempted_root_raise {
                    crate::blind_spots::read_proc_no_new_privs(e.actor_pid)
                } else {
                    None
                };
                if let Some(cf) = crate::coverage_upgrade::analyze_credential_abuse(
                    proc.cmdline.as_deref(),
                    nnp,
                    attempted_root_raise,
                ) {
                    persistence_or_cred = true;
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::PrivilegeChange,
                        severity: cf.severity,
                        summary: cf.summary,
                        detail: serde_json::json!({
                            "reason": cf.reason,
                            "mitre_techniques": cf.mitre,
                            "no_new_privs": nnp,
                            "engine": "credential_abuse_analyzer",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
                // V9-L06: Emit Low-severity telemetry/anomaly signal when a monitored exec
                // command line was truncated at the 64 KiB /proc/<pid>/cmdline ceiling.
                if e.kind == Kind::Exec
                    && proc
                        .cmdline
                        .as_deref()
                        .is_some_and(|c| c.ends_with("[cmdline_truncated]"))
                {
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::ProcessCreation,
                        severity: Severity::Low,
                        summary: format!(
                            "exec command line truncated above 64 KiB ceiling: pid {} ({})",
                            proc.pid, proc.comm
                        ),
                        detail: serde_json::json!({
                            "reason": "cmdline_truncated",
                            "filename": e.filename,
                            "engine": "cmdline_truncation_telemetry",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
            }
            Kind::Access => {
                // W8-M62: Do not gate on `!e.filename.is_empty()`; resolve `(a.dev, a.ino)`
                // against configured guarded/sensitive/canary files or fall back to `inode:<dev>:<ino>`.
                if let Some((resolved_path, file_bytes, is_canary, is_real_path)) =
                    self.resolve_access_target(e)
                {
                    // V9-L06: Do not record an exfiltration read when LSM already denied the access.
                    if !e.access.as_ref().is_some_and(|a| a.denied) {
                        self.exfil_correlator
                            .borrow_mut()
                            .record_sensitive_read_with_canary(
                                e.actor_pid,
                                starttime,
                                &resolved_path,
                                file_bytes,
                                is_canary,
                                e.ts_ns,
                            );
                    }
                    // W8-M66: Wire Cloud/AI secret file access detection on `Kind::Access`
                    // whenever a real path resolves from guarded/sensitive files or `e.filename`.
                    if is_real_path {
                        let (ancestors, _) = self.process_engine.borrow().ancestry(&proc);
                        if let Some(ca_file) =
                            analyze_cloud_ai_file_access(&resolved_path, &proc, &ancestors)
                        {
                            findings.push(Finding {
                                source_ts_ns: e.ts_ns,
                                event_type: FindingType::FileTamper,
                                severity: ca_file.severity,
                                summary: format!(
                                    "{} ({}): pid {} ({}) accessed {}",
                                    ca_file.summary,
                                    ca_file.mitre_technique,
                                    proc.pid,
                                    proc.comm,
                                    resolved_path
                                ),
                                detail: serde_json::json!({
                                    "reason": ca_file.id,
                                    "category": ca_file.category,
                                    "mitre_techniques": ca_file.mitre_technique,
                                    "risk_score": ca_file.risk_points,
                                    "filename": resolved_path,
                                    "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                                    "engine": "cloud_ai_file_access_guard",
                                }),
                                process: proc.clone(),
                                target_pid: None,
                                wants_kill: false,
                            });
                        }
                    }
                }
            }
            _ => {}
        }

        // Stage 3: Live multi-signal unknown malware scoring & tiered exfil staging correlation
        if let Some(cmd) = proc.cmdline.as_deref() {
            self.exfil_correlator.borrow_mut().record_staging_cmdline(
                e.actor_pid,
                starttime,
                cmd,
                e.ts_ns,
            );
        }
        let exe_s = exe_opt.unwrap_or("");
        // R34-T2-02: Canonicalize exe_s once and delegate staging check to is_staging_or_ephemeral_exe.
        let canon_exe = crate::detect::canonicalize_lexical_path(exe_s);
        let is_deleted = exe_s.ends_with(" (deleted)") || exe_s.starts_with("/memfd:");
        let is_staging = crate::detect::is_staging_or_ephemeral_exe(&canon_exe);
        let is_rwx = e.kind == Kind::Mprotect;
        let is_uring = e.kind == Kind::BpfLoad && e.filename == "io_uring_create";
        let is_ext_egress = e.kind == Kind::Connect
            && e.dest.as_deref().is_some_and(|d| {
                crate::detect::split_ip_port(d)
                    .0
                    .as_deref()
                    .and_then(crate::net_canon::parse_canonical_ip)
                    .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
            });
        if is_ext_egress {
            if let Some(dest) = e.dest.as_deref() {
                if let Some(ex) = self.exfil_correlator.borrow_mut().evaluate_external_egress(
                    e.actor_pid,
                    starttime,
                    dest,
                    0,
                    0,
                    false,
                    e.ts_ns,
                ) {
                    findings.push(Finding {
                        source_ts_ns: e.ts_ns,
                        event_type: FindingType::NetworkIntel,
                        severity: ex.severity,
                        summary: ex.summary,
                        detail: serde_json::json!({
                            "reason": "tiered_exfiltration_assessment",
                            "tier": ex.tier,
                            "mitre_techniques": ex.mitre,
                            "sensitive_path": ex.sensitive_path,
                            "dest": ex.dest,
                            "tx_bytes": ex.tx_bytes,
                            "rx_bytes": ex.rx_bytes,
                            "staging_tool": ex.staging_tool,
                            "engine": "exfiltration_evidence_correlator",
                        }),
                        process: proc.clone(),
                        target_pid: None,
                        wants_kill: false,
                    });
                }
            }
        }
        // W8-M63: Populate all UnknownMalwareTracker signals including
        // `high_entropy_or_multidir_churn` (+40), `persistence_or_cred_tamper` (+30),
        // `packaged_trusted_system_bin` (-20), and decouple `unpackaged_binary` from `is_staging`.
        let (is_unpackaged, is_packaged_trusted) = if !exe_s.is_empty() && !is_deleted {
            let cache_key = (e.actor_pid, starttime);
            let now = Instant::now();
            let cached = if e.kind == Kind::Exec {
                let mut pt = self.provenance_tier_cache.borrow_mut();
                pt.remove(&cache_key);
                pt.remove(&(e.actor_pid, 0));
                None
            } else {
                self.provenance_tier_cache
                    .borrow()
                    .peek(&cache_key)
                    .and_then(|entry| {
                        (entry.exe == exe_s
                            && now.saturating_duration_since(entry.cached_at)
                                <= PROVENANCE_TIER_TTL)
                            .then_some((entry.is_unpackaged, entry.is_packaged_trusted))
                    })
            };
            if let Some(pair) = cached {
                pair
            } else if let Some(prov) = self
                .provenance
                .borrow_mut()
                .inspect_binary_for_pid(e.actor_pid, exe_s)
            {
                let trusted = matches!(
                    prov.trust_tier,
                    crate::binary_provenance::BinaryTrustTier::VerifiedPackage
                        | crate::binary_provenance::BinaryTrustTier::PackageOwned
                );
                let unpackaged = matches!(
                    prov.trust_tier,
                    crate::binary_provenance::BinaryTrustTier::UnpackagedLocal
                        | crate::binary_provenance::BinaryTrustTier::UnpackagedStaging
                        | crate::binary_provenance::BinaryTrustTier::UnpackagedSystemPath
                        | crate::binary_provenance::BinaryTrustTier::PackageIntegrityMismatch
                );
                let mut cache = self.provenance_tier_cache.borrow_mut();
                if cache.len() >= 2048 && !cache.contains_key(&cache_key) {
                    cache.retain(|_, v| {
                        now.saturating_duration_since(v.cached_at) <= PROVENANCE_TIER_TTL
                    });
                }
                cache.insert(
                    cache_key,
                    ProvenanceTierEntry {
                        exe: exe_s.to_string(),
                        is_unpackaged: unpackaged,
                        is_packaged_trusted: trusted,
                        cached_at: now,
                    },
                );
                (unpackaged, trusted)
            } else {
                // Never cache transient inspection failures.
                // R34-T2-02: Check canonicalized path so `/usr/../tmp/payload` cannot masquerade as system.
                let sys_path = canon_exe.starts_with("/usr/")
                    || canon_exe.starts_with("/bin/")
                    || canon_exe.starts_with("/sbin/")
                    || canon_exe.starts_with("/lib/")
                    || canon_exe.starts_with("/lib64/");
                (!sys_path, false)
            }
        } else {
            (false, false)
        };

        if is_deleted
            || is_staging
            || is_unpackaged
            || is_rwx
            || is_uring
            || is_ext_egress
            || high_entropy_or_multidir
            || persistence_or_cred
        {
            if let Some(verdict) =
                self.unknown_malware
                    .borrow_mut()
                    .update_and_score(e.actor_pid, starttime, |sig| {
                        if is_deleted {
                            sig.deleted_or_memfd_exe = true;
                        }
                        if is_staging {
                            sig.staging_path_exec = true;
                        }
                        if is_unpackaged {
                            sig.unpackaged_binary = true;
                        }
                        if is_rwx {
                            sig.rwx_anonymous_mprotect = true;
                        }
                        if is_uring {
                            sig.io_uring_created = true;
                        }
                        if is_ext_egress {
                            sig.external_egress = true;
                        }
                        if high_entropy_or_multidir {
                            sig.high_entropy_or_multidir_churn = true;
                        }
                        if persistence_or_cred {
                            sig.persistence_or_cred_tamper = true;
                        }
                        if is_packaged_trusted {
                            sig.packaged_trusted_system_bin = true;
                        }
                    })
            {
                findings.push(Finding {
                    source_ts_ns: e.ts_ns,
                    event_type: FindingType::ProcessCreation,
                    severity: verdict.severity,
                    summary: format!(
                        "calibrated unknown malware behavioral threshold exceeded (score={}/{}): pid={} ({}) signals={:?}",
                        verdict.score,
                        verdict.threshold,
                        proc.pid,
                        proc.comm,
                        verdict.contributing_signals
                    ),
                    detail: serde_json::json!({
                        "reason": "unknown_malware_calibrated_score",
                        "score": verdict.score,
                        "threshold": verdict.threshold,
                        "signals": verdict.contributing_signals,
                        "engine": "unknown_malware_tracker",
                    }),
                    process: proc,
                    target_pid: None,
                    wants_kill: false,
                });
            }
        }
        findings
    }
}

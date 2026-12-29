//! services checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge a persistence-create event. A file appeared in a boot/login-survival
    /// directory — a rogue systemd unit, a cron entry, an autostart .desktop, a
    /// line added by creating `authorized_keys`, an `ld.so.preload`. The kernel
    /// captured the created file's trailing path (leaf + up to three ancestors);
    /// the verdict is a directory allowlist, exactly parallel to `judge_module`'s
    /// module allowlist:
    ///
    /// - If the path matches nothing in `persistence_dirs`, it isn't a persistence
    ///   location we watch — silent (the overwhelming common case: every ordinary
    ///   file create on the box passes through here).
    /// - If it IS under a persistence dir but its path is on `allow_paths` (a unit
    ///   your own provisioning lays down), it's sanctioned — silent.
    /// - Otherwise it's an un-sanctioned write into a persistence location — a
    ///   finding at the configured severity (default Critical).
    ///
    /// Like a watched-name file tamper, this fires for ANY actor and ignores the
    /// app-cgroup narrowing: a foothold planted in `/etc/systemd/system` is an
    /// incident whoever wrote it (an admin's own hardening excepted via
    /// `allow_paths`), and unlike egress there is no "normal app behaviour" that
    /// legitimately drops files there at runtime. Report-only (`wants_kill:false`):
    /// the artifact is already on disk and killing the writer doesn't remove it —
    /// removal/quarantine is an operator's off-box decision.
    pub(super) fn judge_service(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.service_rules;
        // The created file's rebuilt trailing path (leaf + ancestors) rode in on
        // `filename`; an empty path means every ladder read failed — treat it as
        // unattributable and stay silent rather than guess.
        let path = e.filename.clone();
        if path.is_empty() {
            return None;
        }
        let path_l = path.to_ascii_lowercase();

        // Not under any watched persistence directory ⇒ an ordinary create.
        // Component-boundary match (not raw substring): the xdg-autostart
        // generator writes `app-<id>@autostart.service`, whose LEAF contains the
        // token "autostart" mid-filename while the directory is `generator.late` —
        // raw `contains("autostart")` fired on it every login. `persistence_match`
        // requires the pattern to begin at a component boundary, so a real
        // `~/.config/autostart/evil.desktop` (autostart is a real dir) still fires
        // while the generator leaf does not. Prefix-of-component is preserved so
        // "cron" still catches "cron.d" and "ld.so.conf" catches "ld.so.conf.d".
        // RASA-041: If an operator-configured `persistence_dirs` entry is an anchored
        // path (starts with '/') and the kernel 4-component ladder truncated its leading
        // prefix (e.g. `/etc/systemd/system` vs `/systemd/system/foo.service.d/override.conf`),
        // also test the trailing `(WARDEN_SVC_DEPTH - 1)` components at a boundary.
        // R26-T3-01: Canonicalize `path_l` and each configured `persistence_dirs`
        // entry BEFORE evaluating `truncated_ladder`, `persistence_match`, and `allow_paths`.
        let path_canon = canonicalize_lexical_path(&path_l);
        let truncated_ladder = path_canon.trim_start_matches('/').split('/').count()
            >= crate::events::WARDEN_SVC_DEPTH;
        let in_persistence_dir = rules.persistence_dirs.iter().any(|d| {
            let dl = canonicalize_lexical_path(&d.to_ascii_lowercase());
            if persistence_match(&path_canon, &dl) {
                return true;
            }
            if truncated_ladder && dl.starts_with('/') {
                let parts: Vec<&str> = dl.trim_matches('/').split('/').collect();
                if parts.len() >= 2 {
                    let suffix = parts[1..].join("/");
                    return persistence_match(&path_canon, &suffix);
                }
            }
            false
        });
        if !in_persistence_dir {
            return None;
        }

        // Under a persistence dir, but explicitly sanctioned ⇒ silent. Matched by
        // ANCHORED path prefix (has_path_prefix), NOT boundary-anywhere: an
        // allow_paths entry must name a full path or a directory prefix the
        // attacker cannot reproduce (e.g. "/etc/systemd/system/warden.service").
        // A leaf-fragment token like "snap." must NOT be honoured here, or an
        // attacker who names their rogue unit `/etc/systemd/system/snap.evil.service`
        // would be silently allowlisted — snapd must be quieted by writer
        // provenance, never by a forgeable filename substring.
        if rules.allow_paths.iter().any(|p| {
            has_path_prefix(
                &path_canon,
                &canonicalize_lexical_path(&p.to_ascii_lowercase()),
            )
        }) {
            return None;
        }

        let proc = self.enrich(e);
        let mut severity = parse_severity(&rules.severity).unwrap_or(Severity::Critical);
        // Provenance is a narrow downgrade, never a silence: a package manager
        // installing into a *packaged* system unit location is routine. An
        // identical write under /etc, or by any other actor, keeps full severity.
        // We key on the kernel-reported executable identity, not a forgeable
        // filename fragment.
        // R26-T3-04: Verify host mount-namespace, root ownership, and kernel
        // (dev, ino) binding before honoring the package-manager severity downgrade.
        let svc_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        let provenance = proc.exe.as_deref().is_some_and(|exe| {
            package_write_is_low_risk(exe, &path_canon)
                && self.verify_trusted_host_actor(exe, proc.pid, proc.cgroup.as_deref(), svc_k_ino)
        });
        let mut severity_reason = "configured_severity";
        if provenance && severity > Severity::Medium {
            severity = Severity::Medium;
            severity_reason = "system_package_manager_provenance";
        }
        // The kernel stamps which create chokepoint fired in `aux`; render it the
        // same way `judge_file` renders its FileOp, rather than assuming "create".
        let op_str = ServiceOp::from_u32(e.aux)
            .map(|o| o.as_str())
            .unwrap_or("create");
        let symlink_enablement =
            crate::blind_spots::classify_symlink_enablement(&path, "").is_some();
        let no_new_privs = crate::blind_spots::read_proc_no_new_privs(proc.pid);
        let content_tags: Vec<&'static str> = if rules.inspect_content_safe {
            crate::blind_spots::read_bounded_regular_nofollow(
                &path,
                crate::blind_spots::MAX_CONTENT_INSPECT_BYTES,
            )
            .and_then(|bytes| crate::blind_spots::inspect_persistence_content_safe(&path, &bytes))
            .map(|f| {
                if f.severity > severity {
                    severity = f.severity;
                }
                f.matched_tags
            })
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::NewService,
            severity,
            summary: format!(
                "persistence artifact created: pid {} ({}) wrote {} into a boot/login-survival location",
                proc.pid, proc.comm, path
            ),
            detail: serde_json::json!({
                "reason": "persistence_dir",
                "operation": op_str,
                "path": path,
                "symlink_enablement": symlink_enablement,
                "no_new_privs": no_new_privs,
                "content_tags": content_tags,
                "in_app_cgroup": self.actor_in_app_cgroup(&proc),
                "severity_reason": severity_reason,
                "provenance": if provenance { "system_package_manager" } else { "unattributed" },
            }),
            process: proc,
            target_pid: None,
            wants_kill: false,
        })
    }
}

impl Detector {
    /// Judge a listen-socket event. The dual of egress: instead of the app
    /// dialing *out* to a C2, something on the box opened a port and is waiting
    /// for the attacker to dial *in* — a bind shell, a planted sshd on an odd
    /// port, a webshell helper. The kernel told us "a socket entered LISTEN on
    /// this local endpoint"; whether that listener is sanctioned is the
    /// allowlist's call, exactly mirroring `judge_connect`.
    ///
    /// Returns None (benign) when: listener detection is app-scoped and this actor
    /// isn't the app (or we can't attribute — same silence as connect); the bound
    /// port is on `allow_ports` (the app's own service ports); or the bind is to a
    /// loopback address and loopback listeners are allowed (a local-only helper).
    pub(super) fn judge_listen(&self, e: &Event) -> Option<Finding> {
        let rules = &self.cfg.listen_rules;
        let proc = self.enrich(e);

        let endpoint = e.dest.clone();
        let (ip, port) = match &endpoint {
            Some(d) => split_ip_port(d),
            None => (None, None),
        };

        // RC7-112: Evaluate custom ListenBackdoor rules BEFORE `app_listen_only`,
        // `allow_ports`, and `allow_loopback` suppressions so explicit operator/
        // fleet rules on loopback or allowlisted ports still fire.
        let custom_rule_match =
            self.rule_engine
                .borrow()
                .evaluate(FindingType::ListenBackdoor, &proc, port);

        if custom_rule_match.is_none() {
            // Attribution first, mirroring judge_connect. A listener opened outside
            // the app cgroup is someone's own service, not the worker being
            // backdoored; and with no identifiable app cgroup every sshd/systemd
            // socket would be a false positive, so we stay silent.
            if rules.app_listen_only {
                let have_app_cgroup = !self.cfg.app.cgroup_contains.is_empty();
                if !have_app_cgroup || !self.actor_in_app_cgroup(&proc) {
                    return None;
                }
            }

            // A sanctioned service port (the app's own 8000/8443/…) is silent.
            if let Some(p) = port {
                if rules.allow_ports.contains(&p) {
                    return None;
                }
            }
            // A loopback-only listener is ordinary local plumbing when allowed — it is
            // not reachable from off-box, so it cannot be an inbound backdoor.
            if rules.allow_loopback {
                if let Some(ip) = &ip {
                    if is_loopback(ip) {
                        return None;
                    }
                }
            }
        }

        let where_at = endpoint
            .clone()
            .unwrap_or_else(|| "an undecoded address".into());
        let mut severity = Severity::High;
        let mut detail = serde_json::json!({
            "reason": if custom_rule_match.is_some() {
                "custom_listen_rule"
            } else {
                "listener_not_allowlisted"
            },
            "endpoint": endpoint,
            "bind_ip": ip,
            "bind_port": port,
            // A listener's transport, read from the socket rather than assumed
            // from `listen(2)`'s contract. Null = no claim, same rule as egress.
            "protocol": e.protocol.map(Protocol::as_str),
            "in_app_cgroup": self.actor_in_app_cgroup(&proc),
        });
        if let Some(rule_m) = custom_rule_match {
            if rule_m.severity > severity {
                severity = rule_m.severity;
            }
            detail["custom_rule_id"] = serde_json::json!(rule_m.rule_id);
            if let Some(obj) = detail.as_object_mut() {
                merge_mitre_technique(obj, &rule_m.mitre_technique);
            }
        }
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::ListenBackdoor,
            severity,
            summary: format!(
                "unexpected listener: pid {} ({}) began listening on {}",
                proc.pid, proc.comm, where_at
            ),
            detail,
            process: proc,
            target_pid: None,
            // A bind shell is a live inbound channel; killing the listener process
            // closes it, so this is opt-in killable like a reverse shell.
            wants_kill: self.cfg.respond.kill_reverse_shell,
        })
    }
}

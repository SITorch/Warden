//! connect checks for `Detector` (moved from `src/detect.rs`; no behaviour change).

use super::*;

impl Detector {
    /// Judge an outbound connect. This is the C2 / reverse-shell dial-out rule:
    /// a request-serving worker that suddenly reaches out to an unlisted host is
    /// the classic post-exploitation beacon. The verdict is entirely policy —
    /// the kernel just told us "the app connected somewhere"; whether *somewhere*
    /// is sanctioned is the allowlist's call.
    ///
    /// Returns None (benign) when: egress is app-only and this actor isn't the
    /// app; or the destination is explicitly allowed (allowlist / port / loopback).
    pub(super) fn judge_connect(&self, e: &Event) -> Option<Finding> {
        let proc = self.enrich(e);
        // W8-H15: Evaluate Cloud IMDS metadata guard without short-circuiting
        // downstream connect judges (`deny_destinations`, `c2`, `ioc_engine`,
        // `net_defense`, `rule_engine`), and arm `wants_kill` when the caller
        // is inside the configured `[app].cgroup_contains` scope and
        // `respond.kill_reverse_shell` is armed.
        let in_egress_scope =
            !self.cfg.app.cgroup_contains.is_empty() && self.actor_in_app_cgroup(&proc);
        let imds_hit = e.dest.as_deref().and_then(|d| {
            let (ancestors, _) = self.process_engine.borrow().ancestry(&proc);
            analyze_cloud_imds_connect(d, &proc, &ancestors).map(|imds| (d.to_string(), imds))
        });

        let downstream = self.judge_connect_downstream(e, proc.clone());

        if let Some((d, imds)) = imds_hit {
            let mut detail = serde_json::json!({
                "reason": imds.id,
                "category": imds.category,
                "mitre_techniques": imds.mitre_technique,
                "risk_score": imds.risk_points,
                "dest": d,
                "cmdline_independent": true,
                "in_app_cgroup": in_egress_scope,
            });
            let mut severity = imds.severity;
            let mut wants_kill = in_egress_scope && self.cfg.respond.kill_reverse_shell;
            if let Some(df) = downstream {
                wants_kill = wants_kill || df.wants_kill;
                if df.severity > severity {
                    severity = df.severity;
                }
                if let Some(obj) = detail.as_object_mut() {
                    if let Some(dr) = df.detail.get("reason").cloned() {
                        obj.insert("downstream_reason".to_string(), dr);
                    }
                    obj.insert(
                        "downstream_summary".to_string(),
                        serde_json::json!(df.summary),
                    );
                    if let Some(pd) = df.detail.get("policy_decision").cloned() {
                        obj.insert("policy_decision".to_string(), pd);
                    }
                    // R26-T3-06: Preserve downstream enrichment, MITRE techniques, and
                    // containment metadata when imds_hit co-occurs with IoC/rule/C2 hits.
                    if let Some(mt) = df.detail.get("mitre_techniques").and_then(|v| v.as_str()) {
                        for tech in mt.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            merge_mitre_technique(obj, tech);
                        }
                    }
                    if let Some(dobj) = df.detail.as_object() {
                        for (k, v) in dobj {
                            if matches!(
                                k.as_str(),
                                "ioc_match"
                                    | "custom_rule_id"
                                    | "containment_proposal"
                                    | "quarantine_decision"
                                    | "recon_signal"
                                    | "high_risk_endpoint"
                            ) || k.starts_with("correlated_")
                            {
                                obj.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                        }
                    }
                }
            }
            return Some(Finding {
                event_type: FindingType::NetworkConnect,
                severity,
                summary: format!(
                    "{} ({}): pid {} ({}) -> {}",
                    imds.summary, imds.mitre_technique, proc.pid, proc.comm, d
                ),
                source_ts_ns: e.ts_ns,
                process: proc,
                target_pid: None,
                wants_kill,
                detail,
            });
        }

        downstream
    }
}

impl Detector {
    pub(super) fn judge_connect_downstream(&self, e: &Event, proc: ProcessInfo) -> Option<Finding> {
        let rules = &self.cfg.network_rules;

        // The destination the decoder resolved ("ip:port"), plus its parts. An
        // undecodable family left dest = None; we treat that as an un-attributable
        // dial-out worth surfacing rather than dropping (it's the app connecting
        // over a family we don't parse — unusual by itself).
        let dest = e.dest.clone();
        let (ip, port) = match &dest {
            Some(d) => split_ip_port(d),
            None => (None, None),
        };

        // D4: Warden's own poll of its control plane is the daemon doing its
        // job. Only this process's connects to the exact configured uplink
        // addresses are exempted; every other process (including a shell
        // spawned by Warden) is judged normally.
        let connect_k_ino = e.actor_exe_file.map(|id| ExeIdentity {
            dev: id.dev,
            ino: id.ino,
        });
        if self.is_verified_self_actor(
            e.actor_pid,
            proc.starttime,
            proc.exe.as_deref(),
            connect_k_ino,
        ) {
            if let Some(ip) = ip.as_deref() {
                if self.is_own_uplink_ip(ip) {
                    return None;
                }
            }
        }

        // A socket that has not completed `connect()` reports the unspecified
        // address (0.0.0.0 / ::) and often port 0. That is the kernel saying
        // "no peer yet", not a destination, so it is not egress and must not be
        // judged as any. Treating it as one killed `sshd-session` on `[::]:22`
        // (12 times), `sd-resolve` on NTP and `iptables` on boot — 38 SIGKILLs
        // in 3.5 minutes (§113.2). A destination the decoder could not split at
        // all (`dest = None`) is still surfaced below: that shape is unusual by
        // itself and worth seeing.
        // RASA-088: Suppress unspecified addresses (`0.0.0.0` / `::`), and only
        // suppress `port == Some(0)` for unconnected/unspecified-transport or
        // non-IoC TCP sockets so ICMP/ICMPv6/GRE/RAW/UDP port-0 egress dials
        // (which genuinely have `dport == 0`) and IoC hits are never blinded,
        // while preserving §113.2 suppression of `[2a00::]:0` unconnected states.
        // W8-M70 + R26-T3-03: Evaluate IOC IP matches, custom network rules, and
        // explicit `deny_destinations` BEFORE `is_unspecified_addr` / `port == Some(0)`
        // suppression so threat-intel and operator rules can never be bypassed.
        let ioc_ip_hit = ip
            .as_deref()
            .and_then(|bare_ip| self.ioc_engine.borrow().match_ip(bare_ip));
        let rule_hit = self
            .rule_engine
            .borrow()
            .evaluate(FindingType::NetworkConnect, &proc, port);
        // R26-T3-02: Canonicalize `deny_destinations` entries (unwrapping IPv4-mapped
        // IPv6 addresses like `::ffff:203.0.113.5` and `[::ffff:203.0.113.5]:443`).
        let denied_by_rule = if let Some(d) = &dest {
            let bare = ip.as_deref().unwrap_or("");
            let bare_ip_parsed = crate::net_canon::parse_canonical_ip(bare);
            rules.deny_destinations.iter().any(|x| {
                let xt = x.trim();
                if xt == d || (!bare.is_empty() && xt == bare) {
                    return true;
                }
                if let Ok(sa) = xt.parse::<std::net::SocketAddr>() {
                    return bare_ip_parsed == Some(crate::net_canon::canonicalize_ip(sa.ip()))
                        && port == Some(sa.port());
                }
                if let (Some(target_ip), Some(rule_ip)) = (
                    bare_ip_parsed,
                    crate::net_canon::parse_canonical_ip(
                        xt.trim_start_matches('[').trim_end_matches(']'),
                    ),
                ) {
                    return target_ip == rule_ip;
                }
                if let (Some(target_ip), Some((net_ip, prefix))) =
                    (bare_ip_parsed, crate::net_canon::parse_canonical_cidr(xt))
                {
                    return match (target_ip, net_ip) {
                        (std::net::IpAddr::V4(t), std::net::IpAddr::V4(n)) => {
                            let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
                            (u32::from(t) & mask) == (u32::from(n) & mask)
                        }
                        (std::net::IpAddr::V6(t), std::net::IpAddr::V6(n)) => {
                            let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
                            (u128::from(t) & mask) == (u128::from(n) & mask)
                        }
                        // R36-T2-06: Match canonical IPv4 target against IPv6-mapped CIDRs (e.g. ::ffff:10.0.0.0/104).
                        (std::net::IpAddr::V4(t), std::net::IpAddr::V6(n)) => {
                            let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
                            (u128::from(t.to_ipv6_mapped()) & mask) == (u128::from(n) & mask)
                        }
                        _ => false,
                    };
                }
                false
            })
        } else {
            false
        };
        if ip.as_deref().is_some_and(is_unspecified_addr)
            && ioc_ip_hit.is_none()
            && rule_hit.is_none()
            && !denied_by_rule
        {
            return None;
        }
        if port == Some(0)
            && matches!(e.protocol, None | Some(Protocol::Tcp))
            && ioc_ip_hit.is_none()
            && rule_hit.is_none()
            && !denied_by_rule
        {
            return None;
        }
        let in_app_cgroup =
            !self.cfg.app.cgroup_contains.is_empty() && self.actor_in_app_cgroup(&proc);

        let build_bypass_intel_finding = |proc: ProcessInfo| -> Option<Finding> {
            if ioc_ip_hit.is_none() && rule_hit.is_none() {
                return None;
            }
            let where_to = dest
                .clone()
                .unwrap_or_else(|| "an undecoded address".into());
            let mut severity = Severity::High;
            let mut reason = "custom_rule_match";
            let mut detail = serde_json::json!({
                "reason": reason,
                "destination": dest,
                "dest_ip": ip,
                "dest_port": port,
                "protocol": e.protocol.map(Protocol::as_str),
                "in_app_cgroup": in_app_cgroup,
            });
            if let Some(ref ioc_m) = ioc_ip_hit {
                reason = "ioc_ip_match";
                detail["reason"] = serde_json::json!(reason);
                if ioc_m.severity > severity {
                    severity = ioc_m.severity;
                }
                detail["ioc_match"] = serde_json::json!(ioc_m);
                detail["mitre_techniques"] = serde_json::json!(ioc_m.mitre_technique);
                if let Some(bare_ip) = ip.as_deref() {
                    let proposal = propose_egress_containment(bare_ip, port, "ioc_ip_match", 3600);
                    detail["containment_proposal"] = serde_json::json!(proposal);
                }
            }
            if let Some(ref rule_m) = rule_hit {
                if rule_m.severity > severity {
                    severity = rule_m.severity;
                }
                detail["custom_rule_id"] = serde_json::json!(rule_m.rule_id);
                if let Some(obj) = detail.as_object_mut() {
                    merge_mitre_technique(obj, &rule_m.mitre_technique);
                }
            }
            Some(Finding {
                source_ts_ns: e.ts_ns,
                event_type: FindingType::NetworkConnect,
                severity,
                summary: format!(
                    "threat-intel/rule match on egress ({reason}): pid {} ({}) dialed {}",
                    proc.pid, proc.comm, where_to
                ),
                detail,
                process: proc,
                target_pid: None,
                wants_kill: in_app_cgroup && self.cfg.respond.kill_reverse_shell,
            })
        };

        // RASA-094 + RC7-REG-07 + RASA-096 + RC7-112: Evaluate explicit `deny_destinations`
        // BEFORE `app_egress_only` (canonicalizing bracketed IPv6+port literals), feed behavioral
        // network_intel/c2 state first so denied targets still build C2 history, and keep
        // `network_rules.deny_destinations` strictly `observe_only`.

        if denied_by_rule {
            let d = dest.as_deref().unwrap_or("");
            if let Some(bare_ip) = ip.as_deref() {
                let _ = self.net_defense.borrow_mut().observe_dial(
                    proc.pid,
                    proc.starttime,
                    bare_ip,
                    port,
                    e.ts_ns,
                );
                let sample = ConnectSample {
                    ts_ns: e.ts_ns,
                    pid: proc.pid,
                    starttime: proc.starttime,
                    destination: bare_ip.to_string(),
                    port,
                };
                let _ = self
                    .c2
                    .borrow_mut()
                    .observe(&sample, self.c2_ring_loss.get());
            }
            let decision = crate::policy::DenyDecision::observe_only(self.cfg.mode);
            debug_assert!(
                decision.is_honest(),
                "a policy decision must never claim enforcement"
            );
            let mut detail = serde_json::json!({
                "reason": "egress_denied_by_policy",
                "policy_decision": decision,
                "destination": dest,
                "dest_ip": ip,
                "dest_port": port,
            });
            let mut wants_kill = false;
            if let Some(ref ioc_m) = ioc_ip_hit {
                detail["ioc_match"] = serde_json::json!(ioc_m);
                if let Some(obj) = detail.as_object_mut() {
                    merge_mitre_technique(obj, &ioc_m.mitre_technique);
                }
                wants_kill |= in_app_cgroup && self.cfg.respond.kill_reverse_shell;
            }
            if let Some(ref rule_m) = rule_hit {
                detail["custom_rule_id"] = serde_json::json!(rule_m.rule_id);
                if let Some(obj) = detail.as_object_mut() {
                    merge_mitre_technique(obj, &rule_m.mitre_technique);
                }
                wants_kill |= in_app_cgroup && self.cfg.respond.kill_reverse_shell;
            }
            return Some(Finding {
                source_ts_ns: 0,
                event_type: FindingType::NetworkConnect,
                severity: Severity::Critical,
                summary: format!(
                    "policy DENY (not enforced): pid {} ({}) dialed forbidden destination {}; \
                     traffic was NOT blocked",
                    proc.pid, proc.comm, d
                ),
                detail,
                process: proc,
                target_pid: None,
                wants_kill,
            });
        }

        // Attribution first: with app_egress_only, a connect that isn't from the
        // app cgroup is someone's shell, not the worker beaconing. If we can't
        // even identify the app (no cgroup configured), egress detection would be
        // all false positives, so we stay silent — unless an IOC or custom rule hit.
        if rules.app_egress_only {
            let have_app_cgroup = !self.cfg.app.cgroup_contains.is_empty();
            if !have_app_cgroup || !self.actor_in_app_cgroup(&proc) {
                if let Some(intel_f) = build_bypass_intel_finding(proc.clone()) {
                    return Some(intel_f);
                }
                // Host-wide high-signal guard: an ephemeral/staging/deleted binary
                // dialing a public external IP is suspicious even outside [app].cgroup_contains.
                let cached_exe = self
                    .process_engine
                    .borrow()
                    .get_active(e.actor_pid)
                    .and_then(|r| r.exe.clone());
                let staged_exe = proc
                    .exe
                    .as_deref()
                    .filter(|p| is_staging_or_ephemeral_exe(p))
                    .or_else(|| {
                        cached_exe
                            .as_deref()
                            .filter(|p| is_staging_or_ephemeral_exe(p))
                    });
                if let (Some(exe_path), Some(bare_ip)) = (staged_exe, ip.as_deref()) {
                    if is_public_external_ip(bare_ip) {
                        let where_to = dest.clone().unwrap_or_else(|| bare_ip.to_string());
                        return Some(Finding {
                            source_ts_ns: e.ts_ns,
                            event_type: FindingType::NetworkConnect,
                            severity: Severity::High,
                            summary: format!(
                                "staging/ephemeral binary external egress (T1071): pid {} ({}) at {} dialed {}",
                                proc.pid, proc.comm, exe_path, where_to
                            ),
                            detail: {
                                let proto = e.protocol.map(Protocol::as_str);
                                serde_json::json!({
                                    "reason": "staging_binary_external_egress",
                                    "mitre_techniques": "T1071,T1105",
                                    "exe": exe_path,
                                    "destination": dest,
                                    "dest_ip": bare_ip,
                                    "dest_port": port,
                                    "protocol": proto,
                                    "in_app_cgroup": false,
                                })
                            },
                            process: proc,
                            target_pid: None,
                            wants_kill: false,
                        });
                    }
                }
                return None;
            }
        }

        // R43-T2-04: Port-wide allowlists suppress only generic `egress_not_allowlisted`
        // alerts — still feed external dials into C2, recon, and high-risk-endpoint
        // behavioral detectors so port-443/80 C2 beaconing is never blinded.
        let port_allowed = port.is_some_and(|p| rules.allow_ports.contains(&p));
        if rules.allow_loopback {
            if let Some(ip) = &ip {
                if is_loopback(ip) {
                    return build_bypass_intel_finding(proc);
                }
            }
        }
        if let Some(d) = &dest {
            // Match against the full "ip:port" and the bare ip — an operator may
            // list either "10.0.0.5:443" or "10.0.0.5".
            let bare = ip.as_deref().unwrap_or("");
            if rules
                .egress_allow
                .iter()
                .any(|allowed| allowed == d || (!bare.is_empty() && allowed == bare))
            {
                return build_bypass_intel_finding(proc);
            }
        }

        // Phase 4: only unsanctioned, attributable dials reach this point —
        // allowlisted traffic never poisons the behavioural history. Feed this
        // CONNECT to the bounded beacon tracker and, when the evidence clears
        // its minimum, return the confidence-bearing C2 finding INSTEAD of the
        // generic egress finding so one dial never produces two records.
        let recon_signal = ip.as_deref().and_then(|bare_ip| {
            self.net_defense.borrow_mut().observe_dial(
                proc.pid,
                proc.starttime,
                bare_ip,
                port,
                e.ts_ns,
            )
        });
        let high_risk_ep = ip
            .as_deref()
            .and_then(|bare_ip| classify_high_risk_endpoint(bare_ip, port));

        // Feed this CONNECT to the bounded beacon tracker and, when the evidence
        // clears its minimum, merge IOC/custom-rule/recon signals and kill policy
        // into the C2Beaconing finding (RASA-089).
        if let Some(bare_ip) = ip.as_deref() {
            let sample = ConnectSample {
                ts_ns: e.ts_ns,
                pid: proc.pid,
                starttime: proc.starttime,
                destination: bare_ip.to_string(),
                port,
            };
            let assessment = self
                .c2
                .borrow_mut()
                .observe(&sample, self.c2_ring_loss.get());
            if let Some(a) = assessment {
                let mut severity = match a.confidence_label {
                    crate::c2::ConfidenceLabel::Low => Severity::Low,
                    crate::c2::ConfidenceLabel::Medium => Severity::Medium,
                    crate::c2::ConfidenceLabel::High => Severity::High,
                };
                if let Some(ref ioc_m) = ioc_ip_hit {
                    if ioc_m.severity > severity {
                        severity = ioc_m.severity;
                    }
                }
                if let Some(ref rule_m) = rule_hit {
                    if rule_m.severity > severity {
                        severity = rule_m.severity;
                    }
                }
                return Some(Finding {
                    source_ts_ns: 0,
                    event_type: FindingType::C2Beaconing,
                    severity,
                    summary: format!(
                        "possible local C2 beaconing: pid {} ({}) dialed {} {} time(s) on a \
                         {} cadence (median {:.1}s over {}, confidence {:.2}, {}); traffic was \
                         NOT blocked",
                        proc.pid,
                        proc.comm,
                        bare_ip,
                        a.dial_count,
                        a.pattern.replace('_', " "),
                        a.median_interval_secs,
                        a.interval_statistics_population.replace('_', " "),
                        a.confidence,
                        a.confidence_label.as_str(),
                    ),
                    detail: {
                        let mut val = serde_json::to_value(&a).unwrap_or_else(
                            |_| serde_json::json!({"detector": "local_beaconing_v1"}),
                        );
                        if let Some(ref ioc_m) = ioc_ip_hit {
                            val["ioc_match"] = serde_json::json!(ioc_m);
                            if let Some(obj) = val.as_object_mut() {
                                merge_mitre_technique(obj, &ioc_m.mitre_technique);
                            }
                        }
                        if let Some(ref rule_m) = rule_hit {
                            val["custom_rule_id"] = serde_json::json!(rule_m.rule_id);
                            if let Some(obj) = val.as_object_mut() {
                                merge_mitre_technique(obj, &rule_m.mitre_technique);
                            }
                        }
                        if let Some(ref recon) = recon_signal {
                            val["recon_signal"] = serde_json::json!(recon);
                            if let Some(obj) = val.as_object_mut() {
                                merge_mitre_technique(obj, recon.mitre_technique);
                            }
                        }
                        if let Some(ref hr) = high_risk_ep {
                            val["high_risk_endpoint"] = serde_json::json!(hr);
                        }
                        if let Some(ctx) = self.dpi_engine.borrow().correlate_connection_anchored(
                            proc.pid,
                            proc.starttime,
                            bare_ip,
                            e.ts_ns,
                        ) {
                            if let Some(obj) = val.as_object_mut() {
                                if let Some(dom) = ctx.domain {
                                    obj.insert(
                                        "correlated_domain".to_string(),
                                        serde_json::json!(dom),
                                    );
                                }
                                if let Some(ja4) = ctx.ja4 {
                                    obj.insert(
                                        "correlated_ja4".to_string(),
                                        serde_json::json!(ja4),
                                    );
                                }
                                if let Some(alpn) = ctx.alpn {
                                    obj.insert(
                                        "correlated_alpn".to_string(),
                                        serde_json::json!(alpn),
                                    );
                                }
                            }
                        }
                        if a.confidence >= 0.70 {
                            let proposal =
                                propose_egress_containment(bare_ip, port, a.reason, 1800);
                            let decision = self
                                .quarantine
                                .borrow_mut()
                                .evaluate_proposal(&proposal, e.ts_ns, None);
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert(
                                    "containment_proposal".to_string(),
                                    serde_json::json!(proposal),
                                );
                                obj.insert(
                                    "quarantine_decision".to_string(),
                                    serde_json::json!(decision),
                                );
                            }
                        }
                        val
                    },
                    process: proc,
                    target_pid: None,
                    wants_kill: self.cfg.respond.kill_reverse_shell,
                });
            }
        }

        // R43-T2-04: If the port was allowlisted and neither C2 (returned above),
        // recon, nor high-risk-endpoint triggered, suppress the generic egress
        // alert while preserving any IoC or custom-rule hit.
        if port_allowed && recon_signal.is_none() && high_risk_ep.is_none() {
            return build_bypass_intel_finding(proc);
        }

        let where_to = dest
            .clone()
            .unwrap_or_else(|| "an undecoded address".into());
        let mut detail = serde_json::json!({
            "reason": "egress_not_allowlisted",
            "destination": dest,
            "dest_ip": ip,
            "dest_port": port,
            "protocol": e.protocol.map(Protocol::as_str),
            "in_app_cgroup": self.actor_in_app_cgroup(&proc),
        });
        let mut severity = Severity::High;
        if let Some(ref ioc_m) = ioc_ip_hit {
            if ioc_m.severity > severity {
                severity = ioc_m.severity;
            }
            detail["ioc_match"] = serde_json::json!(ioc_m);
            detail["mitre_techniques"] = serde_json::json!(ioc_m.mitre_technique);
            if let Some(bare_ip) = ip.as_deref() {
                let proposal = propose_egress_containment(bare_ip, port, "ioc_ip_match", 3600);
                detail["containment_proposal"] = serde_json::json!(proposal);
            }
        }
        // R26-T3-07: Merge MITRE techniques instead of overwriting, and retain the
        // longest-TTL containment proposal across co-occurring IoC / recon / high-risk hits.
        let mut best_ttl: u64 = if detail.get("containment_proposal").is_some() { 3600 } else { 0 };
        if let Some(ref recon) = recon_signal {
            detail["recon_signal"] = serde_json::json!(recon);
            if let Some(obj) = detail.as_object_mut() {
                merge_mitre_technique(obj, recon.mitre_technique);
            }
            if let Some(bare_ip) = ip.as_deref() {
                if 900 > best_ttl {
                    best_ttl = 900;
                    let proposal = propose_egress_containment(bare_ip, port, recon.kind, 900);
                    detail["containment_proposal"] = serde_json::json!(proposal);
                }
            }
        }
        if let Some(ref hr) = high_risk_ep {
            detail["high_risk_endpoint"] = serde_json::json!(hr);
            if let Some(bare_ip) = ip.as_deref() {
                if 1800 > best_ttl {
                    let proposal = propose_egress_containment(bare_ip, port, hr.risk_class, 1800);
                    detail["containment_proposal"] = serde_json::json!(proposal);
                }
            }
        }
        if let Some(ref rule_m) = rule_hit {
            if rule_m.severity > severity {
                severity = rule_m.severity;
            }
            detail["custom_rule_id"] = serde_json::json!(rule_m.rule_id);
            if let Some(obj) = detail.as_object_mut() {
                merge_mitre_technique(obj, &rule_m.mitre_technique);
            }
        }
        if let Some(bare_ip) = ip.as_deref() {
            if let Some(ctx) = self.dpi_engine.borrow().correlate_connection_anchored(
                proc.pid,
                proc.starttime,
                bare_ip,
                e.ts_ns,
            ) {
                if let Some(dom) = ctx.domain {
                    detail["correlated_domain"] = serde_json::json!(dom);
                }
                if let Some(ja4) = ctx.ja4 {
                    detail["correlated_ja4"] = serde_json::json!(ja4);
                }
                if let Some(alpn) = ctx.alpn {
                    detail["correlated_alpn"] = serde_json::json!(alpn);
                }
            }
        }
        Some(Finding {
            source_ts_ns: 0,
            event_type: FindingType::NetworkConnect,
            severity,
            summary: format!(
                "unsanctioned egress: pid {} ({}) dialed out to {}",
                proc.pid, proc.comm, where_to
            ),
            detail,
            process: proc,
            target_pid: None,
            wants_kill: self.cfg.respond.kill_reverse_shell,
        })
    }
}

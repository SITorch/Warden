#![cfg(test)]
use super::*;
use crate::config::{
    AppIdentity, BpfRules, CredRules, FileRules, ListenRules, ModuleRules, MountRules,
    NetworkRules, ServiceRules, MAX_ENRICH_CACHE_MS,
};
use crate::events::{
    cap_bit, current_user_ns_inum, AccessHook, AccessInfo, CredAttempt, CredChange, CredSnapshot,
    FileOp, GidQuad, IdQuad, InodeId, Kind, WARDEN_CRED_ATTEMPT_ENTRY, WARDEN_CRED_ATTEMPT_RESULT,
    WARDEN_CRED_ATTEMPT_SETUID, WARDEN_INTENT_READ, WARDEN_INTENT_WRITE,
};

/// A connect Event from `pid`, destined for `dest`, tagged as inside the app
/// cgroup or not by choosing a cgroup string the config will/won't match.
fn connect_event(dest: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Connect,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: 33,
        target_pid: 0,
        aux: 0,
        ts_ns: 0,
        comm: "granian".into(),
        filename: String::new(),
        dest: Some(dest.to_string()),
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A SIGNAL Event: `comm` (pid `actor_pid`) signals protected `target_pid` with
/// `kill(2)` semantics — every SIGNAL record the kernel writes carries a class,
/// so set `signal_delivery` on the result for a `tkill`/`sigqueue`/timer shape.
fn signal_event(actor_pid: u32, comm: &str, sig: u32, target_pid: u32) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Signal,
        actor_pid,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid,
        aux: sig,
        ts_ns: 0,
        comm: comm.into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: Some(SignalDelivery::User),
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A CREDS Event: `comm` did a privilege raise from `old_uid`→`new_uid` with
/// effective capability masks `cap_old`→`cap_new`. Actor pid is this process
/// so the "" cgroup match in `detector_with` counts it as in-app.
fn creds_event(comm: &str, old_uid: u32, new_uid: u32, cap_old: u64, cap_new: u64) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Creds,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: old_uid,
        target_pid: 0,
        // CREDS judges read `creds`, not `aux`. Keeping the new uid out of
        // this generic slot stops a synthetic fixture from manufacturing a
        // second, log-visible copy of the credential-field source.
        aux: 0,
        ts_ns: 0,
        comm: comm.into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: Some(CredChange {
            old_uid,
            new_uid,
            cap_old,
            cap_new,
            user_ns_changed: false,
            any_id_to_root: false,
            non_eff_cap_gain: false,
        }),
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A detector whose app cgroup is "" — which every real cgroup path contains,
/// so the actor always counts as in-app. Lets the egress rules be exercised
/// without depending on this test process's actual cgroup path.
fn detector_with(network_rules: NetworkRules) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()], // matches any cgroup ⇒ actor is "the app"
        exe_allowlist: vec![],
    };
    cfg.network_rules = network_rules;
    Detector::new(cfg)
}

#[test]
fn splits_ipv4_and_ipv6_destinations() {
    assert_eq!(
        split_ip_port("203.0.113.4:443"),
        (Some("203.0.113.4".into()), Some(443))
    );
    assert_eq!(
        split_ip_port("[2001:db8::1]:8443"),
        (Some("2001:db8::1".into()), Some(8443))
    );
}

#[test]
fn loopback_is_recognised_across_the_whole_block() {
    assert!(is_loopback("127.0.0.1"));
    assert!(is_loopback("127.5.6.7")); // whole /8, not just .0.0.1
    assert!(is_loopback("::1"));
    assert!(!is_loopback("203.0.113.4"));
}

/// An EXEC Event: `comm` exec'd, actor pid defaulting to this process (so the
/// "" cgroup match in `exec_detector_with` counts it as in-app, and its real
/// on-disk exe means the deleted-exe rule stays quiet unless asserted).
fn exec_event(comm: &str) -> Event {
    exec_event_at(comm, &format!("/bin/{comm}"))
}

/// The same event with the `execve` path the kernel reported. This is the
/// axis W2K-15 moves the rule onto: `comm` is 15 bytes the process rewrites
/// with prctl, `filename` is what was actually executed.
fn exec_event_at(comm: &str, filename: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Exec,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: 33,
        target_pid: 0,
        aux: 0,
        ts_ns: 0,
        comm: comm.into(),
        filename: filename.into(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A detector whose app cgroup is "" — matches any real cgroup path, so the
/// actor always counts as in-app. Lets the shell-in-app rule be exercised
/// without depending on this test process's actual cgroup path.
fn exec_detector_with_app() -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()], // matches any cgroup ⇒ actor is "the app"
        exe_allowlist: vec![],
    };
    Detector::new(cfg)
}

#[test]
fn plain_shell_with_no_app_cgroup_is_silent() {
    // The regression guard: with [app] cgroup_contains empty we cannot
    // attribute a shell to the app, so a bare `bash` must NOT be a finding —
    // matching judge_connect/judge_creds/judge_file's quiet-with-empty-config
    // behaviour. (An earlier bug fired on every shell here.)
    let det = Detector::new(Config::safe_default());
    assert!(det.config().app.cgroup_contains.is_empty());
    assert!(det.judge(&exec_event("bash")).is_none());
}

#[test]
fn shell_inside_the_app_cgroup_is_flagged_high() {
    // With an app cgroup configured and the actor inside it, a shell exec is
    // the reverse-shell signal we exist to catch.
    let det = exec_detector_with_app();
    let f = det
        .judge(&exec_event("bash"))
        .expect("a shell in the app cgroup must be a finding");
    assert!(matches!(f.event_type, FindingType::ProcessCreation));
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
    assert_eq!(f.target_pid, None);
}

#[test]
fn every_judged_finding_inherits_the_kernels_event_timestamp() {
    let det = exec_detector_with_app();
    let mut ev = exec_event("bash");
    ev.ts_ns = 1_234_567_890_123_456;
    let f = det
        .judge(&ev)
        .expect("a shell in the app cgroup must produce a finding");
    assert_eq!(f.source_ts_ns, ev.ts_ns);
}

#[test]
fn non_shell_exec_in_the_app_cgroup_is_silent() {
    // Attribution alone isn't a finding: a routine non-shell exec by the app
    // (its own runtime, a helper) must stay quiet.
    let det = exec_detector_with_app();
    assert!(det.judge(&exec_event("granian")).is_none());
}

// ---- W2K-15: identity-based exec detection -------------------------------

#[test]
fn a_shell_named_only_by_its_path_is_still_a_shell() {
    // THE hole this stage closes: the process called itself `worker` — comm
    // is whatever prctl(PR_SET_NAME) was handed — but the executed path is
    // /bin/bash. The comm-only rule stayed silent; the path identity does not.
    let det = exec_detector_with_app();
    let f = det
        .judge(&exec_event_at("worker", "/bin/bash"))
        .expect("an exec whose path names a shell is a finding whatever comm says");
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
    assert_eq!(f.detail["matched_by"], "filename");
    assert_eq!(f.detail["matched_name"], "bash");
}

#[test]
fn the_resolved_path_outranks_comm_in_the_reported_identity() {
    // /bin/sh on Debian is a symlink to dash, so the kernel's resolved exe,
    // the tracepoint path and comm can all disagree. Here only comm and the
    // path name a shell (this test process's exe is the test binary), and the
    // report says which one it believed — the path, not the label.
    let det = exec_detector_with_app();
    let f = det
        .judge(&exec_event_at("sh", "/bin/sh"))
        .expect("sh is a shell by path and by comm");
    assert_eq!(f.detail["matched_by"], "filename");
    assert_eq!(f.detail["matched_name"], "sh");
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
}

#[test]
fn a_renamed_copy_from_tmp_is_flagged_by_where_it_came_from() {
    // `cp /bin/bash /tmp/svc-agent && /tmp/svc-agent` — no shell name anywhere
    // in the event, so the name rule cannot see it. The staging area can: an
    // executable handed out by a world-writable directory, from inside the app.
    let det = exec_detector_with_app();
    let f = det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .expect("a binary staged in /tmp and exec'd by the app is a finding");
    assert!(matches!(f.event_type, FindingType::ProcessCreation));
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.detail["reason"], "untrusted_exe_location");
    assert_eq!(f.detail["staged_path"], "/tmp/svc-agent");
    assert!(
        !f.wants_kill,
        "an unexplained exec must never arm the responder"
    );
}

#[test]
fn a_binary_executed_from_its_installed_path_is_not_staged() {
    let det = exec_detector_with_app();
    assert!(det
        .judge(&exec_event_at("svc-agent", "/usr/local/bin/svc-agent"))
        .is_none());
}

#[test]
fn the_staging_rule_stays_quiet_without_an_app_cgroup() {
    // Same attribution gate as the shell rule: with [app] cgroup_contains
    // empty, /tmp execs are every developer's Tuesday and must not be findings.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .is_none());
}

#[test]
fn an_allowlisted_runtime_is_not_reported_as_staged() {
    // `[app].exe_allowlist` finally consumed: an operator who names the app's
    // real binary vouches for it wherever it lives. Matched on the resolved
    // /proc/<pid>/exe — here this test process's own, which is real.
    let my_exe = exe_of(std::process::id()).expect("the test process has a readable exe");
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![my_exe],
    };
    let det = Detector::new(cfg);
    assert!(det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .is_none());
    // …and the allow cannot silence the shell-name rule: the same declared
    // runtime exec'ing /bin/bash is still an app-context shell.
    let f = det
        .judge(&exec_event_at("svc-agent", "/bin/bash"))
        .expect("exe_allowlist suppresses the location rule only");
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
}

#[test]
fn the_allowlist_is_never_matched_against_comm() {
    // The comm is "svc-agent" and the allowlist names "svc-agent" — a
    // self-vouching process. The resolved exe is this test binary, which is
    // NOT allowlisted, so the /tmp exec still reports.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec!["svc-agent".into()],
    };
    let det = Detector::new(cfg);
    let f = det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .expect("a comm matching the exe allowlist vouches for nothing");
    assert_eq!(f.detail["reason"], "untrusted_exe_location");
}

#[test]
fn the_staging_rule_never_arms_the_responder_even_when_kills_are_enabled() {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.respond.kill_reverse_shell = true;
    let det = Detector::new(cfg);
    let staged = det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .expect("staged exec still reports with kills enabled");
    assert!(!staged.wants_kill);
    // The shell rule keeps honouring the operator's kill switch.
    let shell = det.judge(&exec_event("bash")).expect("shell still flagged");
    assert!(shell.wants_kill);
}

#[test]
fn an_empty_prefix_list_disables_the_staging_rule() {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.exec_rules.untrusted_exe_prefixes.clear();
    let det = Detector::new(cfg);
    assert!(det
        .judge(&exec_event_at("svc-agent", "/tmp/svc-agent"))
        .is_none());
}

#[test]
fn prefix_matching_stops_at_the_directory_boundary() {
    // `/tmpish` is not inside `/tmp`; a raw starts_with would have flagged a
    // host-wide set of paths and made the rule unreportable.
    assert!(under_dir("/tmp", "/tmp"));
    assert!(under_dir("/tmp/x", "/tmp"));
    assert!(under_dir("/tmp/x/y", "/tmp/"));
    assert!(!under_dir("/tmpish/x", "/tmp"));
    assert!(!under_dir("/tmpx", "/tmp"));
    assert!(!under_dir("/var/tmp/x", "/tmp"));
    // basename / exe-suffix pairing the identity rules depend on.
    assert_eq!(basename("/usr/bin/dash"), "dash");
    assert_eq!(basename("/usr/bin/"), "bin");
    assert_eq!(exe_identity("/tmp/x (deleted)"), "/tmp/x");
    assert_eq!(basename(exe_identity("/tmp/x (deleted)")), "x");
    assert_eq!(exe_identity("/tmp/x"), "/tmp/x");
}

/// Process evidence with the fields the exec rules read chosen by the test.
/// `enrich` reads this host's real `/proc`, whose exe is the test binary — so
/// the resolved-exe axis, the strongest identity W2K-15 adds, is only
/// judgeable through `judge_exec_with`.
fn proc_evidence(comm: &str, exe: Option<&str>, cgroup: Option<&str>) -> ProcessInfo {
    ProcessInfo {
        pid: 4_194_305, // > Linux PID_MAX_LIMIT so synthetic tests never read live host /proc/<pid>/maps
        ppid: 1,
        uid: 33,
        comm: comm.into(),
        exe: exe.map(str::to_string),
        cmdline: None,
        cgroup: cgroup.map(str::to_string),
        starttime: None,
    }
}

/// A detector scoped to a cgroup substring, so attribution is a fact the test
/// sets rather than a property of the machine running it.
fn exec_detector_in_cgroup(needle: &str) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec![needle.into()],
        exe_allowlist: vec![],
    };
    Detector::new(cfg)
}

#[test]
fn the_resolved_exe_catches_a_shell_hiding_behind_an_innocent_name() {
    // Measured on a real host: `ln -s /bin/dash deploy-task`, then exec it.
    // The kernel sets comm from the invoked name — `deploy-task` — while the
    // readlink resolves through the symlink to dash. comm alone was blind.
    let det = exec_detector_in_cgroup("kubepods");
    let e = exec_event_at("deploy-task", "/usr/local/bin/deploy-task");
    let proc = proc_evidence(
        "deploy-task",
        Some("/usr/bin/dash"),
        Some("/kubepods/pod-abc/init.scope"),
    );
    let f = det
        .judge_exec_with(&e, &proc)
        .expect("the resolved binary is dash, whatever the invoked name says");
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
    assert_eq!(f.detail["matched_by"], "exe");
    assert_eq!(f.detail["matched_name"], "dash");
    assert_eq!(f.severity, Severity::High);
}

#[test]
fn an_innocent_name_installed_in_a_system_path_stays_silent() {
    // The control the previous test needs: attribution plus an unknown binary
    // in a root-owned directory is not evidence of anything.
    let det = exec_detector_in_cgroup("kubepods");
    let e = exec_event_at("helper-agent", "/usr/local/bin/helper-agent");
    let proc = proc_evidence(
        "helper-agent",
        Some("/usr/local/bin/helper-agent"),
        Some("/kubepods/pod-abc/init.scope"),
    );
    assert!(det.judge_exec_with(&e, &proc).is_none());
}

#[test]
fn a_missing_tracepoint_path_still_judges_on_the_resolved_exe() {
    // `filename` is read best-effort in the kernel and can arrive zeroed. The
    // exe identity must not depend on it.
    let det = exec_detector_in_cgroup("kubepods");
    let e = exec_event_at("worker", "");
    let proc = proc_evidence("worker", Some("/usr/bin/bash"), Some("/kubepods/x"));
    assert!(e.filename.is_empty());
    let f = det
        .judge_exec_with(&e, &proc)
        .expect("an empty path leaves the readlink");
    assert_eq!(f.detail["matched_by"], "exe");
    assert_eq!(f.detail["matched_name"], "bash");
}

#[test]
fn a_fileless_shell_is_reported_as_fileless() {
    // deleted-exe outranks the name match: the Critical finding already says
    // everything the High one would, and it is the one an operator acts on.
    let det = exec_detector_in_cgroup("kubepods");
    let e = exec_event_at("agent", "/tmp/svc-agent");
    let proc = proc_evidence(
        "agent",
        Some("/tmp/svc-agent (deleted)"),
        Some("/kubepods/x"),
    );
    let f = det.judge_exec_with(&e, &proc).unwrap();
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "deleted_exe");
}

#[test]
fn a_shell_keeps_its_name_after_the_deleted_suffix_is_stripped() {
    // With the fileless rule off, "(deleted)" must not hide that the binary
    // was bash: the suffix is stripped before matching, not the path.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["kubepods".into()],
        exe_allowlist: vec![],
    };
    cfg.exec_rules.flag_deleted_exe = false;
    let det = Detector::new(cfg);
    let e = exec_event_at("agent", "/tmp/bash");
    let proc = proc_evidence("agent", Some("/tmp/bash (deleted)"), Some("/kubepods/x"));
    let f = det.judge_exec_with(&e, &proc).unwrap();
    assert_eq!(f.detail["reason"], "shell_in_app_cgroup");
    assert_eq!(f.detail["matched_by"], "exe");
    assert_eq!(f.detail["matched_name"], "bash");
}

#[test]
fn the_exe_allowlist_suppresses_only_the_path_it_names() {
    // Deterministic version of the allowlist gate: the staged copy `/tmp/x` is
    // vouched for while it is on the list, and reported the moment the
    // resolved exe is a different path — no comm involved anywhere.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["kubepods".into()],
        exe_allowlist: vec!["/tmp/svc-agent".into()],
    };
    let det = Detector::for_explain(
        cfg,
        FabricatedEvidence {
            exe: Some("/tmp/svc-agent".into()),
            cmdline: None,
            cgroup: Some("/kubepods/x".into()),
        },
    );
    let e = exec_event_at("svc-agent", "/tmp/svc-agent");
    let proc = proc_evidence("svc-agent", Some("/tmp/svc-agent"), Some("/kubepods/x"));
    assert!(det.judge_exec_with(&e, &proc).is_none());

    let moved = proc_evidence("svc-agent", Some("/tmp/svc-agent2"), Some("/kubepods/x"));
    let f = det
        .judge_exec_with(&e, &moved)
        .expect("a different binary is not covered by the allowlist");
    assert_eq!(f.detail["reason"], "untrusted_exe_location");
    // …and an allowlisted path is never vouched for when it is deleted.
    let ghost = proc_evidence(
        "svc-agent",
        Some("/tmp/svc-agent (deleted)"),
        Some("/kubepods/x"),
    );
    let f = det.judge_exec_with(&e, &ghost).unwrap();
    assert_eq!(f.detail["reason"], "deleted_exe");
}

#[test]
fn unlisted_egress_from_the_app_is_flagged_high() {
    // The strictest, most common posture: empty allowlist means the worker is
    // expected to make no outbound connections, so any is a finding.
    let det = detector_with(NetworkRules::default());
    let f = det.judge(&connect_event("203.0.113.4:443")).unwrap();
    assert!(matches!(f.event_type, FindingType::NetworkConnect));
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.target_pid, None);
}

#[test]
fn allowlisted_destination_is_silent() {
    let det = detector_with(NetworkRules {
        egress_allow: vec!["203.0.113.4:443".into()],
        ..NetworkRules::default()
    });
    assert!(det.judge(&connect_event("203.0.113.4:443")).is_none());
}

#[test]
fn a_denied_destination_is_a_critical_observe_only_finding() {
    // Phase 3: the deny rule must never be reported as a block. There is no
    // cgroup egress deny program in this build, so the finding is critical
    // (an operator must see it) while its own JSON says traffic_blocked=false
    // and wants_kill=false.
    for rules in [
        NetworkRules {
            deny_destinations: vec!["203.0.113.9:4444".into()],
            ..NetworkRules::default()
        },
        NetworkRules {
            // The bare-IP spelling must match too, as with egress_allow.
            deny_destinations: vec!["203.0.113.9".into()],
            ..NetworkRules::default()
        },
    ] {
        let det = detector_with(rules);
        let f = det
            .judge(&connect_event("203.0.113.9:4444"))
            .expect("a denied destination must produce a finding");
        assert_eq!(f.severity, Severity::Critical);
        assert!(
            !f.wants_kill,
            "a network deny must not request a process kill"
        );
        assert_eq!(f.detail["reason"], "egress_denied_by_policy");
        assert_eq!(f.detail["policy_decision"]["traffic_blocked"], false);
        assert_ne!(f.detail["policy_decision"]["enforcement_state"], "ENFORCE");
        assert_eq!(f.detail["policy_decision"]["action"], "DENY");
        let wire = serde_json::to_string(&f).unwrap();
        assert!(!wire.contains("api_key"));
    }
}

#[test]
fn phase4_a_regular_beacon_produces_one_confidence_bearing_no_kill_finding() {
    let det = detector_with(NetworkRules::default());
    det.set_ring_loss_ratio(Some(0.0));
    let mut found = None;
    for sec in [0u64, 49, 121, 179, 240, 310, 358, 400, 460] {
        let mut e = connect_event("203.0.113.11:443");
        e.ts_ns = sec * 1_000_000_000;
        let verdict = det.judge(&e);
        // The first dials legitimately produce the generic egress finding;
        // keep feeding the tracker until the behavioural rule fires.
        if verdict
            .as_ref()
            .is_some_and(|v| v.event_type_str() == "endpoint:c2_beaconing")
        {
            found = verdict;
            break;
        }
    }
    let f = found.expect("a jittered cadence must eventually fire");
    assert_eq!(f.event_type_str(), "endpoint:c2_beaconing");
    assert!(!f.wants_kill, "local C2 confidence never requests a kill");
    assert!(f.severity <= Severity::High, "C2 alone is never Critical");
    assert_eq!(f.detail["detector"], "local_beaconing_v1");
    assert_eq!(f.detail["reason"], "periodic_connect_beaconing");
    assert_eq!(f.detail["enforcement_requested"], false);
    assert_eq!(f.detail["unsupported_inputs"].as_array().unwrap().len(), 3);
    assert!(f.summary.contains("NOT blocked"));
}

#[test]
fn phase4_ring_loss_weakens_the_finding_confidence() {
    fn confidence_at(ratio: Option<f64>) -> f64 {
        let det = detector_with(NetworkRules::default());
        det.set_ring_loss_ratio(ratio);
        let mut found = None;
        for sec in [0u64, 49, 121, 179, 240, 310, 358, 400, 460] {
            let mut e = connect_event("203.0.113.12:443");
            e.ts_ns = sec * 1_000_000_000;
            let verdict = det.judge(&e);
            if verdict
                .as_ref()
                .is_some_and(|v| v.event_type_str() == "endpoint:c2_beaconing")
            {
                found = verdict;
                break;
            }
        }
        found.expect("a beacon must fire at this confidence").detail["confidence"]
            .as_f64()
            .unwrap()
    }
    let clean = confidence_at(Some(0.0));
    let lossy = confidence_at(Some(0.30));
    let unknown = confidence_at(None);
    assert!(lossy < clean, "lost events must weaken the claim");
    assert!(unknown <= 0.65, "an unreadable counter caps confidence");
}

#[test]
fn deny_rules_override_an_allowlisted_port_but_not_an_unspecified_address() {
    // A deny rule is evaluated before the allowlist: listing a port as
    // allowed does not make an explicitly denied destination benign.
    let det = detector_with(NetworkRules {
        deny_destinations: vec!["203.0.113.9:4444".into()],
        allow_ports: vec![4444],
        ..NetworkRules::default()
    });
    assert_eq!(
        det.judge(&connect_event("203.0.113.9:4444"))
            .unwrap()
            .detail["reason"],
        "egress_denied_by_policy"
    );
    // A socket with no peer is not a dial to the denied address at all.
    assert!(det.judge(&connect_event("0.0.0.0:0")).is_none());
}

#[test]
fn l3_01_unspecified_destination_with_nonzero_port_is_judged() {
    let det = detector_with(NetworkRules {
        app_egress_only: false,
        allow_loopback: false,
        ..NetworkRules::default()
    });
    for dest in ["0.0.0.0:4444", "[::]:443", "[::ffff:0.0.0.0]:443"] {
        let f = det
            .judge(&connect_event(dest))
            .expect("non-zero-port unspecified destination must not be suppressed");
        assert_eq!(f.detail["reason"], "egress_not_allowlisted", "{dest}");
        assert_eq!(
            f.detail["dest_port"],
            if dest.ends_with(":4444") { 4444 } else { 443 }
        );
    }
    for dest in ["0.0.0.0:0", "[::]:0", "0.0.0.0", "[::]"] {
        assert!(
            det.judge(&connect_event(dest)).is_none(),
            "{dest} is a genuine no-peer socket state"
        );
    }
}

#[test]
fn l3_02_egress_allow_matches_canonical_endpoints() {
    let det = detector_with(NetworkRules {
        egress_allow: vec![
            " [::ffff:203.0.113.4]:443 ".into(),
            " 203.0.113.9 ".into(),
            "2001:0db8::1".into(),
        ],
        ..NetworkRules::default()
    });
    assert!(det.judge(&connect_event("203.0.113.4:443")).is_none());
    assert!(det.judge(&connect_event("203.0.113.9:8080")).is_none());
    assert!(det.judge(&connect_event("[2001:db8::1]:8443")).is_none());
    assert!(det.judge(&connect_event("203.0.113.4:444")).is_some());
}

#[test]
fn l3_03_high_severity_findings_bind_nonzero_event_timestamp() {
    let ts = 1_726_000_000_123_456_789u64;
    let det = detector_with(NetworkRules::default());
    let mut e = connect_event("203.0.113.4:443");
    e.ts_ns = ts;
    let f = det.judge(&e).expect("unlisted egress finding");
    assert_eq!(f.source_ts_ns, ts);

    let ddet = detector_with(NetworkRules {
        deny_destinations: vec!["203.0.113.4:443".into()],
        ..NetworkRules::default()
    });
    let mut de = connect_event("203.0.113.4:443");
    de.ts_ns = ts;
    let f = ddet.judge(&de).expect("denied destination finding");
    assert_eq!(f.source_ts_ns, ts);

    let fdet = file_detector_with(FileRules::default());
    let me = std::process::id();
    let f = fdet
        .judge(&file_event(me, FileOp::Rename, "report.docx.locked", ts))
        .expect("ransom extension finding");
    assert_eq!(f.source_ts_ns, ts);

    let adet = Detector::new(Config::safe_default());
    let mut a = access_event(AccessHook::Open, WARDEN_INTENT_READ, true, 1000);
    a.ts_ns = ts;
    let f = adet.judge(&a).expect("guarded access finding");
    assert_eq!(f.source_ts_ns, ts);
}

#[test]
fn the_egress_finding_carries_the_transport_the_kernel_reported() {
    // A dial to 203.0.113.4:53/udp (a resolver the app should not use) and the
    // same dial over tcp are different incidents, and the analyst reading the
    // finding cannot tell them apart from the destination alone. The value is
    // the hook's `sk_protocol` read, so a stamped record must surface it.
    let det = detector_with(NetworkRules::default());
    let f = det
        .judge(&Event {
            file_inode: None,
            protocol: Some(Protocol::Udp),
            ..connect_event("203.0.113.4:53")
        })
        .expect("unlisted egress is a finding whatever the transport");
    assert_eq!(f.detail["protocol"], "udp");
}

#[test]
fn a_record_with_no_transport_claim_yields_json_null_never_a_guess() {
    // Two real sources of "no claim": a record written by an eBPF object that
    // predates the packed `aux2`, and a socket whose `sk_protocol` genuinely
    // is 0. Both decode to `None`, and the finding must show that as null
    // rather than inventing "tcp" — an invented transport reads as evidence
    // to whoever triages the finding, and it makes a policy match look
    // confirmed when nothing on the host confirmed it.
    let det = detector_with(NetworkRules::default());
    let f = det.judge(&connect_event("203.0.113.4:443")).unwrap();
    assert!(
        f.detail["protocol"].is_null(),
        "absent transport must stay absent, got {:?}",
        f.detail["protocol"]
    );

    let ldet = listen_detector(ListenRules::default());
    let lf = ldet
        .judge(&listen_event("granian", "0.0.0.0:4444"))
        .expect("unexpected app listener is a finding");
    assert!(
        lf.detail["protocol"].is_null(),
        "absent transport must stay absent, got {:?}",
        lf.detail["protocol"]
    );
    // And when the record does carry one, the listener finding says so.
    let lf = ldet
        .judge(&Event {
            file_inode: None,
            protocol: Some(Protocol::Tcp),
            ..listen_event("granian", "0.0.0.0:4444")
        })
        .unwrap();
    assert_eq!(lf.detail["protocol"], "tcp");
}

#[test]
fn bare_ip_allowlist_matches_any_port() {
    let det = detector_with(NetworkRules {
        egress_allow: vec!["203.0.113.4".into()],
        ..NetworkRules::default()
    });
    assert!(det.judge(&connect_event("203.0.113.4:443")).is_none());
    assert!(det.judge(&connect_event("203.0.113.4:8080")).is_none());
}

#[test]
fn allowed_port_is_silent_regardless_of_host() {
    let det = detector_with(NetworkRules {
        allow_ports: vec![5432],
        ..NetworkRules::default()
    });
    // A Postgres replica on any address is permitted by port.
    assert!(det.judge(&connect_event("10.9.8.7:5432")).is_none());
    // ...but a different port to the same host still fires.
    assert!(det.judge(&connect_event("10.9.8.7:443")).is_some());
}

#[test]
fn loopback_egress_is_silent_by_default() {
    let det = detector_with(NetworkRules::default());
    assert!(det.judge(&connect_event("127.0.0.1:6379")).is_none());
}

#[test]
fn an_unconnected_socket_is_not_egress() {
    // Live shapes from 2026-11-18 (§113.2). `[::]:22` killed sshd-session,
    // `[2a00::]:0` filled the spool, and the zero spellings are the same
    // state. L3-01: only port-less and port-0 unspecified shapes are local
    // socket states; non-zero port dials to 0.0.0.0/:: are judged as egress.
    let det = detector_with(NetworkRules {
        app_egress_only: false,
        ..NetworkRules::default()
    });
    for dest in ["[::]:0", "0.0.0.0:0", "[2a00::]:0", "0.0.0.0", "[::]"] {
        assert!(
            det.judge(&connect_event(dest)).is_none(),
            "{dest} is a local socket state, not a destination"
        );
    }
    for dest in ["0.0.0.0:22", "[::]:22", "[::ffff:0.0.0.0]:443"] {
        assert!(
            det.judge(&connect_event(dest)).is_some(),
            "{dest} has a real port and must be judged as egress"
        );
    }
}

#[test]
fn a_real_destination_still_fires_after_the_unconnected_filter() {
    // The filter must be a hole in the noise, not in the detector.
    let det = detector_with(NetworkRules {
        app_egress_only: false,
        ..NetworkRules::default()
    });
    let finding = det
        .judge(&connect_event("203.0.113.4:443"))
        .expect("a routable dial to an unlisted port must still fire");
    assert!(matches!(finding.event_type, FindingType::NetworkConnect));
}

#[test]
fn app_egress_only_silences_non_app_actors() {
    // app_egress_only with no configured app cgroup ⇒ we can't attribute, so
    // we must NOT flag every connect on the box.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity::default(); // cgroup_contains empty
    cfg.network_rules = NetworkRules::default(); // app_egress_only = true
    let det = Detector::new(cfg);
    assert!(det.judge(&connect_event("203.0.113.4:443")).is_none());
}

#[test]
fn disabling_app_egress_only_flags_any_actor() {
    let det = detector_with(NetworkRules {
        app_egress_only: false,
        ..NetworkRules::default()
    });
    assert!(det.judge(&connect_event("203.0.113.4:443")).is_some());
}

// ── privilege escalation (T5) ────────────────────────────────────────

/// A detector whose app cgroup is "" (matches any cgroup ⇒ actor is the app),
/// with the given cred rules. Lets the privesc rules be exercised without
/// depending on this test process's real cgroup path.
fn cred_detector_with(cred_rules: CredRules) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.cred_rules = cred_rules;
    Detector::new(cfg)
}

#[test]
fn uid_to_root_inside_the_app_is_critical() {
    // The textbook post-exploitation step: a request worker becomes root.
    let det = cred_detector_with(CredRules::default());
    let f = det
        .judge(&creds_event("granian", 33, 0, 0, 0))
        .expect("root transition must be a finding");
    assert!(matches!(f.event_type, FindingType::PrivilegeChange));
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.target_pid, None);
    assert_eq!(f.detail["reason"], "uid_to_root");
    assert_eq!(f.detail["old_uid"], 33);
    assert_eq!(f.detail["new_uid"], 0);
}

#[test]
fn capability_gain_without_root_is_high() {
    // Subtler privesc: no uid change, but CAP_SYS_ADMIN (bit 21) newly held.
    let det = cred_detector_with(CredRules::default());
    let f = det
        .judge(&creds_event("granian", 33, 33, 0, 1 << 21))
        .expect("capability gain must be a finding");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["reason"], "capability_gain");
    assert_eq!(f.detail["gained_caps"], "CAP_SYS_ADMIN");
}

/// A detector judging a hypothetical actor, with only the executable the test
/// chooses. `--explain`'s seam, used here because W2K-30a weighs a `comm` against
/// the `/proc/<pid>/exe` read of the SAME process, and no test can make its own
/// pid answer for both `sudo` and `/usr/bin/sudo`. The cgroup is fabricated too:
/// `app_privesc_only` needs an in-app actor for the suppression question to be
/// the live one.
fn cred_actor(rules: CredRules, exe: Option<&str>) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.cred_rules = rules;
    Detector::for_explain(
        cfg,
        FabricatedEvidence {
            exe: exe.map(str::to_string),
            cmdline: None,
            cgroup: Some("/system.slice/app.slice/worker.service".into()),
        },
    )
}

#[test]
fn expected_privilege_daemons_are_silent() {
    // `sudo` becoming root is what sudo does — not an incident, even in-app —
    // and the raise by a process whose executable could not be read at all is
    // still carried by its name, which is the weaker posture `--check` prints.
    // Both arms are pinned because W2K-30a split them: the name alone is no
    // longer enough when a path was read and contradicts it (test below).
    let det = cred_actor(CredRules::default(), Some("/usr/bin/sudo"));
    assert!(det.judge(&creds_event("sudo", 1000, 0, 0, 0)).is_none());
    let det = cred_actor(CredRules::default(), Some("/usr/sbin/sshd"));
    assert!(det.judge(&creds_event("sshd", 0, 0, 0, 1 << 21)).is_none());
    // RASA-005: Unresolved /proc/<pid>/exe must fail closed rather than
    // allowing a spoofable `comm` to suppress root escalation.
    let det = cred_actor(CredRules::default(), None);
    assert!(det.judge(&creds_event("sudo", 1000, 0, 0, 0)).is_some());
}

#[test]
fn a_forged_privilege_comm_does_not_hide_the_raise() {
    // W2K-30a: the whole privesc finding used to vanish on a comm match alone,
    // and `prctl(PR_SET_NAME)` sets a comm from inside any process. So an
    // attacker that names its exploit `sudo` and escalates to root inside the app
    // was invisible. The executable WAS read here, and it says otherwise.
    let det = cred_actor(CredRules::default(), Some("/tmp/.cache/sudo-shim"));
    let f = det
        .judge(&creds_event("sudo", 1000, 0, 0, 0))
        .expect("an expected name worn by an unexpected binary must fire");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "uid_to_root");
    assert_eq!(f.detail["comm_expected"], true);
    assert_eq!(f.detail["name_spoofed"], true);
    assert_eq!(f.detail["actor_exe"], "/tmp/.cache/sudo-shim");
    // The operator is told which knob makes this silent for the real program.
    assert!(f.detail["how_to_authorize"]
        .as_str()
        .unwrap_or_default()
        .contains("expected_privilege_exes"));
    assert!(
        f.summary.contains("/tmp/.cache/sudo-shim"),
        "the summary must name the executable behind the borrowed name"
    );

    // The same actor with a name nobody claimed is the ordinary finding: the
    // path decides, and the label only changes what the finding can say.
    let plain = cred_actor(CredRules::default(), Some("/tmp/.cache/sudo-shim"))
        .judge(&creds_event("helper", 1000, 0, 0, 0))
        .expect("an unknown name is a finding on its own");
    assert_eq!(plain.detail["comm_expected"], false);
    assert_eq!(plain.detail["name_spoofed"], false);
}

#[test]
fn a_pinned_privilege_exe_authorizes_a_raise_whatever_its_name() {
    // The identity-based answer `expected_privilege_comms` never was: once the
    // operator names the file, a re-titled or oddly-named build of the same
    // program is plumbing, and a differently-named file is not.
    let det = cred_actor(
        CredRules {
            expected_privilege_exes: vec!["/opt/acme/bin/setuid-helper".to_string()],
            ..CredRules::default()
        },
        Some("/opt/acme/bin/setuid-helper"),
    );
    assert!(det
        .judge(&creds_event("not-on-any-list", 1000, 0, 0, 0))
        .is_none());

    // A pinned path that is not the one read authorises nothing — adding a key is
    // not the same as configuring the rule.
    let det = cred_actor(
        CredRules {
            expected_privilege_exes: vec!["/opt/acme/bin/setuid-helper".to_string()],
            ..CredRules::default()
        },
        Some("/opt/acme/bin/other"),
    );
    assert!(det.judge(&creds_event("sudo", 1000, 0, 0, 0)).is_some());
}

#[test]
fn a_pinned_privilege_exe_matches_a_deleted_binary() {
    // An upgrade that replaced the file under a running program leaves
    // `<path> (deleted)` in the link. It is still that executable (W2K-18's
    // rule for loaders), so pinning the path keeps working across an upgrade
    // instead of firing Critical at every package update.
    // W8-M69: A deleted executable must NEVER be cleared by expected_privilege_exes
    // or name_agrees_with_exe — stripping " (deleted)" allowed fileless/replaced binaries
    // to silently escalate privileges.
    let det = cred_actor(
        CredRules {
            expected_privilege_exes: vec!["/usr/bin/sudo".to_string()],
            ..CredRules::default()
        },
        Some("/usr/bin/sudo (deleted)"),
    );
    assert!(det.judge(&creds_event("sudo", 1000, 0, 0, 0)).is_some());
}

#[test]
fn a_spoofed_scanner_comm_does_not_silence_a_read() {
    // W2K-30b: the comm list used to be a switch any process could flip for
    // itself — one prctl(PR_SET_NAME) call to "systemd" and a READ of the
    // protected signer's /proc/<pid>/environ was silent. Now a name only carries
    // a read when the executable we read is that name's binary, and an actor
    // whose path contradicts the claim is recon at Medium.
    let det = Detector::new(Config::safe_default());
    assert!(
        !det.benign_reader("systemd", Some("/tmp/.cache/systemd-scan")),
        "a borrowed name on a different binary is not a scanner"
    );
    assert!(!det.benign_reader("fuser", Some("/tmp/.cache/systemd-scan")));
    // The real daemon, at the path Debian installs it, is still silent — this is
    // not a rule that trades the 192-line storm for a new one.
    assert!(det.benign_reader("systemd", Some("/usr/lib/systemd/systemd")));
    assert!(det.benign_reader("systemd-journal", Some("/usr/lib/systemd/systemd-journald")));
    // RASA-005: Unreadable executables fail closed instead of clearing by comm.
    assert!(!det.benign_reader("systemd", None));

    // End to end, so the suppression is proved at the judge and not only in the
    // predicate it calls.
    let spoofed = Detector::for_explain(
        Config::safe_default(),
        FabricatedEvidence {
            exe: Some("/tmp/.cache/systemd-scan".into()),
            cmdline: None,
            cgroup: None,
        },
    );
    let f = spoofed
        .judge(&ptrace_event("systemd", 0x01))
        .expect("a spoofed scanner name must surface as recon");
    assert_eq!(f.severity, Severity::Medium);
    assert!(matches!(f.event_type, FindingType::SelfTamper));
    assert_eq!(f.detail["is_attach"], false);

    // The same READ by the genuine path stays silent: the difference the rule
    // draws is the executable, not the name.
    let genuine = Detector::for_explain(
        Config::safe_default(),
        FabricatedEvidence {
            exe: Some("/usr/lib/systemd/systemd".into()),
            cmdline: None,
            cgroup: None,
        },
    );
    assert!(genuine.judge(&ptrace_event("systemd", 0x01)).is_none());
}

#[test]
fn a_pinned_reader_path_silences_a_read_whatever_it_is_called() {
    // The exe allowlist is consulted first and needs no agreement from the name:
    // a runtime built under an odd comm is still the pinned file, and placing a
    // binary at an allowlisted path is a root-level tamper in its own right.
    let det = Detector::new(Config::safe_default());
    assert!(det.benign_reader("whatever-docker-called-it", Some("/usr/bin/runc")));
    // …and the path list decides nothing about an unreadable exe.
    assert!(!det.benign_reader("whatever-docker-called-it", None));
}

#[test]
fn name_and_executable_agreement_is_a_truth_table() {
    // The whole of W2K-30's new gate, pinned without a /proc to trick: a name is
    // evidence when the binary we read is that name's binary.
    let cases: &[(&str, Option<&str>, bool, &str)] = &[
        // The shipped plumbing, path as Debian installs it.
        (
            "sudo",
            Some("/usr/bin/sudo"),
            true,
            "the name is the binary",
        ),
        ("SSHD", Some("/usr/sbin/sshd"), true, "case-insensitive"),
        (
            "systemd",
            Some("/usr/lib/systemd/systemd"),
            true,
            "a daemon in its own dir",
        ),
        (
            "systemd-journal",
            Some("/usr/lib/systemd/systemd-journald"),
            true,
            "comm truncated at TASK_COMM_LEN-1 by the kernel",
        ),
        (
            "runc:[1:CHILD]",
            Some("/usr/bin/runc"),
            true,
            "a re-titled child of the same binary",
        ),
        (
            "sudo",
            Some("/usr/bin/sudo (deleted)"),
            false,
            "W8-M69: deleted executables never agree with comm",
        ),
        // The evasion W2K-30 closes: a borrowed name on a binary that is not it.
        (
            "sudo",
            Some("/tmp/.cache/sudo-shim"),
            false,
            "a shim, not sudo",
        ),
        (
            "systemd",
            Some("/usr/bin/systemd-scan"),
            false,
            "a longer word",
        ),
        (
            "sshd",
            Some("/usr/sbin/sshd-keygen"),
            false,
            "a different program",
        ),
        (
            "sy",
            Some("/usr/bin/systemd"),
            false,
            "a prefix nobody truncates to",
        ),
        (
            "systemdx",
            Some("/usr/bin/systemd"),
            false,
            "a suffix with no separator",
        ),
        ("sudo", Some("/"), false, "no basename at all"),
        (
            "",
            Some("/usr/bin/sudo"),
            false,
            "an empty name claims nothing",
        ),
        // RASA-005: Fail closed when executable is unreadable.
        ("sudo", None, false, "unreadable executable fails closed"),
    ];
    for (comm, exe, want, why) in cases {
        assert_eq!(
            name_agrees_with_exe(comm, *exe),
            *want,
            "{comm:?} against {exe:?}: {why}"
        );
    }
}

#[test]
fn capability_gain_can_be_disabled_while_root_still_fires() {
    // With flag_capability_gain off, a pure cap gain is silent…
    let det = cred_detector_with(CredRules {
        flag_capability_gain: false,
        ..CredRules::default()
    });
    assert!(det
        .judge(&creds_event("granian", 33, 33, 0, 1 << 21))
        .is_none());
    // …but an outright root transition is never suppressed by that toggle.
    assert!(det.judge(&creds_event("granian", 33, 0, 0, 0)).is_some());
}

#[test]
fn app_privesc_only_silences_non_app_actors() {
    // app_privesc_only with no configured app cgroup ⇒ we can't attribute, so
    // we must NOT flag every `sudo` on the box.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity::default(); // cgroup_contains empty
    cfg.cred_rules = CredRules::default(); // app_privesc_only = true
    let det = Detector::new(cfg);
    assert!(det.judge(&creds_event("attacker", 33, 0, 0, 0)).is_none());
}

#[test]
fn disabling_app_privesc_only_flags_any_actor() {
    let det = cred_detector_with(CredRules {
        app_privesc_only: false,
        ..CredRules::default()
    });
    assert!(det.judge(&creds_event("attacker", 33, 0, 0, 0)).is_some());
}

// ── module load / rootkit (T6) ───────────────────────────────────────

/// A MODULE Event: a module named `module` loaded with taint flags `taints`.
/// The name rides in on `filename`, exactly as the kernel tracepoint delivers
/// it; there is no per-process attribution for a host-global module load.
fn module_event(module: &str, taints: u32) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Module,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: taints,
        ts_ns: 0,
        comm: "insmod".into(),
        filename: module.to_string(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

#[test]
fn a_runtime_module_load_is_critical_by_default() {
    // Empty allowlist ⇒ any runtime module load is the rootkit signature.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&module_event("evil_rootkit", 0))
        .expect("a non-allowlisted module load must be a finding");
    assert!(matches!(f.event_type, FindingType::ModuleLoad));
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.target_pid, None);
    assert!(!f.wants_kill); // report-only: the module is already in-kernel
    assert_eq!(f.detail["module"], "evil_rootkit");
    assert_eq!(f.detail["reason"], "module_not_allowlisted");
}

#[test]
fn an_allowlisted_module_is_silent() {
    let mut cfg = Config::safe_default();
    cfg.module_rules = ModuleRules {
        allow_modules: vec!["wireguard".into()],
        ..ModuleRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det.judge(&module_event("wireguard", 0)).is_none());
    // A different module still fires — the allowlist is exact, not a prefix.
    assert!(det.judge(&module_event("wireguard_evil", 0)).is_some());
}

#[test]
fn module_severity_ceiling_is_configurable() {
    let mut cfg = Config::safe_default();
    cfg.module_rules = ModuleRules {
        allow_modules: vec![],
        severity: "high".into(),
    };
    let det = Detector::new(cfg);
    let f = det.judge(&module_event("late_fs_driver", 0)).unwrap();
    assert_eq!(f.severity, Severity::High);
}

#[test]
fn an_unknown_module_severity_falls_back_to_critical() {
    // A typo'd severity must fail safe (loudest), never silently mis-tag.
    let mut cfg = Config::safe_default();
    cfg.module_rules = ModuleRules {
        allow_modules: vec![],
        severity: "apocalyptic".into(),
    };
    let det = Detector::new(cfg);
    let f = det.judge(&module_event("x", 0)).unwrap();
    assert_eq!(f.severity, Severity::Critical);
}

// ── ransomware / file tamper (T2/T9) ─────────────────────────────────

/// A FILE Event: actor `pid`, operation `op`, affected leaf `name`, stamped
/// at `ts_ns`. Actor pid defaults to this process so the "" cgroup match in
/// `file_detector_with` counts it as in-app.
fn file_event(pid: u32, op: FileOp, name: &str, ts_ns: u64) -> Event {
    Event {
        file_inode: None,
        kind: Kind::File,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 33,
        target_pid: 0,
        aux: op as u32,
        ts_ns,
        comm: "granian".into(),
        filename: name.to_string(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A detector whose app cgroup is "" (matches any cgroup ⇒ actor is the app),
/// with the given file rules. Lets the extension/burst rules be exercised
/// without depending on this test process's real cgroup path.
fn file_detector_with(file_rules: FileRules) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.file_rules = file_rules;
    Detector::new(cfg)
}

#[test]
fn a_rename_into_a_ransom_extension_is_critical() {
    let det = file_detector_with(FileRules::default());
    let me = std::process::id();
    let f = det
        .judge(&file_event(me, FileOp::Rename, "report.docx.locked", 0))
        .expect("a ransom-extension rename must be a finding");
    assert!(matches!(f.event_type, FindingType::FileTamper));
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "ransom_extension");
    assert_eq!(f.detail["matched_extension"], ".locked");
}

#[test]
fn a_routine_rename_is_silent() {
    // A rename that isn't into a ransom extension, below the burst threshold,
    // is the common case and must not fire.
    let det = file_detector_with(FileRules::default());
    let me = std::process::id();
    assert!(det
        .judge(&file_event(me, FileOp::Rename, "report.docx.tmp", 0))
        .is_none());
}

#[test]
fn a_watched_name_fires_for_any_actor_even_outside_the_app() {
    // watch_names is the one rule not gated by app attribution: destroying a
    // keystore matters whoever does it. Use a pid that ISN'T ours and rules
    // that would otherwise stay silent (app_files_only, no burst).
    let det = file_detector_with(FileRules {
        app_files_only: true,
        watch_names: vec!["id_rsa".into(), ".env".into()],
        burst_threshold: 0,
        ..FileRules::default()
    });
    let stranger = 999_999; // not this process ⇒ not in the "" app cgroup match
    let f = det
        .judge(&file_event(stranger, FileOp::Unlink, "id_rsa", 0))
        .expect("a watched-name unlink must fire regardless of actor");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "watched_name");
    assert_eq!(f.detail["operation"], "unlink");
}

#[test]
fn app_files_only_silences_non_app_actors_for_extension_and_burst() {
    // With app_files_only and no configured app cgroup, a ransom-extension
    // rename by an unattributable actor must stay silent (we can't tell it
    // from a build). Only watch_names would fire, and none is configured.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity::default(); // no app cgroup
    cfg.file_rules = FileRules::default();
    let det = Detector::new(cfg);
    assert!(det
        .judge(&file_event(999_999, FileOp::Rename, "x.locked", 0))
        .is_none());
}

#[test]
fn a_modification_burst_from_one_actor_is_critical() {
    // A low threshold over a wide window: the Nth op within the window trips
    // the behavioural rule even though no single name is a ransom extension.
    let det = file_detector_with(FileRules {
        ransom_extensions: vec![], // isolate the burst rule
        burst_threshold: 5,
        burst_window_secs: 10,
        ..FileRules::default()
    });
    let me = std::process::id();
    let sec = 1_000_000_000u64;
    // Four ops: below threshold, all silent.
    for i in 0..4 {
        assert!(det
            .judge(&file_event(me, FileOp::Unlink, "f", i * sec))
            .is_none());
    }
    // The fifth within the window trips it.
    let f = det
        .judge(&file_event(me, FileOp::Unlink, "f", 4 * sec))
        .expect("the burst threshold must trip a finding");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "modification_burst");
    assert_eq!(f.detail["ops_in_window"], 5);
}

#[test]
fn stale_ops_age_out_of_the_burst_window() {
    // Ops spread wider than the window never accumulate: each is alone in its
    // window, so the count stays at 1 and nothing fires.
    let det = file_detector_with(FileRules {
        ransom_extensions: vec![],
        burst_threshold: 3,
        burst_window_secs: 2,
        ..FileRules::default()
    });
    let me = std::process::id();
    let sec = 1_000_000_000u64;
    // Ten ops, each 5s apart — always outside the 2s window from the last.
    for i in 0..10 {
        assert!(det
            .judge(&file_event(me, FileOp::Rename, "f.tmp", i * 5 * sec))
            .is_none());
    }
}

#[test]
fn the_burst_map_forgets_actors_whose_ops_have_all_aged_out() {
    // One entry per pid, all stamped at t=0. None can contribute to a burst
    // at t=10s with a 1s window, so the prune must drop them instead of
    // carrying a deque per pid for the life of the process.
    let det = Detector::new(Config::safe_default());
    for pid in 1..=BURST_MAP_PRUNE_AT as u32 {
        det.record_and_count_burst(pid, 0, 1);
    }
    assert_eq!(det.file_bursts.borrow().len(), BURST_MAP_PRUNE_AT);

    let sec = 1_000_000_000u64;
    det.record_and_count_burst(999_999, 10 * sec, 1);

    let map = det.file_bursts.borrow();
    assert!(!map.contains_key(&1), "a stale actor must be pruned");
    assert_eq!(map.len(), 1, "only the live actor should remain");
}

#[test]
fn a_zero_burst_threshold_disables_the_burst_rule() {
    let det = file_detector_with(FileRules {
        ransom_extensions: vec![],
        burst_threshold: 0,
        burst_window_secs: 5,
        ..FileRules::default()
    });
    let me = std::process::id();
    // A thousand ops in the same instant: still silent, the rule is off.
    for _ in 0..1000 {
        assert!(det.judge(&file_event(me, FileOp::Unlink, "f", 0)).is_none());
    }
}

// ── persistence / new service (T3) ───────────────────────────────────

/// A SERVICE Event: actor `pid` created a file whose rebuilt trailing path is
/// `path`. The path arrives already joined (the decoder rebuilt it from the
/// kernel's component ladder); the detector matches it against the
/// persistence-dir list.
fn service_event(pid: u32, path: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Service,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: crate::events::ServiceOp::Create as u32,
        ts_ns: 0,
        comm: "sh".into(),
        filename: path.to_string(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

#[test]
fn a_write_into_a_persistence_dir_is_critical_by_default() {
    // A rogue systemd unit dropped under /etc/systemd/system, empty allowlist
    // ⇒ the persistence signature. Critical, report-only, ANY actor.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&service_event(4242, "/etc/systemd/system/evil.service"))
        .expect("a non-allowlisted persistence write must be a finding");
    assert!(matches!(f.event_type, FindingType::NewService));
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.target_pid, None);
    assert!(!f.wants_kill); // report-only: the artifact is already on disk
    assert_eq!(f.detail["reason"], "persistence_dir");
    assert_eq!(f.detail["operation"], "create");
    assert_eq!(f.detail["path"], "/etc/systemd/system/evil.service");
}

#[test]
fn the_lifecycle_finding_is_distinct_from_the_artifact_create_finding() {
    let det = Detector::new(Config::safe_default());
    let normal = det
        .judge(&service_event(4242, "/etc/systemd/system/evil.service"))
        .expect("the artifact create still raises the existing NewService finding");
    let chained = det.drain_persistence();

    assert!(matches!(normal.event_type, FindingType::NewService));
    assert_eq!(chained.len(), 1);
    let f = &chained[0];
    assert!(matches!(f.event_type, FindingType::PersistenceChain));
    assert_eq!(f.event_type_str(), "endpoint:persistence_chain");
    assert!(!f.wants_kill); // detection only, never a kill request
    assert_eq!(f.detail["stage"], "created");
    assert_eq!(f.detail["mechanism"], "systemd_unit");
    assert_eq!(f.detail["persistence"]["role"], "unit_definition");
    assert_eq!(f.detail["persistence"]["matched_rule"], "systemd_unit_dir");
}

#[test]
fn a_measured_persistence_chain_carries_its_anchor_into_the_finding() {
    let det = Detector::new(Config::safe_default());
    let anchor = 77_777u64;
    let evidence = crate::persistence::EvidenceRecord {
        ts_ns: 1_000,
        source: "service".to_string(),
        operation: "create".to_string(),
        actor_pid: 4242,
        actor_exe: "/usr/bin/sh".to_string(),
        actor_starttime: Some(anchor),
    };
    let actor = crate::persistence::ActorRecord {
        pid: 4242,
        starttime: Some(anchor),
        uid: 0,
        comm: "sh".to_string(),
        exe: "/usr/bin/sh".to_string(),
        cgroup: "system.slice".to_string(),
    };
    let event = crate::persistence::PersistenceEvent {
        source_ts_ns: 1_000,
        stage: crate::persistence::LifecycleStage::Created,
        mechanism: crate::persistence::Mechanism::SystemdUnit,
        role: crate::persistence::ArtifactRole::UnitDefinition,
        path: "/etc/systemd/system/evil.service".to_string(),
        severity_level: 3,
        confidence: "high",
        attribution_confidence: "measured",
        chain: vec!["created"],
        evidence: vec![evidence],
        actors: vec![actor],
        matched_rule: "systemd_unit_dir",
        rationale: "unit definition in a boot directory",
        first_seen_ns: 1_000,
        last_seen_ns: 1_000,
        evicted_artifacts: 0,
        dropped_findings: 0,
        truncated_path_ladder: false,
    };
    let f = det.persistence_finding(event);
    assert_eq!(
        f.process.starttime,
        Some(anchor),
        "the finding must not be weaker than its own measured evidence"
    );
    assert_eq!(f.detail["identity_consistency"], "measured");
    assert_eq!(
        crate::bridge::identity_consistency(&f),
        crate::bridge::IdentityConsistency::Measured
    );
    assert!(
        !f.wants_kill,
        "cross-subsystem visibility adds no authority"
    );
}

#[test]
fn an_unresolved_persistence_chain_never_invents_an_anchor() {
    let det = Detector::new(Config::safe_default());
    let evidence = crate::persistence::EvidenceRecord {
        ts_ns: 1_000,
        source: "service".to_string(),
        operation: "create".to_string(),
        actor_pid: 4242,
        actor_exe: "/usr/bin/sh".to_string(),
        actor_starttime: None,
    };
    let actor = crate::persistence::ActorRecord {
        pid: 4242,
        starttime: None,
        uid: 0,
        comm: "sh".to_string(),
        exe: "/usr/bin/sh".to_string(),
        cgroup: "system.slice".to_string(),
    };
    let event = crate::persistence::PersistenceEvent {
        source_ts_ns: 1_000,
        stage: crate::persistence::LifecycleStage::Created,
        mechanism: crate::persistence::Mechanism::SystemdUnit,
        role: crate::persistence::ArtifactRole::UnitDefinition,
        path: "/etc/systemd/system/evil.service".to_string(),
        severity_level: 3,
        confidence: "high",
        attribution_confidence: "unresolved",
        chain: vec!["created"],
        evidence: vec![evidence],
        actors: vec![actor],
        matched_rule: "systemd_unit_dir",
        rationale: "unit definition in a boot directory",
        first_seen_ns: 1_000,
        last_seen_ns: 1_000,
        evicted_artifacts: 0,
        dropped_findings: 0,
        truncated_path_ladder: false,
    };
    let f = det.persistence_finding(event);
    assert_eq!(f.process.starttime, None);
    assert_eq!(f.detail["identity_consistency"], "unresolved");
    let wire = serde_json::to_string(&f).unwrap();
    assert!(!wire.contains("\"starttime\":0"), "unknown became zero");
}

#[test]
fn executing_a_registered_artifact_advances_the_chain() {
    let det = Detector::new(Config::safe_default());
    let _ = det.judge(&service_event(4242, "/etc/cron.d/beacon"));
    let _ = det.drain_persistence();

    let _ = det.judge(&exec_event_at("sh", "/etc/cron.d/beacon"));
    let chained = det.drain_persistence();
    assert!(
        chained
            .iter()
            .any(|f| f.detail["stage"] == "execution_observed"),
        "the artifact's own execution is the strongest observable stage"
    );
}

#[test]
fn a_non_persistence_create_produces_no_lifecycle_finding() {
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&service_event(4242, "/home/user/notes.txt"))
        .is_none());
    assert!(det.drain_persistence().is_empty());
}

#[test]
fn an_ordinary_file_create_outside_persistence_dirs_is_silent() {
    // The overwhelming common case: a create somewhere mundane. Must not fire —
    // otherwise every file written on the box is a finding.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&service_event(4242, "/home/user/notes.txt"))
        .is_none());
    assert!(det
        .judge(&service_event(4242, "/tmp/build/output.o"))
        .is_none());
    assert!(det
        .judge(&service_event(4242, "/var/lib/app/cache.db"))
        .is_none());
}

#[test]
fn a_persistence_write_fires_for_any_actor_ignoring_app_cgroup() {
    // Unlike egress, persistence isn't app-attributed: a foothold in a cron dir
    // is an incident whoever wrote it. A stranger pid (not in any app cgroup)
    // with the default no-app-cgroup posture must still fire.
    let det = Detector::new(Config::safe_default()); // [app] cgroup_contains empty
    let f = det
        .judge(&service_event(999_999, "/etc/cron.d/backdoor"))
        .expect("a cron persistence write must fire regardless of actor");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "persistence_dir");
}

#[test]
fn an_allowlisted_persistence_path_is_silent() {
    // A sanctioned unit our own provisioning lays down: under a watched dir but
    // on allow_paths, so it must stay silent — while a sibling still fires.
    let mut cfg = Config::safe_default();
    cfg.service_rules = ServiceRules {
        allow_paths: vec!["/etc/systemd/system/warden.service".into()],
        ..ServiceRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det
        .judge(&service_event(1, "/etc/systemd/system/warden.service"))
        .is_none());
    assert!(det
        .judge(&service_event(1, "/etc/systemd/system/evil.service"))
        .is_some());
}

#[test]
fn service_severity_is_configurable_and_falls_back_to_critical() {
    // A configured ceiling is honoured…
    let mut cfg = Config::safe_default();
    cfg.service_rules = ServiceRules {
        severity: "high".into(),
        ..ServiceRules::default()
    };
    let det = Detector::new(cfg);
    let f = det.judge(&service_event(1, "/etc/cron.d/x")).unwrap();
    assert_eq!(f.severity, Severity::High);

    // …and a typo'd severity fails safe (loudest) rather than mis-tagging.
    let mut cfg = Config::safe_default();
    cfg.service_rules = ServiceRules {
        severity: "apocalyptic".into(),
        ..ServiceRules::default()
    };
    let det = Detector::new(cfg);
    let f = det.judge(&service_event(1, "/etc/cron.d/x")).unwrap();
    assert_eq!(f.severity, Severity::Critical);
}

#[test]
fn an_empty_service_path_is_silent() {
    // Every ladder read failed ⇒ empty path. Unattributable, so silent rather
    // than a fabricated finding.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&service_event(4242, "")).is_none());
}

#[test]
fn an_empty_persistence_dir_list_disables_the_verdict() {
    // With no persistence dirs configured, nothing is a persistence location —
    // every create is allowlisted. The sensor's verdict is fully operator-tunable.
    let mut cfg = Config::safe_default();
    cfg.service_rules = ServiceRules {
        persistence_dirs: vec![],
        ..ServiceRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det
        .judge(&service_event(1, "/etc/systemd/system/evil.service"))
        .is_none());
}

// ---- listen (bind-shell / inbound backdoor) --------------------------------

/// A LISTEN Event bound to `endpoint` ("ip:port"). Actor pid is this process
/// so an "" app-cgroup match counts it as in-app.
fn listen_event(comm: &str, endpoint: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Listen,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: 33,
        target_pid: 0,
        aux: 0,
        ts_ns: 0,
        comm: comm.into(),
        filename: String::new(),
        dest: Some(endpoint.to_string()),
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A detector whose app cgroup is "" (matches any) with the given listen rules.
fn listen_detector(rules: ListenRules) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.listen_rules = rules;
    Detector::new(cfg)
}

#[test]
fn an_app_listener_on_an_unexpected_port_is_a_high_backdoor_finding() {
    // The worker itself opened a listener on an odd port with no allowlist —
    // the textbook bind-shell shape. High, and killable like a reverse shell.
    let det = listen_detector(ListenRules::default());
    let f = det
        .judge(&listen_event("granian", "0.0.0.0:4444"))
        .expect("an unexpected app listener must be a finding");
    assert!(matches!(f.event_type, FindingType::ListenBackdoor));
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.target_pid, None);
    assert_eq!(f.detail["reason"], "listener_not_allowlisted");
    assert_eq!(f.detail["bind_port"], 4444);
}

#[test]
fn a_listener_on_a_sanctioned_service_port_is_silent() {
    // The app's own service port (8000) is expected; must not fire.
    let det = listen_detector(ListenRules {
        allow_ports: vec![8000],
        ..ListenRules::default()
    });
    assert!(det
        .judge(&listen_event("granian", "0.0.0.0:8000"))
        .is_none());
    // …but a different port on the same box still fires.
    assert!(det
        .judge(&listen_event("granian", "0.0.0.0:4444"))
        .is_some());
}

#[test]
fn a_loopback_listener_is_silent_when_loopback_is_allowed() {
    // A local-only helper bound to 127.0.0.1 is unreachable off-box, so it
    // cannot be an inbound backdoor — silent under the default allow_loopback.
    let det = listen_detector(ListenRules::default());
    assert!(det
        .judge(&listen_event("python", "127.0.0.1:9001"))
        .is_none());
    // With loopback hunting turned on, the same bind becomes a finding.
    let det = listen_detector(ListenRules {
        allow_loopback: false,
        ..ListenRules::default()
    });
    assert!(det
        .judge(&listen_event("python", "127.0.0.1:9001"))
        .is_some());
}

#[test]
fn a_listener_outside_the_app_cgroup_is_silent() {
    // With the default no-app-cgroup dev posture, app_listen_only means an
    // unattributable listener (sshd, systemd socket) stays quiet — the same
    // stance as egress. safe_default has an EMPTY app cgroup.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&listen_event("sshd", "0.0.0.0:22")).is_none());
}

// ---- bpf program load (eBPF rootkit) ---------------------------------------

/// A BPFLOAD Event: `comm` loaded a program (aux carries the bpf() cmd).
/// Leaves `bpf_prog_type` unset (None ⇒ decoded as UNSPEC/unknown), the "we
/// couldn't read the type" case that must fail toward surfacing.
fn bpf_event(comm: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::BpfLoad,
        actor_pid: 4242,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: 5, // BPF_PROG_LOAD
        ts_ns: 0,
        comm: comm.into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

/// A BPFLOAD Event of a specific `bpf_prog_type` (numeric enum): the depth
/// dimension the sensor uses to tell an implant hook from a benign filter.
fn bpf_event_typed(comm: &str, prog_type: u32) -> Event {
    Event {
        file_inode: None,
        bpf_prog_type: Some(prog_type),
        ..bpf_event(comm)
    }
}

/// A pid the kernel cannot hand out, so `/proc/<pid>/exe` and `/proc/<pid>/stat`
/// are UNREADABLE for certain. Since W2K-18 the readability of that exe decides
/// which rule answers, so a test that means "the loader already exited" must not
/// lean on a plausible pid: 4242 is free on a freshly booted box and owned by
/// some live process on a long-lived one, and those are different verdicts.
const DEAD_PID: u32 = u32::MAX;

/// A BPFLOAD Event with the loader's pid chosen deliberately — the only variable
/// that says whether userspace could read the loader's identity at enrichment time.
fn bpf_event_from(comm: &str, prog_type: u32, pid: u32) -> Event {
    Event {
        file_inode: None,
        actor_pid: pid,
        ..bpf_event_typed(comm, prog_type)
    }
}

#[test]
fn a_bpf_load_by_an_unknown_loader_is_critical() {
    // An implant-capable eBPF program (kprobe) loaded by a comm not on the
    // tight loader allowlist is the stealth-rootkit signature: Critical,
    // host-global (no cgroup narrowing), report-only (already installed).
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&bpf_event_typed("evil-loader", 2)) // 2 = KPROBE
        .expect("an unknown bpf loader must be a finding");
    assert!(matches!(f.event_type, FindingType::BpfLoad));
    assert_eq!(f.severity, Severity::Critical);
    assert!(!f.wants_kill); // report-only: killing the loader doesn't detach it
    assert_eq!(f.detail["reason"], "bpf_loader_not_allowlisted");
    assert_eq!(f.detail["bpf_cmd"], 5);
    assert_eq!(f.detail["prog_type"], 2);
    assert_eq!(f.detail["prog_type_name"], "kprobe");
}

#[test]
fn a_bpf_load_by_an_allowlisted_loader_is_silent() {
    // Warden itself is on the default allow_loaders, so it never trips its own
    // security_bpf probe — even for an implant-capable program type. W2K-18
    // narrowed that fallback: the comm only carries a load whose executable could
    // NOT be read (the loader exited before enrichment). A live pid here would
    // make the exe readable and the load a finding, so the fixture pins a pid no
    // kernel can allocate — which is also the honest liveness answer for a loader
    // that is not there: `pidfd_open` refuses the number, so it is not `Alive`,
    // and W2K-29's new term leaves the name in charge.
    let det = Detector::new(Config::safe_default());
    // RASA-006: An exited loader spoofing comm="warden" without kernel-inode
    // corroboration against /proc/self/exe must NOT be silently suppressed.
    assert!(det.judge(&bpf_event_from("warden", 2, DEAD_PID)).is_some());
    let mut self_ev = bpf_event_from("warden", 2, DEAD_PID);
    self_ev.actor_exe_file = ExeIdentity::of_path("/proc/self/exe");
    assert!(det.judge(&self_ev).is_none());
}

// ---- io_uring ring creation (reuses the BPFLOAD wire kind) -----------------

/// The kernel submits io_uring ring creations as a BPFLOAD with the
/// `filename` sentinel and the ring shape in `aux`/`aux2`.
fn io_uring_event(comm: &str) -> Event {
    Event {
        file_inode: None,
        kind: Kind::BpfLoad,
        aux: 256, // sq_entries
        comm: comm.into(),
        filename: "io_uring_create".into(),
        bpf_prog_type: Some(0x2), // ring flags, NOT a bpf_prog_type
        ..bpf_event(comm)
    }
}

fn explain_with_exe(exe: Option<&str>) -> Detector {
    Detector::for_explain(
        Config::safe_default(),
        FabricatedEvidence {
            exe: exe.map(Into::into),
            cmdline: None,
            cgroup: None,
        },
    )
}

#[test]
fn io_uring_from_an_installed_runtime_is_silent() {
    // postgres is a real io_uring user; its installed binary lives under
    // /usr/lib/postgresql, so the verified-exe allowlist clears it.
    let det = explain_with_exe(Some("/usr/lib/postgresql/16/bin/postgres"));
    assert!(det.judge(&io_uring_event("postgres")).is_none());
}

#[test]
fn io_uring_with_a_borrowed_comm_is_still_reported() {
    // The comm is attacker-chosen: calling the ring builder "postgres" from
    // a staging path must not reproduce the pre-hardening silent evasion.
    // The generic rootkit layer escalates an ephemeral exe to Critical.
    let det = explain_with_exe(Some("/tmp/.cache/postgres"));
    let f = det
        .judge(&io_uring_event("postgres"))
        .expect("an io_uring ring from a staging path is a finding");
    assert!(matches!(f.event_type, FindingType::BpfLoad));
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "io_uring_evasion_ring_create");
    assert_eq!(f.detail["sq_entries"], 256);
    assert!(!f.wants_kill);
}

#[test]
fn io_uring_from_an_installed_but_unlisted_binary_is_high() {
    // A real binary under a standard system prefix that is not a known io_uring
    // runtime is still unexpected, but it is not the ephemeral-implant case.
    let det = explain_with_exe(Some("/usr/bin/some-new-tool"));
    let f = det
        .judge(&io_uring_event("some-new-tool"))
        .expect("an unlisted installed runtime is a finding");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["reason"], "io_uring_evasion_ring_create");
}

#[test]
fn io_uring_with_unreadable_or_deleted_exe_is_reported() {
    // No exe and a deleted exe both fail the verification, so they surface
    // rather than inherit the allowlist from the comm.
    for exe in [None, Some("/usr/bin/postgres (deleted)")] {
        let det = explain_with_exe(exe);
        assert!(
            det.judge(&io_uring_event("postgres")).is_some(),
            "exe {exe:?} must not be allowlisted"
        );
    }
}

#[test]
fn io_uring_staging_prefix_overrides_a_trusted_dir() {
    // An operator-declared untrusted prefix wins even when it sits under a
    // directory that is otherwise trusted.
    let mut cfg = Config::safe_default();
    cfg.exec_rules.untrusted_exe_prefixes = vec!["/opt/staging".into()];
    let det = Detector::for_explain(
        cfg,
        FabricatedEvidence {
            exe: Some("/opt/staging/postgres".into()),
            cmdline: None,
            cgroup: None,
        },
    );
    assert!(det.judge(&io_uring_event("postgres")).is_some());
}

#[test]
fn only_a_loader_the_kernel_says_is_gone_is_carried_by_its_name() {
    // W2K-29's new term, pinned as the pure decision it is: the name may clear a
    // load only on the kernel's own `ESRCH`. `Unknown` clears too — that is the
    // deliberate no-new-noise choice on a host that refuses `pidfd_open`, and it
    // keeps the pre-stage behaviour rather than inventing a finding — while a
    // positive `Alive` never clears, which is the whole evasion the register
    // named: rename to an allowlisted comm, load a kprobe, stay running.
    assert!(name_only_clears_a_load(Liveness::Gone));
    assert!(!name_only_clears_a_load(Liveness::Alive));
    assert!(name_only_clears_a_load(Liveness::Unknown(libc::EPERM)));
    assert!(name_only_clears_a_load(Liveness::Unknown(libc::ENOSYS)));
    assert!(name_only_clears_a_load(Liveness::Unknown(libc::EINVAL)));
}

#[test]
fn the_pid_table_answers_alive_and_gone_without_proc() {
    // The oracle the judge now trusts has to separate its own answers before the
    // judge may act on them, so all three are measured here rather than assumed:
    // a live pid, one the kernel has just reaped, and a number the kernel refuses
    // to talk about. The middle arm is the point — `ESRCH` is the kernel's own
    // answer that nothing is at that number, and unlike a `/proc` read it is not
    // the same reply a `hidepid=` mount gives for a process it merely hides.
    let me = std::process::id();
    assert!(matches!(pidfd_liveness(me), Liveness::Alive));

    let mut child = std::process::Command::new("sleep")
        .arg("0")
        .spawn()
        .expect("the fixture needs a child to reap");
    let gone = child.id();
    child.wait().expect("reap the child");
    assert!(
        matches!(pidfd_liveness(gone), Liveness::Gone),
        "the reaped pid {gone} must answer ESRCH"
    );

    // A number outside the kernel's pid range is not an answer about liveness at
    // all, and the judge must not read it as one: the fixtures' `IMPOSSIBLE_PID`
    // measures as `EINVAL`, i.e. the same arm a seccomp-refused host lands in.
    assert!(
        !matches!(pidfd_liveness(IMPOSSIBLE_PID), Liveness::Alive),
        "an unallocatable number may not report a load as alive"
    );

    // `--explain` runs have no process behind the event, so a hypothetical must
    // never claim liveness. RASA-006 still applies: an unverified
    // comm="warden" with no kernel-stamped executable is a finding, and the
    // finding says its evidence is name-only.
    let det = Detector::for_explain(
        Config::safe_default(),
        FabricatedEvidence {
            exe: None,
            cmdline: None,
            cgroup: None,
        },
    );
    assert!(!det.loader_is_live(me));
    let unverified = det
        .judge(&bpf_event_from("warden", 2, me))
        .expect("RASA-006: unverified comm=warden must not clear a load in explain mode");
    assert_eq!(
        unverified.detail["authorization"],
        "name-only: the executable could not be read"
    );
}

#[test]
fn a_live_loader_wearing_an_allowlisted_name_is_a_finding() {
    // The case W2K-29 is about, end to end: implant-capable type, allowlisted
    // comm, no readable executable — and the loader is REAL and still running.
    // kthreadd (pid 2) is what makes that deterministic: a kernel thread exists
    // on every Linux host and owns no executable, so `readlink /proc/2/exe`
    // answers `ENOENT` for uid 0 and uid 1000 alike, which is the same `None` the
    // daemon gets for a `hidepid=` process or an exited loader. The event claims
    // "warden" — the default allowlisted loader — because that claim is exactly
    // the string a process chooses for itself.
    let kernel_thread = 2u32;
    assert!(
        exe_of(kernel_thread).is_none(),
        "pid {kernel_thread} must be a live process with no readable executable"
    );
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&bpf_event_from("warden", 2, kernel_thread))
        .expect("a live loader whose exe cannot be read must not be cleared by its name");
    assert!(matches!(f.event_type, FindingType::BpfLoad));
    assert_eq!(f.severity, Severity::Critical);
    assert!(!f.wants_kill, "report-only: the program is installed");
    assert_eq!(
        f.detail["reason"],
        "bpf_loader_comm_allowlisted_loader_live_exe_unreadable"
    );
    assert_eq!(f.detail["loader_alive"], true);
    assert_eq!(f.detail["comm_allowlisted"], true);
    assert_eq!(f.detail["loader_exe"], serde_json::Value::Null);
    assert!(
        f.summary.contains("STILL RUNNING"),
        "the summary has to name the live loader"
    );
    // And it has to say what closes it, because pinning a comm answers nothing.
    assert!(f.detail["how_to_authorize"]
        .as_str()
        .unwrap_or_default()
        .contains("already exited"));
}

#[test]
fn a_forged_comm_does_not_authorize_a_bpf_load() {
    // W2K-18 / spec P0-3: the old rule was `allow_loaders.contains(&event.comm)`,
    // and comm is a string a process sets for itself with one prctl(PR_SET_NAME)
    // call. So any process that renamed itself "warden" could install a kprobe —
    // the stealth-rootkit signature this rule exists to catch — and be silent.
    // The test binary IS a readable-executable actor, so it stands in for that
    // attacker: allowlisted name, executable that is not on any authorised list.
    let me = std::process::id();
    let my_exe = exe_of(me).expect("a running process has a readable /proc/self/exe");
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&bpf_event_from("warden", 2, me))
        .expect("a comm that only imitates an authorized loader must be a finding");
    assert_eq!(
        f.detail["reason"],
        "bpf_loader_comm_allowlisted_exe_not_authorized"
    );
    assert_eq!(f.detail["comm_allowlisted"], true);
    assert_eq!(f.detail["loader_exe"], exe_identity(&my_exe));
    assert_eq!(
        f.detail["authorization"],
        "executable path (allow_loader_exes)"
    );
    // The operator has to be told what to pin, and where.
    assert!(f.detail["how_to_authorize"]
        .as_str()
        .unwrap_or_default()
        .contains("allow_loader_exes"));
    assert!(
        f.summary.contains(exe_identity(&my_exe)),
        "the summary must name the executable it judged"
    );
    // The same actor under its own (unlisted) name is the same finding: the
    // verdict is the path, and the name only changes the `reason` label.
    let plain = det
        .judge(&bpf_event_from("someother", 2, me))
        .expect("an unknown loader with a readable exe is a finding");
    assert_eq!(plain.detail["reason"], "bpf_loader_not_allowlisted");
    assert_eq!(plain.detail["comm_allowlisted"], false);
}

#[test]
fn an_exe_on_allow_loader_exes_authorizes_the_load_whatever_its_name() {
    // The point of the new field: identity, not label. Once the loader's absolute
    // path is pinned, the load is silent under a name nobody would have allowed —
    // and a COMM allowlist of one's own no longer buys a pass for a readable exe.
    let me = std::process::id();
    let raw_exe = exe_of(me).expect("readable /proc/self/exe");
    let my_exe = exe_identity(&raw_exe);
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loaders: vec![],
        allow_loader_exes: vec![my_exe.to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det
        .judge(&bpf_event_from("totally-untrusted", 2, me))
        .is_none());
    assert!(det.judge(&bpf_event_from("warden", 29, me)).is_none());

    // A NON-matching exe list authorises nothing: adding a path is not the same
    // as configuring the rule, and a loader whose exe is readable must not fall
    // back to the comm list to escape it.
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec!["/usr/sbin/definitely-not-this-loader".to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    let f = det
        .judge(&bpf_event_from("warden", 2, me))
        .expect("a readable exe that is not on the list must still fire");
    assert_eq!(f.detail["loader_exe"], my_exe);
}

#[test]
fn a_load_whose_exe_could_not_be_read_falls_back_to_the_name_and_says_so() {
    // The residual gap, deliberately kept honest — for a record that carries no
    // kernel-stamped executable. A loader that exits before userspace enriches the
    // record has no readable exe, so with nothing else on the wire the name list
    // decides it, which is the weaker posture, and the finding must not describe it
    // as identity-based when it sees the other case. The tests below are the case
    // this one cannot cover: the same load, with the file named in the hook.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&bpf_event_from("evil-loader", 2, DEAD_PID))
        .expect("an unknown name with no readable exe is still a finding");
    assert!(f.detail["loader_exe"].is_null());
    assert_eq!(
        f.detail["authorization"],
        "name-only: the executable could not be read"
    );
    assert!(f.summary.contains("(executable unreadable)"));
    assert_eq!(f.detail["reason"], "bpf_loader_not_allowlisted");
    // RASA-006: Unverified exited loader spoofing comm="warden" must NOT be silent.
    assert!(det.judge(&bpf_event_from("warden", 2, DEAD_PID)).is_some());
}

/// A BPFLOAD record for a loader that is already gone (`DEAD_PID`, so `/proc` has
/// nothing to add) plus the inode the hook stamped while it was still alive. This
/// is the shape W2K-29 documented as unanswerable, and the only difference between
/// it and the test above is the two `__u64` slots.
fn bpf_event_kernel_named(comm: &str, exe: ExeIdentity) -> Event {
    Event {
        file_inode: None,
        actor_exe_file: Some(exe),
        ..bpf_event_from(comm, 2, DEAD_PID)
    }
}

/// The identity of a file this test can count on: the test binary itself.
fn exe_identity_of(path: &str) -> ExeIdentity {
    ExeIdentity::of_path(path).unwrap_or_else(|| panic!("{path} should resolve to an inode"))
}

#[test]
fn the_file_the_kernel_named_authorises_a_load_whose_loader_is_already_gone() {
    // W2K-29's residual, closed: the loader exited, so `/proc/<pid>/exe` answers
    // nothing — but the record itself says which file ran, and that file IS the
    // authorised one. The pass is now identity-based rather than name-based, which
    // is the difference between a policy and a hope.
    let raw_exe = exe_of(std::process::id()).expect("readable /proc/self/exe");
    let my_exe = exe_identity(&raw_exe);
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loaders: vec![],
        allow_loader_exes: vec![my_exe.to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    assert!(
        det.judge(&bpf_event_kernel_named("warden", exe_identity_of(my_exe)))
            .is_none(),
        "a kernel-named file that is the authorised file must clear the load"
    );
}

#[test]
fn an_allowlisted_name_does_not_clear_a_load_whose_kernel_named_file_is_not_authorised() {
    // The tightening this stage exists for. Until now, "comm is on allow_loaders" +
    // "the loader exited" was silent, because nothing could contradict the name.
    // Here the kernel contradicts it: the record names the file, and that file is
    // not what the operator authorised. Two real, distinct binaries are enough to
    // say so, and no forged name survives the comparison.
    let raw_exe = exe_of(std::process::id()).expect("readable /proc/self/exe");
    let my_exe = exe_identity(&raw_exe);
    let stranger = exe_identity_of("/bin/true");
    assert_ne!(
        stranger,
        exe_identity_of(my_exe),
        "the test needs two files that are not each other"
    );
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec![my_exe.to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    let f = det
        .judge(&bpf_event_kernel_named("warden", stranger))
        .expect("an allowlisted comm cannot outrank the file the kernel named");
    assert_eq!(
        f.detail["reason"],
        "bpf_loader_kernel_named_exe_not_authorized"
    );
    assert_eq!(f.detail["comm_allowlisted"], true);
    assert!(f.detail["loader_exe"].is_null());
    // The numbers have to reach the operator, or the verdict is unfalsifiable.
    assert_eq!(f.detail["loader_exe_dev"], stranger.dev);
    assert_eq!(f.detail["loader_exe_ino"], stranger.ino);
    assert!(f.detail["authorization"].to_string().contains("dev/ino"));
    assert!(
        f.summary.contains(&stranger.label()),
        "the summary must quote the identity it judged"
    );
    assert!(f.detail["how_to_authorize"]
        .as_str()
        .unwrap_or_default()
        .contains("-inum"));
}

#[test]
fn an_empty_loader_list_gives_the_kernel_inode_nothing_to_be_against() {
    // `allow_loader_exes` is empty in the shipped default, and an empty list is not
    // a deny: with nothing configured, the kernel's pair has no agreed meaning, so
    // this stage must leave the previous posture exactly where it was rather than
    // convert every unconfigured host's exited-loader-plus-allowlisted-name into a
    // finding. Silence here is a choice about what an unconfigured list claims.
    let mut cfg = Config::safe_default();
    assert!(
        cfg.bpf_rules.allow_loader_exes.is_empty(),
        "the premise of this test is the shipped default"
    );
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec![],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    // RASA-006: Even with empty allow_loader_exes, `/bin/true` wearing comm="warden"
    // must NOT be silently suppressed; only `/proc/self/exe` matches Warden itself.
    assert!(det
        .judge(&bpf_event_kernel_named(
            "warden",
            exe_identity_of("/bin/true")
        ))
        .is_some());
}

#[test]
fn an_allowlist_that_resolves_to_no_file_gives_the_kernel_inode_no_verdict() {
    // A configured path that cannot be stat()ed — deleted, or living in a mount
    // namespace this agent cannot see, which is the container deployment shape —
    // contributes no inode. Treating "nothing resolved" as "no match" would convict
    // a load against a file the operator was never able to describe, and would
    // silently turn a packaging change into Critical findings.
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec!["/nonexistent/warden-loader-under-test".to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    // RASA-006: Unresolved allow_loader_exes must fail closed for comm="warden"
    // when the kernel inode is `/bin/true` (not `/proc/self/exe`).
    assert!(det
        .judge(&bpf_event_kernel_named(
            "warden",
            exe_identity_of("/bin/true")
        ))
        .is_some());
    // And the finding it does make for an unknown name says the truth about which
    // evidence ran out: name-only, with the kernel's pair still quoted.
    let f = det
        .judge(&bpf_event_kernel_named(
            "evil-loader",
            exe_identity_of("/bin/true"),
        ))
        .expect("an unknown name is still a finding");
    assert_eq!(f.detail["reason"], "bpf_loader_not_allowlisted");
    assert!(f.detail["authorization"]
        .as_str()
        .unwrap_or_default()
        .starts_with("kernel-captured executable file, compared against nothing"));
}

#[test]
fn a_readable_exe_decides_first_and_the_kernel_inode_cannot_overrule_it() {
    // Precedence, because the two identities can disagree in one direction that
    // matters: the operator authorised this PATH, /proc read it, and the record
    // carries a different inode (a stale or forged claim, or simply a loader
    // re-exec'd from elsewhere). The readable path is the stronger, agreed-upon
    // basis — `allow_loader_exes` holds paths, and a path is what an operator can
    // audit — so the pass must not be revoked by the slot the kernel filled.
    let raw_exe = exe_of(std::process::id()).expect("readable /proc/self/exe");
    let my_exe = exe_identity(&raw_exe);
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec![my_exe.to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    let alive = Event {
        file_inode: None,
        actor_exe_file: Some(exe_identity_of("/bin/true")),
        ..bpf_event_from("totally-untrusted", 2, std::process::id())
    };
    assert!(
        det.judge(&alive).is_none(),
        "an authorised, readable exe is authorised whatever the spare slots say"
    );
}

#[test]
fn a_readable_exe_that_is_not_authorised_is_not_rescued_by_a_matching_inode() {
    // The other half of that precedence, and the one that actually bites: `/proc`
    // says this process runs a file the operator never listed, and the record's
    // spare slots claim it is an authorised inode. Two identities that contradict
    // each other are not averaged — the path is what the list contains and what an
    // operator can audit, so it decides, and the contradiction is reported as the
    // finding it is. (A record cannot forge its own kernel stamp; a mismatch this
    // way means something is wrong with the record, the loader, or both.)
    let raw_exe = exe_of(std::process::id()).expect("readable /proc/self/exe");
    let my_exe = exe_identity(&raw_exe);
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        allow_loader_exes: vec!["/bin/cat".to_string()],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    let f = det
        .judge(&Event {
            file_inode: None,
            actor_exe_file: Some(exe_identity_of("/bin/cat")),
            ..bpf_event_from("warden", 2, std::process::id())
        })
        .expect("a readable exe off the list is not made authorised by a spare slot");
    assert_eq!(
        f.detail["reason"],
        "bpf_loader_comm_allowlisted_exe_not_authorized"
    );
    assert_eq!(f.detail["loader_exe"], my_exe);
    assert_eq!(
        f.detail["authorization"],
        "executable path (allow_loader_exes)"
    );
}

#[test]
fn a_benign_prog_type_load_is_silent_whoever_loads_it() {
    // THE false-positive fix: systemd (pid 1) loads cgroup_skb / cgroup_device
    // filters on every service start. Those cannot hook a syscall or hide a
    // process, so a load of a non-implant type is silent even by a comm that
    // is NOT on allow_loaders — the type gate short-circuits before the loader
    // check. Without this the box drowned in [critical] endpoint:bpf_load from
    // pid 1 (systemd) at every unit start/restart.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&bpf_event_typed("systemd", 8)).is_none()); // CGROUP_SKB
    assert!(det.judge(&bpf_event_typed("systemd", 15)).is_none()); // CGROUP_DEVICE
    assert!(det.judge(&bpf_event_typed("systemd", 1)).is_none()); // SOCKET_FILTER
    assert!(det.judge(&bpf_event_typed("systemd-network", 13)).is_none()); // SOCK_OPS
}

#[test]
fn every_implant_capable_prog_type_by_an_unknown_loader_fires() {
    // Each stealth-capable kind — kprobe, tracepoint, xdp, raw_tracepoint,
    // tracing (fentry), lsm — is a finding when loaded by an unknown comm.
    let det = Detector::new(Config::safe_default());
    for &(t, name) in &[
        (2u32, "kprobe"),
        (5, "tracepoint"),
        (6, "xdp"),
        (17, "raw_tracepoint"),
        (26, "tracing"),
        (29, "lsm"),
    ] {
        let f = det
            .judge(&bpf_event_typed("stranger", t))
            .unwrap_or_else(|| panic!("prog_type {t} ({name}) must fire"));
        assert_eq!(f.detail["prog_type_name"], name);
    }
}

#[test]
fn an_unreadable_prog_type_fails_toward_surfacing() {
    // If the kernel read of attr->prog_type failed, userspace sees UNSPEC (0).
    // We must NOT silently trust it — an unknown type by an unknown loader is
    // still a finding (fail open toward surfacing).
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&bpf_event_typed("stranger", 0)).is_some());
}

#[test]
fn an_empty_bpf_watch_prog_types_disables_the_type_gate() {
    // The maximally-paranoid posture for a host that loads NO BPF of its own:
    // an empty watch_prog_types means every non-allowlisted load fires,
    // whatever its type (even a benign cgroup filter).
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        watch_prog_types: vec![],
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det.judge(&bpf_event_typed("systemd", 8)).is_some()); // CGROUP_SKB now fires
}

#[test]
fn bpf_severity_is_configurable_and_falls_back_to_critical() {
    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        severity: "high".into(),
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    assert_eq!(
        det.judge(&bpf_event_typed("stranger", 2)).unwrap().severity,
        Severity::High
    );

    let mut cfg = Config::safe_default();
    cfg.bpf_rules = BpfRules {
        severity: "nonsense".into(),
        ..BpfRules::default()
    };
    let det = Detector::new(cfg);
    assert_eq!(
        det.judge(&bpf_event_typed("stranger", 2)).unwrap().severity,
        Severity::Critical
    );
}

// ---- mount (container escape / host-fs exposure) ---------------------------

/// A MOUNT Event: `source` (device / bind path) rode in on filename; `flags`
/// in aux (MS_BIND = 4096). The kernel captures no destination context, so
/// these exercise the source/flags rules that are the whole verdict.
fn mount_event(source: &str, flags: u32) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Mount,
        actor_pid: 4242,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 0,
        aux: flags,
        ts_ns: 0,
        comm: "mount".into(),
        filename: source.to_string(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

#[test]
fn a_bind_mount_of_a_watched_host_path_is_a_finding() {
    // The classic container escape: bind-mounting the host /etc into a new
    // mountpoint. Watched source, MS_BIND set ⇒ High, report-only, ANY actor.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&mount_event("/etc", 4096))
        .expect("a bind mount of a watched host path must fire");
    assert!(matches!(f.event_type, FindingType::MountEscape));
    assert_eq!(f.severity, Severity::High);
    assert!(!f.wants_kill); // report-only: the mount already took effect
    assert_eq!(f.detail["reason"], "mount_source_watched");
    assert_eq!(f.detail["bind_mount"], true);
}

#[test]
fn the_docker_socket_bind_is_a_finding() {
    // Mounting the docker socket into a container is full daemon control — a
    // watched source in the defaults.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&mount_event("/var/run/docker.sock", 4096))
        .is_some());
}

#[test]
fn a_non_bind_mount_of_a_watched_source_is_silent_by_default() {
    // A plain filesystem mount (no MS_BIND) is routine admin work even when its
    // source substring is watched: mounting the block device /dev/sdb1, or a
    // tmpfs, must not fire under the default bind_only posture.
    let det = Detector::new(Config::safe_default());
    // W8-HI-17: Unverified non-bind mount of a host block device (/dev/sdb1)
    // is a CAP_SYS_ADMIN container escape vector and must fire MountEscape;
    // routine tmpfs mounts remain silent under bind_only.
    assert!(det.judge(&mount_event("/dev/sdb1", 0)).is_some());
    assert!(det.judge(&mount_event("tmpfs", 0)).is_none());
}

#[test]
fn an_unwatched_mount_source_is_silent() {
    // A mount whose source matches nothing in watch_sources is routine, even as
    // a bind mount (someone bind-mounting their own /home/user/data).
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&mount_event("/home/user/data", 4096)).is_none());
}

#[test]
fn a_non_bind_mount_is_judged_when_bind_only_is_off() {
    // On a host where NO runtime mounts are expected, bind_only can be turned
    // off to police every mount of a watched source, bind or not.
    let mut cfg = Config::safe_default();
    cfg.mount_rules = MountRules {
        bind_only: false,
        ..MountRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det.judge(&mount_event("/dev", 0)).is_some());
}

#[test]
fn an_empty_mount_source_is_silent() {
    // A virtual fs / remount with no source is not the escape shape.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&mount_event("", 4096)).is_none());
}

#[test]
fn an_allowlisted_mount_source_is_silent() {
    // A volume our own orchestrator legitimately mounts: watched substring but
    // on allow_sources ⇒ silent, while a sibling still fires.
    let mut cfg = Config::safe_default();
    cfg.mount_rules = MountRules {
        allow_sources: vec!["/etc/warden".into()],
        ..MountRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det.judge(&mount_event("/etc/warden", 4096)).is_none());
    assert!(det.judge(&mount_event("/etc/shadow", 4096)).is_some());
}

#[test]
fn an_empty_mount_watch_list_disables_the_verdict() {
    let mut cfg = Config::safe_default();
    cfg.mount_rules = MountRules {
        watch_sources: vec![],
        ..MountRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det.judge(&mount_event("/etc", 4096)).is_none());
}

#[test]
fn sandbox_construction_bind_mounts_are_silent() {
    // THE mount false-positive fix. A desktop sandbox (bwrap, flatpak, the
    // polkit agent) assembles its mount namespace by bind-mounting dozens of
    // paths under a private staging root. Their sources CONTAIN "/dev",
    // "/etc", "/proc" as substrings — the old raw `contains()` match flagged
    // every one as a host escape (the 70-finding storm from polkit-agent /
    // bwrap). Under prefix-boundary rejection they are all silent.
    let det = Detector::new(Config::safe_default());
    for src in [
        "/oldroot/dev/null",
        "/oldroot/etc/fonts",
        "/oldroot/proc/cpuinfo",
        "/run/systemd/namespace-abc123/etc",
        "/run/user/1000/.flatpak/instance/dev",
        "/newroot/etc/resolv.conf",
    ] {
        assert!(
            det.judge(&mount_event(src, 4096)).is_none(),
            "sandbox source {src} must be silent"
        );
    }
}

#[test]
fn a_real_host_bind_still_fires_after_boundary_matching() {
    // The other half of the fix: boundary matching must NOT stop catching real
    // escapes. A genuine bind of a host path — the watched dir itself, a child
    // under it, or a host-root bind that EXPOSES a watched dir — all still fire.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&mount_event("/dev", 4096)).is_some()); // exact watched dir
    assert!(det.judge(&mount_event("/etc/shadow", 4096)).is_some()); // child of /etc
    assert!(det.judge(&mount_event("/", 4096)).is_some()); // host root exposes /dev, /etc, …
    assert!(det.judge(&mount_event("/proc/sys", 4096)).is_some()); // child of /proc
}

#[test]
fn boundary_matching_rejects_sibling_directories() {
    // A directory whose name merely STARTS with a watched path but is a
    // different component must not fire: "/etcetera" is not "/etc", "/devices"
    // is not "/dev". The old substring match would have flagged both.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&mount_event("/etcetera/config", 4096)).is_none());
    assert!(det.judge(&mount_event("/devices/pci0000", 4096)).is_none());
    assert!(det.judge(&mount_event("/rootkit-staging", 4096)).is_none());
}

#[test]
fn a_configured_ignore_prefix_can_be_extended() {
    // ignore_source_prefixes is operator-tunable: adding a site-specific
    // staging root suppresses its internals while a real host bind still fires.
    let mut cfg = Config::safe_default();
    cfg.mount_rules = MountRules {
        ignore_source_prefixes: vec!["/var/lib/mysandbox".into()],
        ..MountRules::default()
    };
    let det = Detector::new(cfg);
    assert!(det
        .judge(&mount_event("/var/lib/mysandbox/etc/passwd", 4096))
        .is_none());
    // …but the default sandbox roots are gone now (we replaced the list), so a
    // bare /etc bind still fires — the ignore list narrows, it never widens.
    assert!(det.judge(&mount_event("/etc", 4096)).is_some());
}

/// A detector whose actor is the current (real) process, attributed to the app
/// cgroup by its own cgroup path. Needed because W2K-05's exemption is gated on
/// "inside the app cgroup", which an unresolvable fake pid can never satisfy.
fn contained_detector(mount_rules: MountRules) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app.cgroup_contains =
        vec![cgroup_of(std::process::id()).expect("read the test process cgroup")];
    cfg.mount_rules = mount_rules;
    Detector::new(cfg)
}

/// A throwaway directory to bind through an fd, removed on drop.
struct TempTarget(std::path::PathBuf);

impl TempTarget {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("warden-mount-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("create temp target");
        TempTarget(p)
    }
}

impl Drop for TempTarget {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_contained_actor_cannot_hide_a_host_bind_behind_proc_self_fd() {
    // W2K-05: mount(2) resolves /proc/self/fd/N through the CALLER's fd table,
    // so the literal source reads as sandbox plumbing while the target is any
    // path the fd points at. For an actor inside the app cgroup — a contained
    // attacker breaking out — the prefix no longer silences it: the source is
    // resolved through that actor's /proc and the real target is judged.
    let dir = TempTarget::new("fd");
    let file = std::fs::File::open(&dir.0).expect("open the bind target as an fd");
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);

    let det = contained_detector(MountRules {
        watch_sources: vec![dir.0.to_string_lossy().into_owned()],
        ..MountRules::default()
    });
    let ev = mount_event_by(
        "mount",
        std::process::id(),
        &format!("/proc/self/fd/{fd}"),
        4096,
    );
    let f = det
        .judge(&ev)
        .expect("an fd indirection to a watched dir must fire for a contained actor");
    assert_eq!(f.detail["reason"], "mount_source_indirection");
    assert_eq!(
        f.detail["resolved_source"].as_str(),
        std::fs::canonicalize(&dir.0)
            .ok()
            .as_deref()
            .and_then(|p| p.to_str()),
    );
}

#[test]
fn an_indirection_to_an_unwatched_path_stays_silent() {
    // The same shape resolving to an ordinary path is not an exposure; the
    // resolution exists to judge the TARGET, not to convict the indirection.
    let dir = TempTarget::new("unwatched");
    let file = std::fs::File::open(&dir.0).expect("open the bind target as an fd");
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);

    let det = contained_detector(MountRules::default());
    assert!(det
        .judge(&mount_event_by(
            "mount",
            std::process::id(),
            &format!("/proc/self/fd/{fd}"),
            4096,
        ))
        .is_none());
}

#[test]
fn an_unresolvable_proc_indirection_from_a_contained_actor_fires() {
    // The fd was closed between mount(2) and judgment, or points at a deleted
    // file. Silence there would be a one-line evasion, so the verdict fails
    // closed — but only for the fd/root/cwd SHAPE, never for staging roots.
    let det = contained_detector(MountRules::default());
    let f = det
        .judge(&mount_event_by(
            "mount",
            std::process::id(),
            "/proc/self/fd/987654",
            4096,
        ))
        .expect("an unresolvable fd indirection must fire");
    assert_eq!(f.detail["reason"], "mount_source_unresolved");
}

#[test]
fn a_contained_actor_keeps_the_exemption_for_staging_roots() {
    // /oldroot and /run/user/… are literal staging paths, not fd indirections;
    // binding one mounts the sandbox's own staging dir, so the storm-suppression
    // still applies even for a contained actor.
    let det = contained_detector(MountRules::default());
    for src in ["/oldroot/etc/fonts", "/run/user/1000/.flatpak/instance/dev"] {
        assert!(
            det.judge(&mount_event_by("mount", std::process::id(), src, 4096))
                .is_none(),
            "staging root {src} must stay silent"
        );
    }
}

#[test]
fn an_outside_actor_keeps_the_sandbox_prefix_exemption() {
    // WRD-11: Outside actors still keep the literal staging-root exemption
    // (/oldroot, /run/user/.../.flatpak), while /proc/self/fd/* indirections
    // are resolved (and fail closed when unresolvable) even outside app.cgroup_contains.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&mount_event_by("bwrap", 424242, "/oldroot/etc/fonts", 4096))
        .is_none());
    let f = det
            .judge(&mount_event_by("bwrap", 424242, "/proc/self/fd/7", 4096))
            .expect("WRD-11: unresolvable /proc/self/fd indirection must fail closed even outside app cgroup");
    assert_eq!(f.detail["reason"], "mount_source_unresolved");
}

#[test]
fn the_privatedevices_pseudo_device_binds_are_silent() {
    // THE mount fix. A hardened systemd unit (PrivateDevices=, ProtectSystem=)
    // builds its private /dev by bind-mounting the REAL host pseudo-devices,
    // each to the SAME target path inside its private namespace (/dev/null ->
    // /dev/null). The source is a genuine child of the watched "/dev" tree and
    // the destination is identical, so neither source-prefix nor dest-marker
    // discrimination can silence it — that is what made both Option-2 and the
    // v2 destination approach fire the polkit-agent / logind /dev bind storm.
    // The fix is an EXACT-match allowlist of exactly this well-known set: each
    // grants no host access, so each is silent, and nothing outside the set is.
    let det = Detector::new(Config::safe_default());
    for src in [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/pts",
        "/dev/ptmx",
        "/dev/shm",
        "/dev/mqueue",
        "/dev/hugepages",
    ] {
        assert!(
            det.judge(&mount_event(src, 4096)).is_none(),
            "PrivateDevices bind of {src} must be silent"
        );
    }
}

#[test]
fn the_pseudo_device_allowlist_is_exact_not_a_prefix() {
    // The allowlist must be EXACT so it silences only the harmless leaves. A
    // deeper path that merely starts with an allowlisted name (an attacker
    // staging "/dev/shm/payload", or a bind of the "/dev/pts/ptmx" master) is
    // NOT an allowlisted leaf and stays under the watched-source verdict.
    let det = Detector::new(Config::safe_default());
    assert!(
        det.judge(&mount_event("/dev/shm/payload", 4096)).is_some(),
        "a child of an allowlisted pseudo-device is not itself allowlisted"
    );
}

#[test]
fn a_whole_dev_or_raw_device_bind_still_fires() {
    // The allowlist stays safe because an escape never binds a single benign
    // pseudo-device — it binds the whole /dev tree (every real device node), a
    // raw disk, kernel memory, or the device mapper. None of these EQUALS a
    // listed leaf, so all still fire.
    let det = Detector::new(Config::safe_default());
    for src in [
        "/dev",
        "/dev/sda",
        "/dev/sda1",
        "/dev/mem",
        "/dev/mapper/root",
    ] {
        assert!(
            det.judge(&mount_event(src, 4096)).is_some(),
            "a bind of {src} is an escape shape and must fire"
        );
    }
}

#[test]
fn the_pseudo_device_allowlist_is_case_insensitive() {
    // Kernel device strings are lowercase in practice, but the exact match is
    // case-insensitive so a capitalised variant can never sneak the verdict on.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&mount_event("/DEV/NULL", 4096)).is_none());
}

#[test]
fn other_watched_binds_are_unaffected_by_the_pseudo_device_allowlist() {
    // The allowlist is scoped to the /dev pseudo-device set; it must not blunt
    // any other escape verdict. The docker socket, /etc, and the host root are
    // not pseudo-devices and keep firing exactly as before.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&mount_event("/var/run/docker.sock", 4096))
        .is_some());
    assert!(det.judge(&mount_event("/etc", 4096)).is_some());
    assert!(det.judge(&mount_event("/", 4096)).is_some());
}

// ---- path-boundary matching helpers ----------------------------------------

#[test]
fn has_path_prefix_respects_component_boundaries() {
    assert!(has_path_prefix("/etc", "/etc")); // exact
    assert!(has_path_prefix("/etc/shadow", "/etc")); // child
    assert!(!has_path_prefix("/etcetera", "/etc")); // sibling, not a child
    assert!(!has_path_prefix("/et", "/etc")); // shorter
                                              // A prefix carrying its own boundary matches a partial component.
    assert!(has_path_prefix("/oldroot/dev", "/oldroot/"));
    // A prefix ending in '-' matches the templated-name family (systemd).
    assert!(has_path_prefix(
        "/run/systemd/namespace-xyz",
        "/run/systemd/namespace-"
    ));
    assert!(!has_path_prefix("/anything", "")); // empty prefix never matches
}

#[test]
fn watch_overlaps_source_matches_both_directions() {
    // source under watch (grafting /etc/shadow, watch /etc)
    assert!(watch_overlaps_source("/etc/shadow", "/etc"));
    // watch under source (grafting host /, watch /etc — the root exposes it)
    assert!(watch_overlaps_source("/", "/etc"));
    assert!(watch_overlaps_source("/var/run", "/var/run/docker.sock"));
    // no overlap
    assert!(!watch_overlaps_source("/home/user", "/etc"));
    assert!(!watch_overlaps_source("/etcetera", "/etc"));
}

// ---- access (guarded-inode enforcement) ------------------------------------

/// An ACCESS Event: an unauthorised actor touched a guarded inode. `hook` is
/// which LSM chokepoint saw it, `intent` what the op would do, `denied` whether
/// the guard was armed (returned -EPERM) or shadowing (would-deny, allowed).
/// The guarded inode's identity and authorized uid ride in the AccessInfo, as
/// the decode folds them out of the overloaded raw slots.
fn access_event(hook: AccessHook, intent: u32, denied: bool, actor_uid: u32) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Access,
        actor_pid: 6060,
        actor_ppid: 1,
        actor_uid,
        target_pid: 0,
        aux: 0,
        ts_ns: 0,
        comm: "intruder".into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: Some(AccessInfo {
            hook,
            intent,
            denied,
            // `observed` is a separate metadata-only ABI bit, never the inverse
            // of `denied`; shadow would-denies stay enforcement findings.
            observed: false,
            would_deny: false,
            dev: 0x800002,
            ino: 424242,
            authorized_uid: 991,
            allow_root: false,
        }),
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

#[test]
fn uid_canaries_never_appear_in_operator_facing_summary_text() {
    // Distinctive synthetic account ids, never real uids. They remain in the
    // structured detail for remote telemetry; only the human-readable string
    // that can flow into a log line must stop carrying them.
    const OLD_UID_CANARY: u32 = 424_242_001;
    const AUTHORIZED_UID_CANARY: u32 = 424_242_991;

    let cred_det = cred_detector_with(CredRules::default());
    let access_det = Detector::new(Config::safe_default());
    let creds = creds_event("sudo", OLD_UID_CANARY, 0, 0, 0);
    let mut access = access_event(AccessHook::Open, WARDEN_INTENT_READ, true, 0);
    if let Some(a) = access.access.as_mut() {
        a.authorized_uid = AUTHORIZED_UID_CANARY;
    }

    let cred_finding = cred_det
        .judge(&creds)
        .expect("a synthetic root transition must fire");
    let access_finding = access_det
        .judge(&access)
        .expect("a synthetic guarded denial must fire");

    assert!(
        !cred_finding.summary.contains(&OLD_UID_CANARY.to_string()),
        "privilege summary must not carry an account id"
    );
    assert_eq!(
        cred_finding.detail["old_uid"], OLD_UID_CANARY,
        "structured telemetry keeps the account id"
    );
    assert!(
        !access_finding
            .summary
            .contains(&AUTHORIZED_UID_CANARY.to_string()),
        "guarded-access summary must not carry an account id"
    );
    assert_eq!(
        access_finding.detail["authorized_uid"], AUTHORIZED_UID_CANARY,
        "structured telemetry keeps the authorized account id"
    );

    let proc = ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: OLD_UID_CANARY,
        comm: "canary-comm".to_string(),
        exe: Some("/usr/bin/canary".to_string()),
        cmdline: None,
        cgroup: None,
        starttime: Some(7),
    };
    let note = identity_note(&proc);
    assert!(
        !note.contains(&OLD_UID_CANARY.to_string()),
        "identity note must not carry an account id"
    );
}

#[test]
fn an_armed_guarded_access_denial_is_a_high_finding() {
    // The crown-jewels tripwire firing: an unauthorised uid tried to open a
    // guarded file for read and the armed guard returned -EPERM in-kernel.
    // High severity, report-only (the denial IS the response — no kill).
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&access_event(
            AccessHook::Open,
            WARDEN_INTENT_READ,
            true,
            1000,
        ))
        .expect("an armed guarded-file denial must fire");
    assert!(matches!(f.event_type, FindingType::AccessDenied));
    assert_eq!(f.severity, Severity::High);
    assert!(!f.wants_kill); // the -EPERM already blocked it; nothing to kill
    assert_eq!(f.detail["reason"], "guarded_access_denied");
    assert_eq!(f.detail["denied"], true);
    assert_eq!(f.detail["hook"], "open");
    assert_eq!(f.detail["intent"], "read");
    assert_eq!(f.detail["authorized_uid"], 991);
    assert_eq!(f.detail["actor_uid"], 1000);
}

#[test]
fn a_shadow_would_deny_access_is_a_medium_finding() {
    // The pre-arming dry run: the SAME unauthorised access, but the guard is
    // shadowing (CFG_ENFORCE_ARM=0), so it observed and allowed it through.
    // Medium — not prevention yet, but a true preview of what arming denies.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&access_event(
            AccessHook::Unlink,
            WARDEN_INTENT_WRITE,
            false,
            0,
        ))
        .expect("a shadow would-deny must still surface");
    assert!(matches!(f.event_type, FindingType::AccessDenied));
    assert_eq!(f.severity, Severity::Medium);
    assert!(!f.wants_kill);
    assert_eq!(f.detail["reason"], "guarded_access_shadow");
    assert_eq!(f.detail["denied"], false);
    assert_eq!(f.detail["hook"], "unlink");
    assert_eq!(f.detail["intent"], "write");
}

#[test]
fn an_access_event_without_decoded_info_is_silent() {
    // A malformed ACCESS record (access folded to None) has nothing to judge;
    // it must not panic or fabricate a finding.
    let det = Detector::new(Config::safe_default());
    let mut e = access_event(AccessHook::Open, WARDEN_INTENT_READ, true, 1000);
    e.access = None;
    assert!(det.judge(&e).is_none());
}

// ---- ptrace mode+actor gate (live FP fix: self_tamper storm) ---------------

/// A PTRACE Event: `comm` tried to ptrace the protected pid with `mode` bits
/// (0x01 = PTRACE_MODE_READ /proc introspection, 0x02 = PTRACE_MODE_ATTACH
/// real attach/inject). The kernel only emits for a protected target, so
/// reaching the judge already means the target is protected.
fn ptrace_event(comm: &str, mode: u32) -> Event {
    Event {
        file_inode: None,
        kind: Kind::Ptrace,
        // A pid no kernel can allocate, so `/proc/<pid>/exe` is unreadable here
        // for the same reason the bpf fixtures pin it: whether the reader's
        // executable could be resolved is the variable these tests decide on,
        // and a number that happens to be free on this machine is not a fixture.
        // One below [`IMPOSSIBLE_PID`] rather than equal to it, because
        // `Detector::for_explain` *becomes* that pid: `self_pid` is set there so
        // a real actor can never trip the ptrace READ self-exemption, and an
        // actor of the same number would be exempted by it instead of judged.
        actor_pid: IMPOSSIBLE_PID - 1,
        actor_ppid: 1,
        actor_uid: 0,
        target_pid: 2387,
        aux: mode,
        ts_ns: 0,
        comm: comm.into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
        actor_exe_file: None,
    }
}

#[test]
fn a_ptrace_attach_on_the_protected_pid_is_high() {
    // The headline T7/T8 threat: a real attach/inject (PTRACE_ATTACH, SEIZE,
    // process_vm_writev, /proc/<pid>/mem) carries PTRACE_MODE_ATTACH (0x02) and
    // must always fire High — even from a comm on the benign-reader list.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&ptrace_event("gdb", 0x02))
        .expect("an attach-mode ptrace of the protected pid must fire");
    assert!(matches!(f.event_type, FindingType::SelfTamper));
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["is_attach"], true);
    // Even a benign-reader comm cannot silence an ATTACH.
    let f2 = det
        .judge(&ptrace_event("fuser", 0x06)) // ATTACH|READ
        .expect("attach bit set ⇒ fires regardless of comm");
    assert_eq!(f2.severity, Severity::High);
}

fn ptrace_det_with_exe(exe: Option<&str>) -> Detector {
    Detector::for_explain(
        Config::safe_default(),
        FabricatedEvidence {
            exe: exe.map(str::to_string),
            cmdline: None,
            cgroup: None,
        },
    )
}

#[test]
fn a_benign_reader_proc_read_is_silent() {
    // THE self_tamper storm fix: fuser/journald/systemd walking /proc/<pid>/*
    // issue PTRACE_MODE_READ (0x01, no 0x02). Those 192 benign High lines are
    // silent ONLY when the resolved executable agrees with the benign reader
    // comm/allowlist; unresolved `exe == None` fails closed (RASA-005).
    for (exe, comm) in [
        ("/usr/bin/fuser", "fuser"),
        ("/usr/lib/systemd/systemd-journald", "systemd-journal"),
        ("/usr/lib/systemd/systemd", "systemd"),
        ("/usr/bin/runc", "runc"),
        ("/usr/bin/runc", "runc:[1:CHILD]"),
    ] {
        let det = ptrace_det_with_exe(Some(exe));
        assert!(
            det.judge(&ptrace_event(comm, 0x01)).is_none(),
            "verified {exe} ({comm}) PTRACE_MODE_READ should be silent"
        );
    }
    let unverified = Detector::new(Config::safe_default());
    assert!(
        unverified.judge(&ptrace_event("fuser", 0x01)).is_some(),
        "RASA-005: unresolved exe must fail closed on PTRACE_MODE_READ"
    );
}

#[test]
fn an_attributed_but_silent_tamper_event_is_still_counted_as_observed() {
    let mut total_obs = 0u64;
    let mut total_emit = 0u64;
    for (exe, comm) in [
        ("/usr/bin/fuser", "fuser"),
        ("/usr/lib/systemd/systemd", "systemd"),
        ("/usr/lib/systemd/systemd-journald", "systemd-journal"),
        ("/usr/bin/runc", "runc"),
    ] {
        let det = ptrace_det_with_exe(Some(exe));
        assert!(det.judge(&ptrace_event(comm, 0x01)).is_none());
        let (obs, emit) = det.visibility_counts();
        total_obs += obs;
        total_emit += emit;
    }
    assert_eq!((total_obs, total_emit), (4, 0));
    // An ATTACH from the same shape does produce a finding, and the ledger
    // separates emitted findings from raw observations.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&ptrace_event("gdb", 0x02)).is_some());
    assert_eq!(det.visibility_counts(), (1, 1));
}

#[test]
fn the_consolidated_drain_matches_the_three_existing_branches() {
    let event = ptrace_event("gdb", 0x02);
    let manual_det = Detector::new(Config::safe_default());
    let mut manual = Vec::new();
    if let Some(f) = manual_det.judge(&event) {
        manual.push(f);
    }
    manual.extend(manual_det.drain_persistence());
    manual.extend(manual_det.drain_network_intel());

    let seam_det = Detector::new(Config::safe_default());
    let via_seam = seam_det.judge_and_drain(&event);
    assert_eq!(manual.len(), via_seam.len());
    for (a, b) in manual.iter().zip(via_seam.iter()) {
        assert_eq!(a.event_type_str(), b.event_type_str());
        assert_eq!(a.summary, b.summary);
    }
}

#[test]
fn a_container_runtime_read_is_silent_but_only_by_exact_path() {
    // Docker's healthcheck execs into the app every few seconds; runc joins
    // the target's namespaces through /proc/<pid>/ns/*, which the kernel
    // reports as a READ of the protected pid. The runtime's resolved path is
    // the allowlist key — its comm alone is not, because a comm is one
    // prctl(PR_SET_NAME) away from impersonating the runtime.
    let det = Detector::new(Config::safe_default());
    assert!(det.benign_reader("custom-runtime", Some("/usr/bin/runc")));
    assert!(!det.benign_reader("custom-runtime", Some("/tmp/runc")));
    assert!(!det.benign_reader("custom-runtime", Some("/usr/bin/runc-helper")));
    assert!(
        !det.benign_reader("custom-runtime", None),
        "an actor whose exe cannot be resolved is not exempt by path"
    );
    // RASA-005: Even for allowlisted comms, an unresolved `exe == None`
    // must fail closed rather than allowing prctl(PR_SET_NAME) spoofing.
    assert!(!det.benign_reader("runc", None));
    assert!(!det.benign_reader("runc:[1:CHILD]", None));
}

#[test]
fn a_parent_reaping_its_own_child_is_not_a_takedown() {
    // Docker reaping a timed-out healthcheck, a pool parent recycling a
    // worker, systemd restarting a unit: each aims a lethal signal at a
    // protected pid from the victim's own parent. The kernel marks that at
    // the hook; it must not become a Critical finding, or an armed responder
    // would kill the supervisor.
    let det = Detector::new(Config::safe_default());

    let mut reaping = signal_event(4242, "containerd-shim", libc::SIGKILL as u32, 131264);
    reaping.signal_from_parent = true;
    assert!(
        det.judge(&reaping).is_none(),
        "a supervisor terminating the child it spawned is supervision, not takedown"
    );

    let f = det
        .judge(&signal_event(4243, "bash", libc::SIGKILL as u32, 131264))
        .expect("a signal from outside the process tree must still fire");
    assert_eq!(f.severity, Severity::Critical);
}

#[test]
fn a_process_that_aimed_a_lethal_signal_at_itself_is_not_an_attack() {
    // W2K-04, the reachable half: a protected process on its way out — glibc's
    // abort() or a Rust panic tgkill-s SIGABRT to its OWN thread group — arrives
    // as actor == target. It must stay visible ("why did the signer abort?" is the
    // operator's question) and must never arm the responder, because the victim is
    // already dying and a kill aimed at a recycled pid hits whatever lives there
    // next.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    let mut crashing = signal_event(131264, "wallet-signer", libc::SIGABRT as u32, 131264);
    crashing.signal_delivery = Some(SignalDelivery::Tkill);
    let f = det
        .judge(&crashing)
        .expect("a protected process killing itself is still an incident");
    assert_eq!(f.severity, Severity::Medium);
    assert!(
        !f.wants_kill,
        "a self-termination must not arm the responder"
    );
    assert_eq!(f.detail["reason"], "self_termination");
    assert_eq!(f.detail["delivery"], "tkill");
    assert!(f.summary.contains("self-termination"));
    // The label is deliberately the one WardenCloud's allowlist already accepts: there
    // is no host slot for "the process ended itself", and inventing one gets the
    // WHOLE batch refused (§38 / F-38.1 of the evaluation report).
    assert!(matches!(f.event_type, FindingType::SelfTamper));

    // kill(getpid(), SIGKILL) is the same shape by a different call.
    let suicide = signal_event(131264, "wallet-signer", libc::SIGKILL as u32, 131264);
    let f = det
        .judge(&suicide)
        .expect("a self-directed SIGKILL is still reported");
    assert_eq!(f.severity, Severity::Medium);
    assert!(!f.wants_kill);
    assert_eq!(f.detail["delivery"], "kill");
}

#[test]
fn the_delivery_class_names_the_call_without_softening_an_outside_attack() {
    // The other half of W2K-04: a record now says WHICH call aimed the signal, and
    // an actor that is not the victim keeps the attack tier and the kill request
    // whatever the class — including the labels a sender chose rather than the calls
    // it made, which are reported as what they are and soften nothing.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    let f = det
        .judge(&signal_event(
            4244,
            "attacker",
            libc::SIGKILL as u32,
            131264,
        ))
        .expect("a plain kill of a protected pid is a takedown attempt");
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.wants_kill);
    assert_eq!(f.detail["delivery"], "kill");
    assert_eq!(
        f.detail["reason"], "unauthorized_signal",
        "an attack is named unauthorized, not folded into some authorized class"
    );
    assert!(f.summary.contains("takedown attempt"));

    for (class, name) in [
        (SignalDelivery::Queue, "sigqueue"),
        (SignalDelivery::Timer, "timer_claimed"),
        (SignalDelivery::Mesgq, "mqueue_claimed"),
        (SignalDelivery::Asyncio, "aio_or_usb"),
        (SignalDelivery::Sigio, "sigio_claimed"),
        (SignalDelivery::Tkill, "tkill"),
    ] {
        let mut aimed = signal_event(4245, "attacker", libc::SIGKILL as u32, 131264);
        aimed.signal_delivery = Some(class);
        let f = det
            .judge(&aimed)
            .expect("an outside actor fires for every delivery class");
        assert_eq!(f.severity, Severity::Critical, "{name} was softened");
        assert!(f.wants_kill, "{name} disarmed the responder");
        assert_eq!(f.detail["delivery"], name, "the class was lost");
    }

    // W2K-41 moved the severity gate onto the kernel's own disposition table, and the
    // arm list stayed where W2K-42 left it. SIGUSR1 terminates a process that has not
    // caught it, so an outside actor aiming it at the guardian is a takedown attempt at
    // Critical — and still not one of the five numbers the responder may kill for.
    // The claim is deliberately about the number, not about the target's handler table:
    // reading /proc/<pid>/status to learn what the target catches would cost a
    // ptrace-visible read per record, which is the very noise W2K-41 is about.
    let mut poke = signal_event(4246, "attacker", libc::SIGUSR1 as u32, 131264);
    poke.signal_delivery = Some(SignalDelivery::Queue);
    let f = det
        .judge(&poke)
        .expect("a signal that terminates by default at a protected pid surfaces");
    assert_eq!(f.severity, Severity::Critical);
    assert!(!f.wants_kill, "the arm list is not widened by the table");
    assert_eq!(f.detail["signal_effect"], "terminates");
    assert_eq!(f.detail["reason"], "unauthorized_signal");
    assert!(f.summary.contains("takedown attempt"));

    // An absent class — a hand-built Event, never a decoded record — is the attack
    // class, the same rule the hook applies to an si_code it could not read.
    let mut blind = signal_event(4247, "attacker", libc::SIGKILL as u32, 131264);
    blind.signal_delivery = None;
    let f = det
        .judge(&blind)
        .expect("an unreadable class is still an attack");
    assert_eq!(f.detail["delivery"], "kill");
    assert!(f.wants_kill);
}

#[test]
fn a_class_whose_actor_may_name_no_sender_never_gets_the_self_termination_pass() {
    // The self-termination downgrade rests on `actor_pid == target_pid`, which is
    // only that process's own act when the hook ran in the sender's context. The
    // usbfs completion calls `security_task_kill()` from whatever task the CPU was
    // running (kernel/signal.c `kill_pid_usb_asyncio`), so an SI_ASYNCIO-shaped
    // record can show actor == target with no self-directed send at all — and a
    // sender can name -4 anyway. The shape therefore buys no pass: a lethal one
    // stays Critical and arms the responder, exactly like an outside actor.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    let mut aimed = signal_event(131264, "wallet-signer", libc::SIGKILL as u32, 131264);
    aimed.signal_delivery = Some(SignalDelivery::Asyncio);
    let f = det
        .judge(&aimed)
        .expect("an asyncio-shaped record at a protected pid still surfaces");
    assert_eq!(f.severity, Severity::Critical);
    assert!(
        f.wants_kill,
        "a class that cannot prove who aimed the signal must not stand the responder down"
    );
    assert_eq!(f.detail["delivery"], "aio_or_usb");
    assert_eq!(
        f.detail["reason"], "unauthorized_signal",
        "actor == target is not a verdict when the actor may be an interrupted task"
    );
    assert!(f.summary.contains("takedown attempt"));

    // The kernel-set classes keep the pass, and the invariant is exactly the class
    // list: every other class is reached only from the sender's own context.
    for class in [
        SignalDelivery::User,
        SignalDelivery::Tkill,
        SignalDelivery::Queue,
        SignalDelivery::Timer,
        SignalDelivery::Mesgq,
        SignalDelivery::Sigio,
    ] {
        assert!(
            class.actor_names_the_sender(),
            "{class:?} is sent in the sender's context and must keep the pass"
        );
        let mut self_aimed = signal_event(131264, "wallet-signer", libc::SIGKILL as u32, 131264);
        self_aimed.signal_delivery = Some(class);
        let f = det.judge(&self_aimed).expect("self-directed send surfaces");
        assert_eq!(
            f.severity,
            Severity::Medium,
            "{class:?} kept the attack tier"
        );
        assert!(!f.wants_kill, "{class:?} armed the responder on itself");
    }
    assert!(
        !SignalDelivery::Asyncio.actor_names_the_sender(),
        "the usbfs completion is the one context that names no sender"
    );
}

#[test]
fn an_unknown_actor_proc_read_surfaces_at_medium() {
    // A READ-mode ptrace of the protected signer by an actor NOT on the benign
    // list (reading /proc/<pid>/environ for env-injected secrets, or maps for
    // ASLR recon) is credential-recon worth surfacing — Medium, below an
    // ATTACH's High, but never silent. This is the blind-spot the verifier
    // flagged against a blanket READ silence.
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&ptrace_event("curl", 0x01))
        .expect("an unknown actor reading the protected pid's /proc must surface");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.detail["is_attach"], false);
    assert!(!f.wants_kill); // a read never kills
}

#[test]
fn the_guardian_reading_its_own_protected_pids_is_silent() {
    // Live storm: the proc scanner refreshes each protected pid's identity by
    // reading /proc, which raises ptrace_access_check from our own pid ~50
    // times a second. That is supervision, not intrusion, and it filled the
    // bridge spool. A foreign reader keeps surfacing; our own ATTACH would
    // still be reported.
    let det = Detector::new(Config::safe_default());

    let mut ours = ptrace_event("warden", 0x01);
    ours.actor_pid = std::process::id();
    assert!(
        det.judge(&ours).is_none(),
        "the guardian's own /proc read must not become a finding"
    );

    assert!(
        det.judge(&ptrace_event("curl", 0x01)).is_some(),
        "a foreign read must still surface"
    );

    let mut own_attach = ptrace_event("warden", 0x03);
    own_attach.actor_pid = std::process::id();
    assert!(
        det.judge(&own_attach).is_some(),
        "an ATTACH from our own pid would be a bug worth reporting"
    );
}

// ---- W2K-36/41/42: what the number does, and who was allowed to send it -----

/// The signal severity gate rests entirely on this table, so the table itself is
/// pinned: four numbers freeze the target, four cannot touch it, and everything
/// else the kernel can deliver takes the process out of service unless the target
/// catches it. A wrong row here is a wrong finding, not a wrong word.
#[test]
fn only_the_freeze_and_resume_numbers_are_inert() {
    let inert: Vec<u32> = (1..=31u32)
        .filter(|s| !signal_effect(*s).stops_the_target())
        .collect();
    assert_eq!(
        inert,
        vec![
            libc::SIGCHLD as u32,
            libc::SIGCONT as u32,
            libc::SIGURG as u32,
            libc::SIGWINCH as u32,
        ]
    );
    let frozen: Vec<u32> = (1..=31u32)
        .filter(|s| signal_effect(*s) == SignalEffect::Freezes)
        .collect();
    assert_eq!(
        frozen,
        vec![
            libc::SIGSTOP as u32,
            libc::SIGTSTP as u32,
            libc::SIGTTIN as u32,
            libc::SIGTTOU as u32,
        ]
    );
    // A number this table does not know is the harsher reading, not a free pass.
    assert_eq!(signal_effect(64), SignalEffect::Terminates);
    assert_eq!(signal_effect(0), SignalEffect::Terminates);
}

#[test]
fn a_number_the_kernel_would_not_act_on_is_recorded_at_info() {
    // W2K-41's storm was largely this class: SIGCONT and SIGWINCH pokes at the
    // guardian. They cannot take it out of service, so they are not takedown
    // attempts — but they are recorded, because "who poked the signer" is the
    // operator's question and the answer is the same shape as the attack's.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    for sig in [libc::SIGCONT, libc::SIGWINCH, libc::SIGCHLD, libc::SIGURG] {
        let f = det
            .judge(&signal_event(
                IMPOSSIBLE_PID - 1,
                "attacker",
                sig as u32,
                131264,
            ))
            .expect("a poke at a protected pid is still a record");
        assert_eq!(f.severity, Severity::Info, "signal {sig} was escalated");
        assert_eq!(f.detail["signal_effect"], "inert");
        assert_eq!(f.detail["reason"], "inert_signal");
        assert!(
            f.summary.contains("control traffic"),
            "summary must name control traffic"
        );
        assert!(
            !f.wants_kill,
            "a signal that cannot stop the target must not arm a kill"
        );
    }

    // SIGSTOP is the half that looks inert and is not: a frozen signer signs
    // nothing and beats no heartbeat, so it keeps the attack tier — and it has
    // always been on the responder's arm list.
    let f = det
        .judge(&signal_event(
            IMPOSSIBLE_PID - 1,
            "attacker",
            libc::SIGSTOP as u32,
            131264,
        ))
        .expect("freezing a protected pid surfaces");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["signal_effect"], "freezes");
    assert!(f.wants_kill);
}

#[test]
fn the_service_manager_tearing_down_its_unit_is_not_a_takedown() {
    // W2K-36, and the one the live sweep proved: `systemctl stop` of a unit whose
    // protected process is not pid 1's own child (so the parent exemption cannot
    // reach it) used to be a Critical takedown attempt with a kill request behind
    // it. The sender's tgid was read out of its task struct, so the number 1 is
    // not a name someone chose — it is the service manager, and stopping a unit
    // is what it exists to do.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    for sig in [libc::SIGTERM, libc::SIGKILL, libc::SIGSTOP, libc::SIGHUP] {
        let f = det
            .judge(&signal_event(1, "systemd", sig as u32, 131264))
            .expect("a unit teardown aimed at a protected pid is still recorded");
        assert_eq!(
            f.severity,
            Severity::Low,
            "signal {sig} kept the attack tier"
        );
        assert_eq!(f.detail["reason"], "service_control");
        assert!(
            !f.wants_kill,
            "counter-killing pid 1 would take the host down, whatever the number"
        );
        assert!(
            f.summary.contains("service control"),
            "summary must name service control"
        );
        let authorization = f.detail["authorization"].as_str().unwrap_or_default();
        assert!(
            authorization.contains("init, a pid number no other task can hold"),
            "the finding must say WHY this sender was believed"
        );
    }

    // The effect still rides along, so a reader can tell a freeze from a kill
    // without re-deriving it from the number.
    let f = det
        .judge(&signal_event(1, "systemd", libc::SIGSTOP as u32, 131264))
        .unwrap();
    assert_eq!(f.detail["signal_effect"], "freezes");
    let f = det
        .judge(&signal_event(1, "systemd", libc::SIGTERM as u32, 131264))
        .unwrap();
    assert_eq!(f.detail["signal_effect"], "terminates");
}

#[test]
fn pid_zero_names_no_task_and_is_never_called_init() {
    // `--explain` builds a hypothetical actor whose pid is 0, and the old
    // `pid <= 1` test handed that actor the one sentence that makes a sender look
    // authorized. The verdict was never wrong (only `actor_pid == 1` earns
    // `service_control`); the *evidence* was, and the evidence is what an operator
    // reads.
    let mut p = proc_evidence("kill", None, None);

    p.pid = 0;
    let zero = identity_note(&p);
    assert!(
        zero.contains("names no task"),
        "pid 0 must be disclosed as the absence of a sender"
    );
    assert!(
        !zero.contains("init"),
        "pid 0 is not init, and saying it is borrows init's authority for a nobody"
    );

    p.pid = 1;
    let one = identity_note(&p);
    assert!(
        one.contains("actor pid 1 is init, a pid number no other task can hold"),
        "pid 1 must still be named, or the demotion it earns has no stated basis"
    );

    p.pid = 4242;
    let other = identity_note(&p);
    assert!(
        other.contains("not the victim's real parent"),
        "an ordinary pid must say what the kernel did settle"
    );

    // The unreadable-exe tail is the same in all three, so the fix did not quietly
    // turn "could not be read" into a claim that it was.
    for note in [&zero, &one, &other] {
        assert!(
            note.contains("identity NOT verified"),
            "an actor whose exe was not read is never described as verified"
        );
    }
}

#[test]
fn the_reload_pass_applies_only_to_the_target_whose_handlers_we_can_state() {
    let det = Detector::new(Config::safe_default());
    let me = std::process::id();

    // SIGHUP at Warden's own pid: this binary installs a reload handler, so the
    // documented control path is called a reload and asks for no enforcement.
    let f = det
        .judge(&signal_event(
            IMPOSSIBLE_PID - 1,
            "operator",
            libc::SIGHUP as u32,
            me,
        ))
        .expect("a reload of the sensor is recorded");
    assert_eq!(f.severity, Severity::Low);
    assert_eq!(f.detail["reason"], "own_reload_path");
    assert!(!f.wants_kill);
    assert!(f.summary.contains("reload:"), "summary must name a reload");

    // The identical number at anyone else is a claim about a handler table this
    // process cannot read, so it keeps the terminate-by-default reading.
    let f = det
        .judge(&signal_event(
            IMPOSSIBLE_PID - 1,
            "attacker",
            libc::SIGHUP as u32,
            131264,
        ))
        .expect("SIGHUP at a guarded process surfaces");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "unauthorized_signal");
    assert!(f.summary.contains("takedown attempt"));

    // And only SIGHUP: SIGTERM/SIGINT at our own pid are the orderly-shutdown
    // handlers, which stop the sensor, so an outside one is still an attack.
    for sig in [libc::SIGTERM, libc::SIGINT] {
        let f = det
            .judge(&signal_event(
                IMPOSSIBLE_PID - 1,
                "attacker",
                sig as u32,
                me,
            ))
            .expect("a stop request at the agent from outside surfaces");
        assert_eq!(f.severity, Severity::Critical, "signal {sig} was excused");
    }

    // The agent signalling itself is the self-termination shape, not a reload —
    // same pid, so the stronger fact wins.
    let f = det
        .judge(&signal_event(me, "warden", libc::SIGHUP as u32, me))
        .expect("a self-directed SIGHUP is recorded");
    assert_eq!(f.detail["reason"], "self_termination");
    assert_eq!(f.severity, Severity::Medium);
}

#[test]
fn a_borrowed_service_name_gets_no_demotion_without_the_number() {
    // `prctl(PR_SET_NAME)` makes "systemd" available to any process, which is why
    // the authorization above keys on pid 1 and never on the comm.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    let f = det
        .judge(&signal_event(
            IMPOSSIBLE_PID - 1,
            "systemd",
            libc::SIGTERM as u32,
            131264,
        ))
        .expect("a name worn by a foreign pid is a takedown attempt");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "unauthorized_signal");
    assert!(f.wants_kill);
    let authorization = f.detail["authorization"].as_str().unwrap_or_default();
    assert!(
        authorization.contains("no authorization basis found"),
        "authorization must say that no basis was found"
    );
    assert!(
        authorization.contains("identity NOT verified"),
        "an unreadable executable must be labelled unreadable, not believed"
    );
}

#[test]
fn the_responders_arm_list_is_exactly_the_five_numbers_it_has_always_been() {
    // W2K-42. W2K-36/41 rewrote what a signal record *claims* and deliberately
    // left what enforcement may *do* alone: the severity table is wider than the
    // arm list, so SIGINT and SIGHUP now reach Critical without ever arming a
    // kill. Pinning the five numbers is what keeps that separation honest — the
    // day the list widens it has to be an edit a reviewer sees, and the
    // `!own_reload`/`!init_controlled` guards in `wants_kill` stop being
    // redundant for the numbers they cover.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    let det = Detector::new(cfg);

    let armed: Vec<i32> = (1..=31i32)
        .filter(|sig| {
            det.judge(&signal_event(
                IMPOSSIBLE_PID - 1,
                "attacker",
                *sig as u32,
                131264,
            ))
            .is_some_and(|f| f.wants_kill)
        })
        .collect();
    assert_eq!(
        armed,
        vec![
            libc::SIGQUIT,
            libc::SIGABRT,
            libc::SIGKILL,
            libc::SIGTERM,
            libc::SIGSTOP,
        ]
    );
}

#[test]
fn the_verdict_keys_travel_flat_and_bounded() {
    // `endpoint:self_tamper` carries every signal and ptrace verdict, so the
    // vocabulary lives in `detail`. Detail values are stored under the backend's
    // own truncation cap, which means a long sentence must be clamped here (whole,
    // not mid-word) and nothing may nest (a folded object is a lost verdict).
    let det = Detector::new(Config::safe_default());
    let judged = [
        signal_event(1, "systemd", libc::SIGTERM as u32, 131264),
        signal_event(IMPOSSIBLE_PID - 1, "attacker", libc::SIGHUP as u32, 131264),
        signal_event(
            IMPOSSIBLE_PID - 1,
            "attacker",
            libc::SIGWINCH as u32,
            131264,
        ),
        ptrace_event("curl", 0x01),
        ptrace_event("gdb", 0x02),
    ];
    for e in &judged {
        let f = det.judge(e).expect("each fixture above is a finding");
        let map = f.detail.as_object().expect("detail is an object");
        assert!(
            map.len() <= 24,
            "{} keys is a schema, not a verdict",
            map.len()
        );
        for (key, value) in map {
            assert!(
                value.is_string() || value.is_number() || value.is_boolean(),
                "{key} is not a flat value: {value}"
            );
            if let Some(text) = value.as_str() {
                assert!(
                    text.chars().count() <= 500,
                    "{key} is {} chars",
                    text.chars().count()
                );
            }
        }
        assert!(
            !f.detail["authorization"]
                .as_str()
                .unwrap_or_default()
                .is_empty(),
            "a finding must say who was believed"
        );
    }
}

// ---- W2K-41: the reader tiers, earned by facts the reader did not choose -----

/// A ptrace reader whose `/proc` evidence is whatever the test says, beside the
/// app-cgroup needles that make that evidence mean something. The four facts the
/// Info demotion needs are reads of a monitoring daemon, and no test can make its
/// own pid answer for one.
fn reader_actor(exe: Option<&str>, cgroup: Option<&str>, app_needles: &[&str]) -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: app_needles.iter().map(|s| s.to_string()).collect(),
        exe_allowlist: vec![],
    };
    Detector::for_explain(
        cfg,
        FabricatedEvidence {
            exe: exe.map(str::to_string),
            cmdline: None,
            cgroup: cgroup.map(str::to_string),
        },
    )
}

#[test]
fn a_verified_reader_outside_the_app_cgroup_is_routine_observation() {
    // W2K-41 asked for the noise to stop being called an incident without being
    // deleted. A monitoring daemon off in its own slice, whose executable AND
    // cgroup the kernel read, is the shape of routine /proc walking: the record
    // still ships, at Info, with the reason the demotion was granted.
    let det = reader_actor(
        Some("/usr/bin/node-monitor"),
        Some("/system.slice/node-monitor.service"),
        &["kubepods"],
    );
    let f = det
        .judge(&ptrace_event("node-monitor", 0x01))
        .expect("the read is still recorded");
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.detail["reason"], "verified_external_reader");
    assert_eq!(f.detail["is_attach"], false);
    assert!(
        f.summary.contains("routine observation"),
        "summary must name routine observation"
    );
    assert!(
        !f.summary.contains("inspection attempt"),
        "summary must not name an inspection attempt"
    );
    assert!(!f.wants_kill, "a read never kills");
}

#[test]
fn an_unreadable_reader_identity_is_not_evidence_of_good_behaviour() {
    // Either half of the identity can fail, and both fail the same way: a staged
    // binary whose exe read refuses, or a reader in a namespace whose cgroup line
    // we cannot map. This is where an attacker lands, so it stays at Medium.
    for (exe, cgroup, label) in [
        (None, Some("/system.slice/node-monitor.service"), "no exe"),
        (Some("/usr/bin/node-monitor"), None, "no cgroup"),
        (None, None, "neither"),
    ] {
        let det = reader_actor(exe, cgroup, &["kubepods"]);
        let f = det
            .judge(&ptrace_event("node-monitor", 0x01))
            .unwrap_or_else(|| panic!("{label} reader must still fire"));
        assert_eq!(f.severity, Severity::Medium, "{label} was demoted");
        assert_eq!(f.detail["reason"], "unverified_reader", "{label}");
        assert!(
            f.summary.contains("inspection attempt"),
            "{label}: summary must name the inspection attempt"
        );
    }
}

#[test]
fn a_reader_inside_the_application_cgroup_is_the_app_poking_a_neighbour() {
    // Outside the application is the whole claim the Info tier makes. A reader
    // whose cgroup IS the application's is the compromised app reaching for its
    // neighbour's /proc and keeps the tier it had before this stage.
    let det = reader_actor(
        Some("/usr/local/bin/worker"),
        Some("/kubepods.slice/kubepods-pod123.slice"),
        &["kubepods"],
    );
    let f = det
        .judge(&ptrace_event("worker", 0x01))
        .expect("an in-app read surfaces");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.detail["reason"], "in_app_reader");
}

#[test]
fn an_unconfigured_app_cgroup_demotes_no_reader() {
    // The deployment default (`cgroup_contains = []`) is the conservative one:
    // with no declared application cgroup nothing can be shown to be outside it,
    // so the tier holds and the finding names the missing knob instead of
    // inventing a reason.
    let det = reader_actor(
        Some("/usr/bin/node-monitor"),
        Some("/system.slice/node-monitor.service"),
        &[],
    );
    let f = det
        .judge(&ptrace_event("node-monitor", 0x01))
        .expect("an unattributable read surfaces");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.detail["reason"], "app_cgroup_unconfigured");
    assert!(
        f.detail["authorization"]
            .as_str()
            .unwrap_or_default()
            .contains("cgroup_contains"),
        "the finding must point at the config that would change its answer"
    );
}

#[test]
fn an_attach_from_a_verified_reader_is_high_and_never_called_observation() {
    // The demotion is a READ-only thing. The same daemon, with the same resolved
    // exe and cgroup, asking to ATTACH is asking to write the target's memory and
    // hijack its registers. If the wording followed the identity instead of the
    // mode, the one request worth killing for would arrive labelled routine
    // observation — the exact way a demotion turns into a blind spot.
    let mut cfg = Config::safe_default();
    cfg.respond.kill_takedown_attacker = true;
    cfg.app = AppIdentity {
        cgroup_contains: vec!["kubepods".into()],
        exe_allowlist: vec![],
    };
    let det = Detector::for_explain(
        cfg,
        FabricatedEvidence {
            exe: Some("/usr/bin/node-monitor".into()),
            cmdline: None,
            cgroup: Some("/system.slice/node-monitor.service".into()),
        },
    );

    let f = det
        .judge(&ptrace_event("node-monitor", 0x03)) // ATTACH|READ
        .expect("an attach from a verified reader is still an attach");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.detail["is_attach"], true);
    assert_eq!(f.detail["reason"], "ptrace_attach");
    assert!(
        !f.summary.contains("routine observation"),
        "an attach must not be worded as observation"
    );
    assert!(
        f.summary.contains("inspection attempt"),
        "summary must name an inspection attempt"
    );
    assert!(f.wants_kill, "the attach arm keeps its kill gate");

    // READ from the identical identity is the demoted case, so the two assertions
    // above are about the mode bit and not about the fixture.
    let read = det
        .judge(&ptrace_event("node-monitor", 0x01))
        .expect("the same reader's read surfaces");
    assert_eq!(read.severity, Severity::Info);
    assert_eq!(read.detail["reason"], "verified_external_reader");
    assert!(!read.wants_kill);
}

// ---- module_load taint-aware gate (live FP fix: boot module storm) ---------

#[test]
fn a_stock_boot_module_is_silent_by_default() {
    // THE module storm fix: the standard netfilter/wireguard/bridge set that
    // modprobe loads at boot is on the default allowlist AND untainted
    // (in-tree, signed ⇒ taints==0), so it is silent out of the box.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&module_event("nf_conntrack", 0)).is_none());
    assert!(det.judge(&module_event("wireguard", 0)).is_none());
    assert!(det.judge(&module_event("xt_MASQUERADE", 0)).is_none());
}

#[test]
fn an_allowlisted_name_but_tainted_module_still_fires() {
    // THE name-spoof defence: an out-of-tree/unsigned .ko that borrows an
    // allowlisted module name (names itself "wireguard") carries the taint the
    // real in-tree module does not, so the allowlist does NOT silence it.
    const TAINT_OUT_OF_TREE: u32 = 1 << 12;
    const TAINT_UNSIGNED: u32 = 1 << 13;
    let det = Detector::new(Config::safe_default());
    let f = det
        .judge(&module_event("wireguard", TAINT_OUT_OF_TREE))
        .expect("a tainted module borrowing an allowlisted name must fire");
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.detail["reason"], "allowlisted_name_but_tainted");
    assert_eq!(f.detail["tainted_out_of_tree_or_unsigned"], true);
    // Unsigned bit alone also defeats the allowlist.
    assert!(det
        .judge(&module_event("nf_tables", TAINT_UNSIGNED))
        .is_some());
}

#[test]
fn a_nonallowlisted_module_still_fires_untainted() {
    // A module not on the (now populated) allowlist is still the rootkit
    // signature even when untainted — allowlist is exact, not a prefix.
    let det = Detector::new(Config::safe_default());
    assert!(det.judge(&module_event("evil_rootkit", 0)).is_some());
    assert!(det.judge(&module_event("wireguard_evil", 0)).is_some());
}

// ---- new_service component-boundary match (live FP fix: autostart storm) ---

#[test]
fn an_xdg_autostart_generator_leaf_is_silent() {
    // THE new_service storm fix: the xdg-autostart generator writes
    // `app-<id>@autostart.service` whose LEAF contains "autostart" mid-filename
    // while the directory is generator.late — the old raw contains() fired on
    // it every login. Component-boundary matching makes it silent.
    let det = Detector::new(Config::safe_default());
    let path = "/systemd/generator.late/app-foo@autostart.service";
    assert!(
        det.judge(&service_event(5050, path)).is_none(),
        "a generator.late @autostart.service leaf must not fire"
    );
}

#[test]
fn a_real_autostart_desktop_file_still_fires() {
    // The other half: a genuine persistence write where "autostart" IS a real
    // path component (preceded by '/') still fires.
    let det = Detector::new(Config::safe_default());
    assert!(det
        .judge(&service_event(
            5050,
            "/home/u/.config/autostart/evil.desktop"
        ))
        .is_some());
    // And a real rogue unit directly in a persistence dir still fires.
    assert!(det
        .judge(&service_event(5050, "/etc/systemd/system/evil.service"))
        .is_some());
}

#[test]
fn a_forged_snap_named_unit_is_not_allowlisted_past() {
    // THE allow_paths forgeability defence: an operator who allowlists snapd by
    // a leaf fragment must NOT thereby silence a rogue unit the attacker names
    // to match. allow_paths is matched by ANCHORED prefix, so a bare "snap."
    // fragment does not anchor at the path start and an attacker-named
    // /etc/systemd/system/snap.evil.service still fires.
    let mut cfg = Config::safe_default();
    cfg.service_rules = ServiceRules {
        allow_paths: vec!["snap.".into()], // a tempting-but-unsafe fragment
        ..ServiceRules::default()
    };
    let det = Detector::new(cfg);
    assert!(
        det.judge(&service_event(
            5050,
            "/etc/systemd/system/snap.evil.service"
        ))
        .is_some(),
        "a forged snap.* unit must still fire — fragment allowlist must not anchor"
    );
    // An anchored full-path allowlist entry DOES correctly silence its target.
    let mut cfg2 = Config::safe_default();
    cfg2.service_rules = ServiceRules {
        allow_paths: vec!["/etc/systemd/system/warden.service".into()],
        ..ServiceRules::default()
    };
    let det2 = Detector::new(cfg2);
    assert!(det2
        .judge(&service_event(5050, "/etc/systemd/system/warden.service"))
        .is_none());
}

#[test]
fn persistence_match_requires_component_boundary() {
    assert!(persistence_match(
        "/etc/systemd/system/x.service",
        "systemd/system"
    ));
    assert!(persistence_match(
        "/home/u/.config/autostart/e.desktop",
        "autostart"
    ));
    assert!(persistence_match("/etc/cron.d/job", "/cron")); // self-anchored '/'
                                                            // mid-component occurrence does NOT match
    assert!(!persistence_match(
        "/d/app-x@autostart.service",
        "autostart"
    ));
    assert!(persistence_match("/etc/cron.daily/x", "cron")); // prefix-of-component kept
}

#[test]
fn persistence_match_requires_the_component_to_end_where_the_pattern_does() {
    // Live storm: systemd-logind rewrites /run/systemd/users/<uid> on every
    // session change. The kernel's ladder drops the /run mount root, so the
    // path it reports is "/systemd/users/…" — and "systemd/user" matched its
    // own prefix "users", turning routine logind state into Critical
    // persistence every few seconds.
    assert!(!persistence_match(
        "/systemd/users/.#1000abcd",
        "systemd/user"
    ));
    assert!(!persistence_match(
        "/run/systemd/users/1000",
        "systemd/user"
    ));
    // The real per-user unit directory still matches.
    assert!(persistence_match(
        "/home/u/.config/systemd/user/evil.service",
        "systemd/user"
    ));
}

// ---- mount exe-allowlist gate (live FP fix: snap-confine storm) ------------

/// A mount Event by a specific pid+comm. The actor's exe is resolved from
/// /proc/<pid>/exe at judge time, so these exe-allowlist tests use the current
/// test process's pid (a real, non-deleted exe) and assert on the comm/cgroup
/// axes that CAN be set deterministically; the exe-match path itself is proven
/// by `mount_suppression_rejects_spoofed_comm` (comm set, exe not allowlisted).
fn mount_event_by(comm: &str, pid: u32, source: &str, flags: u32) -> Event {
    Event {
        file_inode: None,
        comm: comm.into(),
        actor_pid: pid,
        ..mount_event(source, flags)
    }
}

#[test]
fn mount_suppression_rejects_spoofed_comm() {
    // THE mount defence: suppression is keyed on the resolved exe, never the
    // spoofable comm. A process claiming comm="snap-confine" whose real exe is
    // NOT the snap-confine binary (here, the test runner's own exe) must still
    // fire on a host-tree bind — the comm spoof buys nothing.
    let det = Detector::new(Config::safe_default());
    let f = det.judge(&mount_event_by(
        "snap-confine",
        std::process::id(),
        "/etc",
        4096,
    ));
    assert!(
        f.is_some(),
        "a comm-spoofed mount whose exe is not allowlisted must still fire"
    );
}

#[test]
fn mount_raw_disk_and_socket_fire_even_for_allowlisted_exe() {
    // The carve-out: suppress_exempt_sources (raw disk, kernel mem, runtime
    // sockets) fire even if the actor exe were allowlisted. Proven here against
    // the default config: a raw-disk/socket bind is never silenced on the exe
    // path because the exempt check gates the suppression off entirely.
    let det = Detector::new(Config::safe_default());
    for src in [
        "/dev/sda",
        "/dev/mapper/root",
        "/dev/mem",
        "/var/run/docker.sock",
    ] {
        assert!(
            det.judge(&mount_event_by(
                "snap-confine",
                std::process::id(),
                src,
                4096
            ))
            .is_some(),
            "never-benign source {src} must fire regardless of actor"
        );
    }
}

#[test]
fn mount_allow_actor_exes_is_configurable_and_boundary_safe() {
    // An operator can allowlist their own confinement builder by exe. Verify
    // the field exists and that a non-matching exe (the test process) is NOT
    // suppressed — i.e. the allowlist is consulted, not ignored, and does not
    // blanket-silence. (The positive exe match requires running AS the
    // allowlisted binary, which a unit test cannot forge — covered by the
    // spoofed-comm negative control above.)
    let mut cfg = Config::safe_default();
    cfg.mount_rules = MountRules {
        allow_actor_exes: vec!["/opt/custom/sandbox-builder".into()],
        ..MountRules::default()
    };
    let det = Detector::new(cfg);
    assert!(
        det.judge(&mount_event_by(
            "sandbox-builder",
            std::process::id(),
            "/etc",
            4096
        ))
        .is_some(),
        "an actor whose exe is not the allowlisted path must still fire"
    );
}

#[test]
fn new_network_implant_prog_types_fire_for_unknown_loader() {
    // THE bpf network-implant gap fix: tc (3/4), sk_skb/sk_msg (14/16),
    // sock_addr (18), sk_lookup (30), netfilter (32) are now watched. Each is
    // an in-kernel network-plane implant and must convict an unknown loader.
    let det = Detector::new(Config::safe_default());
    for &(t, name) in &[
        (3u32, "sched_cls"),
        (4, "sched_act"),
        (14, "sk_skb"),
        (16, "sk_msg"),
        (18, "cgroup_sock_addr"),
        (30, "sk_lookup"),
        (32, "netfilter"),
    ] {
        let f = det
            .judge(&bpf_event_typed("stranger", t))
            .unwrap_or_else(|| panic!("prog_type {t} ({name}) must fire"));
        assert_eq!(f.detail["prog_type_name"], name);
        assert_eq!(f.severity, Severity::Critical);
    }
    // The benign systemd set stays silent — no new storm introduced.
    assert!(det.judge(&bpf_event_typed("systemd", 8)).is_none());
    assert!(det.judge(&bpf_event_typed("systemd", 15)).is_none());
}

// ---- W2K-10: the kernel's "protected" claim is only a pid -----------------

/// The identity table as the kernel saw it: `pid` protected with `recorded`
/// as its start time at the moment the pid-keyed map was written.
fn protected_with(pid: u32, recorded: Option<u64>) -> Protected {
    let mut set = Protected::default();
    set.insert(pid, recorded);
    set
}

#[test]
fn a_recycled_target_pid_is_not_reported_as_a_takedown() {
    // The bug: the protected worker died, the kernel map still holds its
    // number for up to one PROTECT_REFRESH, and something signals whatever
    // process inherited that number. The kernel emits; the claim is false.
    // Start time is the only thing that can tell the two apart in userspace.
    let me = std::process::id();
    let live = starttime_of(me).expect("this test reads its own /proc start time");
    let mut det = Detector::new(Config::safe_default());
    det.set_protected(protected_with(me, Some(live + 1)));
    assert!(
        det.judge(&signal_event(7070, "killer", libc::SIGKILL as u32, me))
            .is_none(),
        "a signal to a pid whose start time no longer matches the protected \
             entry is a signal to an unrelated process, not a takedown"
    );
    // Same for the ptrace path, even in ATTACH mode.
    let mut e = ptrace_event("gdb", 0x02);
    e.target_pid = me;
    assert!(det.judge(&e).is_none());
}

#[test]
fn a_target_with_the_recorded_start_time_is_still_a_takedown() {
    // The control: identical start time means the same process, so the
    // kernel's claim stands and the finding must fire exactly as before.
    let me = std::process::id();
    let mut det = Detector::new(Config::safe_default());
    det.set_protected(protected_with(me, starttime_of(me)));
    let f = det
        .judge(&signal_event(7070, "killer", libc::SIGKILL as u32, me))
        .expect("the protected process is still alive at the same start time");
    assert!(matches!(f.event_type, FindingType::SelfTamper));
}

#[test]
fn a_vanished_target_is_never_silenced() {
    // THE branch that must not regress: a successful kill makes the victim
    // disappear, and by the time the ring is drained its start time cannot be
    // read at all. Reading that as "not protected any more" would silence the
    // alarm for the exact attack the sensor exists for, so uncertainty keeps
    // the finding.
    let mut det = Detector::new(Config::safe_default());
    let dead: u32 = 4_000_000_000;
    assert!(
        starttime_of(dead).is_none(),
        "this pid must not exist for the test to mean anything"
    );
    det.set_protected(protected_with(dead, Some(10)));
    assert!(det
        .judge(&signal_event(7070, "killer", libc::SIGKILL as u32, dead))
        .is_some());
    // And a target simply absent from the table is unproven, not innocent.
    let unrecorded = signal_event(7070, "killer", libc::SIGKILL as u32, dead + 1);
    assert!(det.judge(&unrecorded).is_some());
}

#[test]
fn a_recycled_pid_taken_over_by_a_protected_process_still_fires() {
    // The number changed hands — but the new owner matches the protect
    // policy itself (here: a comm on `[[protect]].comms`), so a signal aimed
    // at it IS a takedown attempt against a protected process, just not the
    // one the kernel map was written for. Suppression must not outlive the
    // identity check.
    let me = std::process::id();
    let live = starttime_of(me).expect("this test reads its own /proc start time");
    let comm = ProcIdentity::read(me)
        .comm
        .expect("this test reads its own /proc/<pid>/comm");
    let mut cfg = Config::safe_default();
    cfg.protect.comms = vec![comm];
    let mut det = Detector::new(cfg);
    det.set_protected(protected_with(me, Some(live + 1)));
    assert!(
        det.judge(&signal_event(7070, "killer", libc::SIGKILL as u32, me))
            .is_some(),
        "policy says the current occupant is protected; the finding stands"
    );
}

// ── W2K-13: the `/proc` evidence cache ────────────────────────────────

/// An event of `kind` whose actor is this very test process — the one pid
/// whose `/proc` entries this suite can count on reading.
fn actor_event(kind: Kind) -> Event {
    Event {
        file_inode: None,
        kind,
        ..signal_event(std::process::id(), "granian", 0, 0)
    }
}

#[test]
fn one_event_reads_the_identity_anchor_once_across_judges() {
    // `judge_and_drain` hands one event to several judges, each of which
    // used to re-read `/proc/<pid>/stat` for the same actor. The scope must
    // make the first read the only one, and must not survive into the next
    // event — a stale anchor would be a pid-recycling bug, not a saving.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let det = Detector::new(cfg);

    let first = actor_event(Kind::Connect);
    let _ = det.judge_and_drain(&first);
    assert_eq!(
        det.anchor_reads.get(),
        1,
        "one event, one identity-anchor read regardless of how many judges ask"
    );

    let second = Event {
        ts_ns: first.ts_ns.wrapping_add(1),
        ..actor_event(Kind::Connect)
    };
    let _ = det.judge_and_drain(&second);
    assert_eq!(
        det.anchor_reads.get(),
        2,
        "a new event reads the anchor again: the memo is scoped to one event"
    );
}

#[test]
fn a_cached_actor_costs_one_proc_read_per_event_instead_of_four() {
    // The claim W2K-13 makes is about reads, not feelings, so it is asserted
    // against the fetch counter: one storm of events from one unchanged process
    // is one `/proc` fetch, whatever the window says.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let det = Detector::new(cfg);
    let connect = actor_event(Kind::Connect);

    let first = det.enrich(&connect);
    assert_eq!(det.enrich_fetches.get(), 1);
    assert_eq!(first.exe, exe_of(first.pid));
    assert_eq!(det.enrich_hits.get(), 0);

    for _ in 0..50 {
        let again = det.enrich(&connect);
        assert_eq!(again.exe, first.exe);
        assert_eq!(again.cmdline, first.cmdline);
        assert_eq!(again.cgroup, first.cgroup);
        assert_eq!(again.starttime, first.starttime);
    }
    assert_eq!(
        det.enrich_fetches.get(),
        1,
        "fifty more events, and still one fetch"
    );
    assert_eq!(det.enrich_hits.get(), 50);
    // The numbers the kernel put on the event are never cached — they come
    // from the record, so a cached answer cannot report a stale uid or comm.
    assert_eq!(first.uid, connect.actor_uid);
    assert_eq!(first.comm, "granian");
}

#[test]
fn an_incomplete_proc_attribution_is_counted_not_silently_accepted() {
    let det = Detector::new(Config::safe_default());
    // pid 0 cannot yield a start time or an executable path here. The same
    // call that returns an unanchored ProcessInfo must raise the measured
    // failure counter, so an unreadable /proc never reads as a clean fetch.
    let event = Event {
        file_inode: None,
        kind: Kind::File,
        ..signal_event(0, "swapper", 0, 0)
    };
    let (f0, h0, failed0) = det.enrichment_counts();
    let proc = det.enrich(&event);
    let (f1, h1, failed1) = det.enrichment_counts();
    assert_eq!(f1, f0 + 1, "one fetch was attempted");
    assert_eq!(h1, h0, "no cache hit without an identity anchor");
    assert_eq!(
        failed1 - failed0,
        u64::from(proc.starttime.is_none() || proc.exe.is_none()),
        "the counter must agree with the completeness of the returned attribution"
    );

    // A cache hit reuses an already-counted result and must not mint a new
    // failure, even if that cached result was incomplete.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let cached = Detector::new(cfg);
    cached.enrich(&actor_event(Kind::Connect));
    let (_, _, after_first) = cached.enrichment_counts();
    cached.enrich(&actor_event(Kind::Connect));
    assert_eq!(cached.enrichment_counts().2, after_first);
}

#[test]
fn an_exec_always_refetches_because_the_key_cannot_see_the_swap() {
    // `execve` keeps the pid and the start time: same (pid, starttime),
    // different binary. The cache is therefore forbidden from answering an
    // exec — the deleted-exe and staged-binary rules judge `exe`, and a
    // pre-exec `exe` is the wrong answer to the only question that matters.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let det = Detector::new(cfg);

    det.enrich(&actor_event(Kind::Connect));
    det.enrich(&actor_event(Kind::Exec));
    assert_eq!(
        det.enrich_fetches.get(),
        2,
        "an exec must read /proc even for an actor already cached"
    );
    // …and the republished entry serves later events without another read.
    det.enrich(&actor_event(Kind::Connect));
    assert_eq!(det.enrich_fetches.get(), 2);
    assert_eq!(det.enrich_hits.get(), 1);
}

#[test]
fn a_recycled_pid_misses_because_the_key_carries_its_start_time() {
    // The failure this keying exists to prevent: a dead process's number is
    // handed to a new one, and the new one is judged — and reported — on the
    // dead one's exe and cgroup.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let det = Detector::new(cfg);
    let me = std::process::id();
    let start = starttime_of(me).expect("this test reads its own start time");

    det.proc_evidence.borrow_mut().insert(
        (me, start.wrapping_add(1)),
        CachedProc {
            exe: Some("/someone/elses/image".into()),
            cmdline: Some("/someone/elses image --serve-secrets".into()),
            cgroup: Some("/someone/elses/cgroup".into()),
            fetched_at: Instant::now(),
        },
    );

    let proc = det.enrich(&actor_event(Kind::Connect));
    assert_eq!(det.enrich_fetches.get(), 1, "different anchor → miss");
    assert_eq!(det.enrich_hits.get(), 0);
    assert_eq!(proc.exe, exe_of(me));
    assert_ne!(proc.cgroup.as_deref(), Some("/someone/elses/cgroup"));
    assert_eq!(proc.starttime, Some(start));
}

#[test]
fn a_zero_window_pays_the_reads_it_always_paid() {
    // `enrich_cache_ms = 0` is a real policy, not a broken config: every event
    // re-reads, exactly as Warden did before this existed.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 0;
    let det = Detector::new(cfg);
    for _ in 0..4 {
        det.enrich(&actor_event(Kind::Connect));
    }
    assert_eq!(det.enrich_fetches.get(), 4);
    assert_eq!(det.enrich_hits.get(), 0);
    assert!(det.proc_evidence.borrow().is_empty());
}

#[test]
fn an_unreadable_start_time_caches_nothing() {
    // `hidepid=`, or a process that died between the event and this read: with
    // no anchor there is no way to prove a later hit is the same process, so
    // nothing is stored and each event pays the four reads. Fail-open on cost,
    // never on attribution.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1_000;
    let det = Detector::new(cfg);
    let ghost = signal_event(u32::MAX, "ghost", 0, 0);

    let first = det.enrich(&ghost);
    let second = det.enrich(&ghost);
    assert_eq!(det.enrich_fetches.get(), 2);
    assert!(det.proc_evidence.borrow().is_empty());
    assert_eq!(first.starttime, None);
    assert_eq!(second.starttime, None);
}

#[test]
fn the_window_ages_an_entry_out_instead_of_keeping_it_forever() {
    // The window is the maximum attribution lag a finding can carry, so it has
    // to actually expire: a cached `cgroup` from before a `cgclassify` is the
    // stale answer this bounds.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = 1;
    let det = Detector::new(cfg);
    det.enrich(&actor_event(Kind::Connect));
    std::thread::sleep(std::time::Duration::from_millis(50));
    det.enrich(&actor_event(Kind::Connect));
    assert_eq!(
        det.enrich_fetches.get(),
        2,
        "an expired entry is re-read, not trusted"
    );
    assert_eq!(det.enrich_hits.get(), 0);
}

#[test]
fn a_full_cache_is_bounded_rather_than_growing() {
    // 4096 process identities is far more than a VPS runs, but "the guardian's
    // memory grows with the number of pids it has ever seen" is the kind of bug
    // that only shows up after a week of uptime. So the bound is asserted, not
    // assumed: a miss when full costs reads, never memory.
    let mut cfg = Config::safe_default();
    cfg.runtime.enrich_cache_ms = MAX_ENRICH_CACHE_MS;
    let det = Detector::new(cfg);
    {
        let mut cache = det.proc_evidence.borrow_mut();
        for pid in 0..=(ENRICH_CACHE_MAX as u32) {
            cache.insert(
                (pid, 1),
                CachedProc {
                    exe: Some("/filled/the/cache".into()),
                    cmdline: None,
                    cgroup: None,
                    fetched_at: Instant::now(),
                },
            );
        }
        assert!(
            cache.len() <= ENRICH_CACHE_MAX,
            "BoundedLruMap must evict on insert rather than exceed its capacity"
        );
    }
    let proc = det.enrich(&actor_event(Kind::Connect));
    assert_eq!(
        det.enrich_fetches.get(),
        1,
        "a full bounded cache still misses for an evicted/unseen process"
    );
    assert!(
        det.proc_evidence.borrow().len() <= ENRICH_CACHE_MAX,
        "the cache outgrew its bound"
    );
    assert_eq!(proc.exe, exe_of(std::process::id()));
}

// ── append-only credential audit stream ────────────────────────────────

fn credential_detector() -> Detector {
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()], // this test process is always "the app"
        exe_allowlist: vec![],
    };
    cfg.credential_detection.executable_context = false;
    Detector::new(cfg)
}

fn cred_state_event(snap: CredSnapshot, ts_ns: u64) -> Event {
    Event {
        file_inode: None,
        kind: Kind::CredState,
        actor_pid: std::process::id(),
        actor_ppid: 1,
        actor_uid: snap.old_uids.euid,
        target_pid: 0,
        aux: 0,
        ts_ns,
        comm: "worker".into(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: Some(snap),
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    }
}

fn cred_attempt_event(a: CredAttempt, ts_ns: u64) -> Event {
    Event {
        file_inode: None,
        kind: Kind::CredAttempt,
        ..cred_state_event(CredSnapshot::default(), ts_ns)
    }
    .with_attempt(a)
}

impl Event {
    fn with_attempt(mut self, a: CredAttempt) -> Self {
        self.kind = Kind::CredAttempt;
        self.cred_state = None;
        self.cred_attempt = Some(a);
        self
    }
}

fn root_snapshot() -> CredSnapshot {
    let mut s = CredSnapshot::default();
    s.version = crate::events::WARDEN_CRED_SNAPSHOT_VERSION;
    s.change_mask = crate::events::WARDEN_CRED_CHANGE_EUID | crate::events::WARDEN_CRED_CHANGE_CAPS;
    s.old_uids = IdQuad {
        uid: 1000,
        euid: 1000,
        suid: 1000,
        fsuid: 1000,
    };
    s.new_uids = IdQuad {
        uid: 1000,
        euid: 0,
        suid: 1000,
        fsuid: 1000,
    };
    s.old_gids = GidQuad {
        gid: 1000,
        egid: 1000,
        sgid: 1000,
        fsgid: 1000,
    };
    s.new_gids = s.old_gids.clone();
    let setuid = 1u64 << cap_bit("CAP_SETUID").expect("CAP_SETUID is a known capability");
    s.new_caps[CAP_SET_EFFECTIVE] = setuid;
    s.new_caps[CAP_SET_PERMITTED] = setuid;
    s.thread_id = 42;
    let agent = current_user_ns_inum().unwrap_or(1);
    s.user_ns_inum = agent;
    s.parent_user_ns_inum = agent;
    s
}

fn attempt(phase: u32, ret: i32, thread_id: u32) -> CredAttempt {
    CredAttempt {
        phase,
        hook: WARDEN_CRED_ATTEMPT_SETUID,
        flags: 0,
        ret,
        new_uids: IdQuad {
            uid: 1000,
            euid: 0,
            suid: 1000,
            fsuid: 1000,
        },
        new_gids: GidQuad::default(),
        new_cap_eff: 1u64 << cap_bit("CAP_SETUID").unwrap(),
        ngroups: 0,
        thread_id,
    }
}

#[test]
fn credential_state_finding_is_committed_report_only_and_metadata_only() {
    let det = credential_detector();
    let finding = det
        .judge(&cred_state_event(root_snapshot(), 200))
        .expect("a root transition is a finding");
    assert!(!finding.wants_kill);
    assert!(finding.process.cmdline.is_none());
    assert_eq!(finding.detail["reason"], "credential_state_committed");
    assert_eq!(finding.detail["committed"], true);
    assert_eq!(finding.detail["thread_id"], 42);
    assert_eq!(finding.detail["user_namespace"]["host_root_claim"], false);
    assert_eq!(
        finding.detail["sensitive_capabilities_gained"]["effective"],
        "CAP_SETUID"
    );
    let wire = serde_json::to_value(&finding).unwrap();
    assert!(
        wire["process"]["cmdline"].is_null(),
        "argv must not appear on the wire"
    );
}

#[test]
fn a_rejected_attempt_is_reported_without_claiming_a_commit() {
    let det = credential_detector();
    let finding = det
        .judge(&cred_attempt_event(
            attempt(WARDEN_CRED_ATTEMPT_RESULT, -1, 42),
            100,
        ))
        .expect("an LSM rejection is a finding");
    assert_eq!(finding.detail["reason"], "setid_attempt_rejected");
    assert_eq!(finding.detail["committed"], false);
    assert_eq!(finding.detail["lsm_approved"], false);
    assert!(!finding.wants_kill);
    assert!(finding.process.cmdline.is_none());
}

#[test]
fn an_approved_attempt_correlates_only_with_the_same_thread() {
    let det = credential_detector();
    // Approved results stay out of the finding stream but are retained as
    // bounded correlation evidence.
    assert!(det
        .judge(&cred_attempt_event(
            attempt(WARDEN_CRED_ATTEMPT_RESULT, 0, 42),
            100,
        ))
        .is_none());
    let matched = det
        .judge(&cred_state_event(root_snapshot(), 200))
        .expect("state still produces a finding");
    assert_eq!(
        matched.detail["correlated_attempts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let other = credential_detector();
    other.judge(&cred_attempt_event(
        attempt(WARDEN_CRED_ATTEMPT_RESULT, 0, 99),
        100,
    ));
    let unmatched = other
        .judge(&cred_state_event(root_snapshot(), 200))
        .expect("state still produces a finding");
    assert_eq!(
        unmatched.detail["correlated_attempts"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "a different kernel thread must never be inferred from the actor pid"
    );
}

#[test]
fn an_entry_record_is_an_attempt_not_a_commitment() {
    let det = credential_detector();
    let finding = det
        .judge(&cred_attempt_event(
            attempt(WARDEN_CRED_ATTEMPT_ENTRY, 0, 42),
            100,
        ))
        .expect("an entry attempt is reported in the audit stream");
    assert_eq!(finding.detail["reason"], "setid_attempt_observed");
    assert_eq!(finding.detail["phase"], "lsm_check_entered");
    assert_eq!(finding.detail["committed"], false);
    assert_eq!(finding.detail["lsm_approved"], false);
}

#[test]
fn uid_zero_in_another_user_namespace_is_not_labelled_host_root() {
    let det = credential_detector();
    let mut snap = root_snapshot();
    let agent = current_user_ns_inum().unwrap_or(1);
    snap.user_ns_inum = agent.wrapping_add(1);
    snap.parent_user_ns_inum = agent;
    let finding = det
        .judge(&cred_state_event(snap, 200))
        .expect("the state change is still reported");
    assert_ne!(
        finding.detail["user_namespace"]["scope"],
        "same_namespace_as_agent"
    );
    assert_eq!(finding.detail["user_namespace"]["host_root_claim"], false);
    assert!(
        finding.summary.contains("different user namespace"),
        "the summary must not say the process became host root"
    );
}

#[test]
fn no_app_cgroup_keeps_the_new_credential_stream_quiet() {
    let det = Detector::new(Config::safe_default());
    assert!(
        det.judge(&cred_state_event(root_snapshot(), 200)).is_none(),
        "without an app identity every login would become a finding"
    );
}

#[test]
fn sensitive_file_observation_is_not_a_denial() {
    let det = credential_detector();
    let mut e = cred_state_event(root_snapshot(), 200);
    e.kind = Kind::Access;
    e.cred_state = None;
    e.actor_uid = 1000;
    e.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_READ,
        denied: false,
        observed: true,
        would_deny: false,
        dev: 7,
        ino: 11,
        authorized_uid: 0,
        allow_root: true,
    });
    let finding = det.judge(&e).expect("observation is a finding");
    assert!(matches!(
        finding.event_type,
        FindingType::SensitiveFileObserved
    ));
    assert_eq!(finding.detail["reason"], "sensitive_file_observed");
    assert_eq!(finding.detail["observed"], true);
    assert_eq!(finding.detail["denied"], false);
    assert_eq!(
        finding.detail["semantics"],
        "access was allowed; this is observation, not enforcement"
    );
    assert!(finding.process.cmdline.is_none());
    assert!(!finding.wants_kill);
}

#[test]
fn sensitive_file_write_intent_is_not_promoted_to_confirmed_modification() {
    let det = credential_detector();
    let mut e = cred_state_event(root_snapshot(), 200);
    e.kind = Kind::Access;
    e.cred_state = None;
    e.actor_uid = 1000;
    e.access = Some(AccessInfo {
        hook: AccessHook::Open,
        intent: WARDEN_INTENT_WRITE,
        denied: false,
        observed: true,
        would_deny: false,
        dev: 7,
        ino: 11,
        authorized_uid: 0,
        allow_root: true,
    });
    let finding = det.judge(&e).expect("write intent is reported");
    assert_eq!(
        finding.detail["modification_claim"],
        "OBSERVED_INTENT_NOT_CONFIRMED_WRITE"
    );
    assert_eq!(finding.detail["modification_intent_observed"], true);
    assert_eq!(finding.detail["confirmed_modification"], false);
    assert!(finding.summary.contains("write intent"));
    assert!(!finding.wants_kill);
}

#[test]
fn persistence_lifecycle_reaches_network_intel_with_a_measured_identity() {
    let det = Detector::new(Config::safe_default());
    let pid = std::process::id();
    let start = starttime_of(pid).expect("this test process has a kernel start time");
    let path = "/etc/cron.d/warden-phase7-test";
    let base = Observation {
        ts_ns: 1_000,
        source: "service",
        operation: "create",
        actor_pid: pid,
        actor_starttime: Some(start),
        actor_uid: 0,
        actor_comm: "sh",
        actor_exe: "/bin/sh",
        actor_cgroup: "/system.slice",
        path,
        peer_path: "",
    };
    det.persistence.borrow_mut().observe(&base);
    det.persistence.borrow_mut().observe(&Observation {
        ts_ns: 1_100,
        source: "exec",
        operation: "exec",
        peer_path: path,
        ..base
    });

    // Flush the queued lifecycle event with a benign record. The marker is
    // inserted into network intel BEFORE the dial below is observed.
    let mut flush = access_event(AccessHook::Open, WARDEN_INTENT_READ, true, 1000);
    flush.access = None;
    let _ = det.judge_and_drain(&flush);

    let mut dial = connect_event("203.0.113.77:4444");
    dial.ts_ns = 1_200;
    let findings = det.judge_and_drain(&dial);
    let chain = findings
        .iter()
        .find(|f| f.detail["reason"] == "cross_domain_temporal_correlation")
        .expect("lifecycle marker must reach the existing network correlation");
    assert_eq!(chain.detail["preparation_signal"], "persistence_execution");
    assert_eq!(chain.detail["preparation_domain"], "persistence_lifecycle");
    assert_eq!(chain.process.starttime, Some(start));
    assert!(!chain.wants_kill);
}

#[test]
fn a_cached_secret_cmdline_never_reaches_a_credential_finding() {
    let det = credential_detector();
    let me = std::process::id();
    let start = starttime_of(me).expect("this test can read its own start time");
    det.proc_evidence.borrow_mut().insert(
        (me, start),
        CachedProc {
            exe: Some("/usr/bin/worker".into()),
            cmdline: Some("worker --password=hunter2".into()),
            cgroup: Some("/app.slice".into()),
            fetched_at: Instant::now(),
        },
    );
    let finding = det
        .judge(&cred_state_event(root_snapshot(), 200))
        .expect("state is judged");
    let wire = serde_json::to_string(&finding).unwrap();
    assert!(!wire.contains("hunter2"), "a cached argv must not leak");
    assert!(finding.process.cmdline.is_none());
}

// ── bounded network intelligence (same judge, same Finding stream) ──────

#[test]
fn network_intel_is_drained_from_the_existing_judge_path() {
    let det = credential_detector();
    let mut e = connect_event("203.0.113.99:4444");
    e.ts_ns = 1_000;
    e.comm = "bash".into();
    let _normal = det.judge(&e);
    let network = det.drain_network_intel();
    let shell = network
        .iter()
        .find(|f| f.detail["signal"] == "shell_egress")
        .expect("the detector itself must enqueue the network finding");
    assert_eq!(
        shell.event_type.as_str(),
        FindingType::NetworkIntel.as_str()
    );
    assert_eq!(shell.severity, Severity::Medium);
    assert!(!shell.wants_kill, "network intelligence is report-only");
    assert!(shell.process.cmdline.is_none());
    let wire = serde_json::to_string(&network).unwrap();
    assert!(!wire.contains("cmdline"));
}

#[test]
fn verdict_and_dial_are_correlated_by_the_detector_not_by_a_second_engine() {
    let det = credential_detector();
    let mut dial = connect_event("203.0.113.98:4444");
    dial.ts_ns = 1_000;
    det.judge(&dial);
    let mut result = dial.clone();
    result.kind = Kind::ConnectResult;
    result.connect_outcome = Some(crate::events::ConnectOutcome::Refused);
    result.ts_ns = 2_000;
    det.judge(&result);
    let network = det.drain_network_intel();
    assert!(
        network.iter().any(|f| {
            f.event_type.as_str() == FindingType::NetworkIntel.as_str()
                && f.detail["reason"] == "verdict_paired_with_dial"
                && f.detail["outcome"] == "refused"
        }),
        "network findings: {}",
        serde_json::to_string(&network).unwrap()
    );
    assert!(network.iter().all(|f| !f.wants_kill));
}

#[test]
fn wz11_coverage_upgrade_engines_fire_live_through_judge_and_drain() {
    let det = Detector::new(Config::safe_default());
    let mk = |kind: Kind, pid: u32, comm: &str, ts_ns: u64| Event {
        file_inode: None,
        kind,
        actor_pid: pid,
        actor_ppid: 1,
        actor_uid: 1000,
        target_pid: 0,
        aux: 0,
        ts_ns,
        comm: comm.to_string(),
        filename: String::new(),
        dest: None,
        protocol: None,
        connect_outcome: None,
        flow: None,
        creds: None,
        cred_state: None,
        cred_attempt: None,
        bpf_prog_type: None,
        actor_exe_file: None,
        access: None,
        signal_from_parent: false,
        signal_delivery: None,
        mount_info: None,
    };
    // 1) Random-suffix ransomware rename fires live through judge_and_drain
    let mut rename_ev = mk(Kind::File, 4444, "enc", 1_000_000_000);
    rename_ev.aux = FileOp::Rename as u32;
    rename_ev.filename = "/srv/data/report.pdf.x8k9q2m4".to_string();
    let findings = det.judge_and_drain(&rename_ev);
    assert!(
        findings
            .iter()
            .any(|f| f.detail.get("engine").and_then(|v| v.as_str())
                == Some("ransomware_behavior_engine")),
        "expected ransomware_behavior_engine finding from live judge_and_drain"
    );

    // 2) io_uring_create followed by RWX mprotect + external connect fires live
    let mut ring_ev = mk(Kind::BpfLoad, 5555, "worker", 2_000_000_000);
    ring_ev.filename = "io_uring_create".to_string();
    let _ = det.judge_and_drain(&ring_ev);

    let rwx_ev = mk(Kind::Mprotect, 5555, "worker", 2_000_001_000);
    let _ = det.judge_and_drain(&rwx_ev);

    let mut conn_ev = mk(Kind::Connect, 5555, "worker", 2_000_002_000);
    conn_ev.dest = Some("198.51.100.7:443".to_string());
    let chain_findings = det.judge_and_drain(&conn_ev);
    assert!(
        chain_findings
            .iter()
            .any(|f| f.detail.get("reason").and_then(|v| v.as_str())
                == Some("io_uring_rwx_and_external_c2_chain")),
        "expected io_uring_behavioral_guard chain finding from live judge_and_drain"
    );

    // 3) io_uring IORING_SETUP_SQPOLL flag fires Critical bypass alert live
    let mut sqpoll_ev = mk(Kind::BpfLoad, 6666, "stealth", 3_000_000_000);
    sqpoll_ev.filename = "io_uring_create".to_string();
    sqpoll_ev.aux = 64;
    sqpoll_ev.bpf_prog_type =
        Some(crate::coverage_upgrade::IoUringBehavioralGuard::IORING_SETUP_SQPOLL);
    let sq_findings = det.judge_and_drain(&sqpoll_ev);
    assert!(
        sq_findings
            .iter()
            .any(|f| f.detail.get("reason").and_then(|v| v.as_str())
                == Some("io_uring_sqpoll_syscall_bypass")),
        "expected io_uring_sqpoll_syscall_bypass finding live"
    );

    // 4) --doctor includes enforcement_scope line
    let doc_lines = crate::doctor::report();
    assert!(
        doc_lines
            .iter()
            .any(|l| l.starts_with("warden: doctor: enforcement_scope:")),
        "expected --doctor to report enforcement_scope"
    );
}

#[test]
fn daemon_own_control_plane_traffic_is_not_host_egress() {
    // D4: the daemon polling its own Cloud/bridge endpoint must not be
    // reported as host egress. An IP literal in the URL is learned in
    // `Detector::new`; a connect from any other pid is still judged.
    let mut cfg = Config::safe_default();
    cfg.app = AppIdentity {
        cgroup_contains: vec!["".into()],
        exe_allowlist: vec![],
    };
    cfg.bridge = Some(crate::config::Bridge {
        url: "https://10.9.8.7:8443".into(),
        api_key: "k".into(),
        host: "test-host".into(),
        timeout_ms: 500,
        queue_max: 8,
        spool_path: std::env::temp_dir().join("warden-d4-spool.jsonl"),
        spool_max_bytes: 1 << 20,
        backoff_ms: 20,
        max_backoff_ms: 200,
        allow_public_plaintext: false,
        quarantine_path: None,
        tls_ca_file: None,
        tls_cert_file: None,
        tls_key_file: None,
        tls_sni: None,
        signing_secret: None,
    });
    let det = Detector::new(cfg);
    assert!(
        det.judge(&connect_event("10.9.8.7:8443")).is_none(),
        "the daemon's own uplink connect is not egress"
    );
    let f = det
        .judge(&connect_event("203.0.113.4:443"))
        .expect("a different destination is still judged");
    assert!(matches!(f.event_type, FindingType::NetworkConnect));
}

#[test]
fn daemon_own_state_writes_are_not_file_tamper() {
    // D4: the daemon writing its own spool/ledger/head under
    // `/var/lib/warden` is bookkeeping. The exemption is scoped to that pid
    // and that directory: another actor touching the same file, and this pid
    // touching a watched file elsewhere, are both still findings.
    let mut cfg = Config::safe_default();
    cfg.file_rules.watch_names = vec!["bridge_spool".into(), "shadow".into()];
    let det = Detector::new(cfg);
    let own = std::process::id();

    let state_write = file_event(
        own,
        FileOp::Rename,
        "/var/lib/warden/bridge_spool.jsonl.tmp",
        1,
    );
    assert!(det.judge(&state_write).is_none());

    let mut other_write = state_write.clone();
    other_write.actor_pid = 4242;
    assert!(
        det.judge(&other_write).is_some(),
        "another actor writing the same watched file is a finding"
    );

    let outside = file_event(own, FileOp::Unlink, "/etc/shadow", 2);
    assert!(
        det.judge(&outside).is_some(),
        "the self exemption must not cover Warden's pid outside its state dirs"
    );
}

#[test]
fn rc2_multidir_ransomware_fanout_fires_with_full_file_paths() {
    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.burst_threshold = 0;
    cfg.respond.kill_ransomware = true;
    let det = Detector::new(cfg);

    // 15 file mutations (renames + unlinks) across 4 distinct directories
    let mut fired_engine = false;
    for i in 0..16u64 {
        let dir = format!("/var/data/dir{}", i % 4);
        let op = if i % 2 == 0 {
            FileOp::Rename
        } else {
            FileOp::Unlink
        };
        let path = format!("{dir}/doc_{i}.txt");
        let ev = file_event(9011, op, &path, 1_000_000_000 + i * 1_000_000);
        for f in det.judge_and_drain(&ev) {
            if f.detail.get("engine").and_then(|v| v.as_str()) == Some("ransomware_behavior_engine")
                && f.detail.get("reason").and_then(|v| v.as_str())
                    == Some("ransomware_extensionless_multidir_behavior")
            {
                assert!(
                    f.wants_kill,
                    "kill_ransomware must propagate on Engine multidir critical alert"
                );
                assert!(
                    f.detail
                        .get("distinct_dirs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        >= 3
                );
                fired_engine = true;
            }
        }
    }
    assert!(
        fired_engine,
        "RansomwareBehaviorEngine multi-dir fan-out must fire on full paths"
    );
}

#[test]
fn rc2_canary_paths_wired_into_both_engine_and_guard() {
    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.watch_names = vec!["/srv/decoy/canary.docx".into()];
    let det = Detector::new(cfg);

    // Verify RansomwareGuard actually registered the canary in production init
    assert_eq!(
        det.ransomware
            .borrow()
            .match_canary(None, Some("/srv/decoy/canary.docx")),
        Some("/srv/decoy/canary.docx")
    );

    // Verify RansomwareBehaviorEngine fires Critical on full canary path
    let ev = file_event(
        9022,
        FileOp::Rename,
        "/srv/decoy/canary.docx",
        2_000_000_000,
    );
    let findings = det.judge_and_drain(&ev);
    assert!(
        findings.iter().any(|f| {
            f.severity == Severity::Critical
                && f.detail.get("reason").and_then(|v| v.as_str())
                    == Some("ransomware_canary_file_touched")
        }),
        "Engine canary rule must fire on full path; got {:?}",
        findings.iter().map(|f| &f.detail).collect::<Vec<_>>()
    );
}

#[test]
fn rc2_entropy_sampling_refuses_privacy_sensitive_paths() {
    assert!(crate::blind_spots::is_privacy_refused_path("/etc/shadow"));
    assert!(crate::blind_spots::is_privacy_refused_path(
        "/root/.ssh/id_rsa"
    ));
    assert!(crate::blind_spots::is_privacy_refused_path(
        "/etc/ssl/private/server.pem"
    ));
    assert!(!crate::blind_spots::is_privacy_refused_path(
        "/tmp/warden_entropy_sample.bin"
    ));
}

#[test]
fn rc2_high_entropy_renames_reach_the_behavior_engine() {
    // Drive the real detector path (not just the entropy math): 15 renames
    // across 3 directories, each destination a high-entropy file that exists
    // when the event is judged. The only rule that can fire here is the
    // multi-directory + high-entropy branch — there is no rename/unlink
    // storm — so a finding proves the 4 KiB sample reached the engine.
    let root = std::env::temp_dir().join(format!("warden_rc2_ent_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.burst_threshold = 0;
    cfg.respond.kill_ransomware = true;
    let det = Detector::new(cfg);

    let mut fired = false;
    for i in 0..15u64 {
        let dir = root.join(format!("dir{}", i % 3));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("doc_{i}.bin"));
        let mut buf = Vec::with_capacity(4096);
        let mut x: u64 = 0x9e3779b97f4a7c15 ^ i;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            buf.push((x & 0xff) as u8);
        }
        std::fs::write(&path, &buf).unwrap();
        assert!(crate::coverage_upgrade::shannon_entropy(&buf) >= 7.5);
        let ev = file_event(
            9999,
            FileOp::Rename,
            &path.to_string_lossy(),
            4_000_000_000 + i * 1_000_000,
        );
        for f in det.judge_and_drain(&ev) {
            if f.detail.get("reason").and_then(|v| v.as_str())
                == Some("ransomware_extensionless_multidir_behavior")
            {
                assert!(f.wants_kill, "kill_ransomware must propagate");
                fired = true;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        fired,
        "high-entropy sampled renames must drive the multidir rule; \
             if this fails the sample never reached the engine"
    );
}

#[test]
fn rc2_canary_rename_away_matches_the_source_inode() {
    use std::os::unix::fs::MetadataExt;

    let root = std::env::temp_dir().join(format!("warden_rc2_canary_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let canary = root.join("decoy.docx");
    std::fs::write(&canary, b"decoy").unwrap();
    let meta = std::fs::symlink_metadata(&canary).unwrap();

    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    cfg.file_rules.burst_threshold = 0;
    cfg.file_rules.watch_names = vec![canary.to_string_lossy().into_owned()];
    let det = Detector::new(cfg);

    // The rename event names the DESTINATION; only the stamped source inode
    // can still identify the canary being renamed away.
    let dest = root.join("renamed.bin");
    let mut ev = file_event(9999, FileOp::Rename, &dest.to_string_lossy(), 5_000_000_000);
    ev.file_inode = Some(InodeId {
        dev: crate::guard::to_kernel_dev(meta.dev()),
        ino: meta.ino(),
    });
    let findings = det.judge_and_drain(&ev);
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        findings.iter().any(|f| {
            f.severity == Severity::Critical
                && f.detail.get("reason").and_then(|v| v.as_str()) == Some("canary_file_tampered")
        }),
        "rename-away of a canary must match by source inode; got {:?}",
        findings
            .iter()
            .map(|f| (&f.summary, f.detail.get("reason")))
            .collect::<Vec<_>>()
    );
}

#[test]
fn rc7_bpf_lifecycle_trusts_only_verified_non_deleted_executables() {
    let det = |exe: Option<&str>| {
        Detector::for_explain(
            Config::safe_default(),
            FabricatedEvidence {
                exe: exe.map(str::to_string),
                cmdline: None,
                cgroup: None,
            },
        )
    };
    for cmd in [8u32, 9, 28, 29, 34] {
        let mut ev = bpf_event_from("systemd", 0, 1234);
        ev.aux = cmd;
        // Verified system executable is authorized without an operator list.
        assert!(
            det(Some("/usr/lib/systemd/systemd")).judge(&ev).is_none(),
            "trusted systemd exe must authorize BPF lifecycle cmd {cmd}"
        );
        // A spoofed comm on an untrusted exe still convicts.
        let spoof = det(Some("/tmp/fake-systemd"))
            .judge(&ev)
            .unwrap_or_else(|| panic!("spoofed comm must not authorize cmd {cmd}"));
        assert_eq!(spoof.severity, Severity::Critical);
        assert!(
            spoof.detail["reason"]
                .as_str()
                .unwrap_or_default()
                .starts_with("bpf_link_or_prog_"),
            "unexpected BPF lifecycle reason for cmd {cmd}: {:?}",
            spoof.detail["reason"]
        );
        // Unreadable and deleted executables are never trusted by name.
        assert!(
            det(None).judge(&ev).is_some(),
            "unreadable exe must still fire for cmd {cmd}"
        );
        assert!(
            det(Some("/usr/lib/systemd/systemd (deleted)"))
                .judge(&ev)
                .is_some(),
            "deleted trusted-name exe must still fire for cmd {cmd}"
        );
    }
}

#[test]
fn rc7_kernelfs_mount_exemptions_require_trusted_exe_outside_app_cgroup() {
    let det = |exe: Option<&str>, cgroup: Option<&str>, app_cgroup: bool| {
        let mut cfg = Config::safe_default();
        if app_cgroup {
            cfg.app.cgroup_contains = vec!["/system.slice/app.service".into()];
        }
        Detector::for_explain(
            cfg,
            FabricatedEvidence {
                exe: exe.map(str::to_string),
                cmdline: None,
                cgroup: cgroup.map(str::to_string),
            },
        )
    };
    let kernelfs_event = |source: &str, fstype: &'static str, flags: u32, comm: &str| {
        let mut ev = mount_event(source, flags);
        ev.comm = comm.into();
        ev.mount_info = Some(crate::events::MountInfo {
            target: "/sys/fs/cgroup".into(),
            target_root: true,
            fstype,
        });
        ev
    };

    // Trusted host helper outside the app cgroup: routine cgroup2 mount is silent.
    let ev = kernelfs_event("cgroup2", "cgroup2", 0, "systemd");
    assert!(det(Some("/usr/lib/systemd/systemd"), None, false)
        .judge(&ev)
        .is_none());
    // Spoofed comm or deleted/unreadable exe outside the cgroup still fires.
    let spoof = det(Some("/tmp/fake-systemd"), None, false)
        .judge(&ev)
        .expect("spoofed kernelfs actor must fire");
    assert_eq!(spoof.severity, Severity::Critical);
    assert_eq!(spoof.detail["reason"], "mount_cgroup_escape_surface");
    assert!(det(None, None, false).judge(&ev).is_some());
    assert!(det(Some("/usr/lib/systemd/systemd (deleted)"), None, false)
        .judge(&ev)
        .is_some());

    // RC7-REG-03: Routine tracefs MS_REMOUNT outside the app cgroup is silent
    // ONLY for verified trusted mount helpers, never an arbitrary helper.
    let remount = kernelfs_event("tracefs", "tracefs", 32, "mount");
    assert!(
        det(Some("/usr/lib/systemd/systemd-remount-fs"), None, false)
            .judge(&remount)
            .is_none()
    );
    assert!(det(Some("/tmp/remount-helper"), None, false)
        .judge(&remount)
        .is_some());

    // Inside the app cgroup even trusted exe / remount must fire.
    let inside = det(
        Some("/usr/lib/systemd/systemd"),
        Some("/system.slice/app.service"),
        true,
    );
    let f = inside
        .judge(&ev)
        .expect("contained cgroup2 mount must fire even from trusted exe");
    assert_eq!(f.severity, Severity::Critical);
    assert!(inside.judge(&remount).is_some());
}

#[test]
fn rc2_rename_into_persistence_fires_with_full_path_ladder() {
    let mut cfg = Config::safe_default();
    cfg.file_rules.app_files_only = false;
    let det = Detector::new(cfg);

    for target in [
        "/etc/cron.d/evil_job",
        "/etc/systemd/system/backdoor.service",
    ] {
        let ev = file_event(9033, FileOp::Rename, target, 3_000_000_000);
        let findings = det.judge_and_drain(&ev);
        assert!(
            findings.iter().any(|f| {
                matches!(f.event_type, FindingType::NewService)
                    && f.summary.contains("persistence rename-into-path")
            }),
            "rename-into persistence must fire for {target}; got {:?}",
            findings.iter().map(|f| &f.summary).collect::<Vec<_>>()
        );
    }
}

#[test]
fn brokered_enrichment_uses_the_broker_and_never_falls_back_to_proc() {
    let ev = connect_event("1.2.3.4:443");
    let me = std::process::id();

    let broker = crate::priv_broker::TestPrivBroker::start("detect_enrich");
    let mut det = Detector::new(Config::safe_default());
    det.set_proc_reader(ProcReader::with_broker(broker.client()));
    let via_broker = det.enrich_metadata(&ev);
    assert_eq!(via_broker.exe, exe_of(me));
    assert_eq!(via_broker.cgroup, cgroup_of(me));
    assert_eq!(
        via_broker.starttime,
        starttime_of(me),
        "the broker record supplies the same start-time anchor"
    );
    broker.stop().expect("stop broker");

    // The broker is gone. The detector is configured for it, so enrichment must
    // report the metadata as unavailable rather than quietly reading /proc.
    let missing = ProcReader::with_broker(crate::priv_broker::PrivBrokerClient::new(
        std::env::temp_dir().join(format!("warden_detect_missing_{me}.sock")),
        0,
        0,
    ));
    let mut det = Detector::new(Config::safe_default());
    det.set_proc_reader(missing);
    let via_missing = det.enrich_metadata(&ev);
    assert_eq!(via_missing.exe, None);
    assert_eq!(via_missing.cgroup, None);
    assert_eq!(via_missing.cmdline, None);
    assert_eq!(via_missing.starttime, None);
}

#[test]
fn wave1_split_ip_port_unbracketed_ipv6_and_canon_consistency() {
    assert_eq!(
        split_ip_port("2001:db8::1"),
        (Some("2001:db8::1".to_string()), None)
    );
    assert_eq!(
        split_ip_port("::ffff:192.0.2.1"),
        (Some("192.0.2.1".to_string()), None)
    );
    assert_eq!(
        split_ip_port("[::ffff:192.0.2.1]:443"),
        (Some("192.0.2.1".to_string()), Some(443))
    );
    assert_eq!(
        split_ip_port("fe80::1%eth0"),
        (Some("fe80::1".to_string()), None)
    );
    assert_eq!(
        split_ip_port("192.0.2.1:8443"),
        (Some("192.0.2.1".to_string()), Some(8443))
    );
    assert!(is_loopback("[::ffff:127.0.0.1]"));
    assert!(is_loopback("::ffff:127.0.0.1"));
}

#[test]
fn wave5_benign_reader_jit_and_path_traversal_tests() {
    let mut cfg = Config::safe_default();
    cfg.ptrace_rules.benign_reader_comms = vec!["fuser".to_string()];
    cfg.service_rules.allow_paths = vec!["/etc/systemd/system/allowed".to_string()];
    let det = Detector::new(cfg);

    // R16-H-01: /tmp/fuser must never pass benign_reader even with allowlisted comm.
    assert!(!det.benign_reader("fuser", Some("/tmp/fuser")));
    assert!(!det.benign_reader("fuser", Some("/usr/bin/../tmp/fuser")));

    // R15-M-01 / R16-M-01: Non-root/unverified /opt/node fails verify_trusted_host_actor
    // in live (non-fabricated) mode, blocking both judge_mprotect and observe_taint_lineage.
    assert!(!det.verify_trusted_host_actor("/opt/node", 4242, None, None));
    assert!(!det.verify_trusted_host_actor("/usr/bin/../tmp/node", 4242, None, None));

    // R16-M-02 / R8-M-02: lexical traversal must never match service_rules.allow_paths.
    assert_eq!(
        canonicalize_lexical_path("/etc/systemd/system/allowed/../evil.service"),
        "/etc/systemd/system/evil.service"
    );
    assert!(!has_path_prefix(
        "/etc/systemd/system/allowed/../evil.service",
        "/etc/systemd/system/allowed"
    ));
    assert!(has_path_prefix(
        "/etc/systemd/system/allowed/./ok.service",
        "/etc/systemd/system/allowed"
    ));
}

#[test]
fn reg01_cred_attempts_order_compacts_under_repeated_same_thread_updates() {
    let mut cfg = Config::safe_default();
    cfg.credential_detection.attempt_max_threads = 16;
    cfg.credential_detection.attempt_correlation_window_secs = 60;
    let det = Detector::new(cfg);

    let a = attempt(WARDEN_CRED_ATTEMPT_RESULT, 0, 777);
    let base_ns = 1_000_000_000_000u64;
    for i in 0..5_000u64 {
        let mut e = cred_state_event(root_snapshot(), 4242);
        e.ts_ns = base_ns + i * 1_000;
        det.remember_credential_attempt(&e, &a);
    }
    let order_len = det.cred_attempts_order.borrow().len();
    assert!(
        order_len <= 64,
        "REG-01: cred_attempts_order must stay bounded under repeated same-thread updates, got {order_len}"
    );
    assert_eq!(det.cred_attempts.borrow().len(), 1);

    let mut commit_ev = cred_state_event(root_snapshot(), 4242);
    commit_ev.ts_ns = base_ns + 5_000 * 1_000;
    let matched = det.correlated_credential_attempts(&commit_ev, 777);
    assert_eq!(
        matched.len(),
        1,
        "latest attempt must still correlate after compaction"
    );
}

#[test]
fn r17_t3_01_same_timestamp_attempts_do_not_grow_order_queue() {
    let mut cfg = Config::safe_default();
    cfg.credential_detection.attempt_max_threads = 16;
    cfg.credential_detection.attempt_correlation_window_secs = 60;
    let det = Detector::new(cfg);

    let a = attempt(WARDEN_CRED_ATTEMPT_RESULT, 0, 777);
    let mut e = cred_state_event(root_snapshot(), 4242);
    e.ts_ns = 1_000_000_000_000u64;
    for _ in 0..5_000 {
        det.remember_credential_attempt(&e, &a);
    }
    assert_eq!(
        det.cred_attempts_order.borrow().len(),
        1,
        "R17-T3-01: identical-timestamp attempts for same (pid, tid) must not duplicate order queue entries"
    );
}

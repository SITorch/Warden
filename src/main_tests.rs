#![cfg(test)]
use super::*;
use crate::*;
use std::os::unix::fs::PermissionsExt;

fn bridge(toml_src: &str) -> config::Bridge {
    toml::from_str(toml_src).unwrap()
}

fn heartbeat(toml_src: &str) -> config::Heartbeat {
    toml::from_str(toml_src).unwrap()
}

fn startup_test_dir(tag: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "warden-startup-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    // The trusted open refuses a parent another account could write to.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// The startup diagnostic is one line: category plus descriptor-derived
/// integrity metadata. It is not a substitute for the error, and it must
/// not carry the rejected document.
#[test]
fn startup_config_failure_reports_a_category_and_preserves_the_error() {
    const SECRET: &str = "startup-secret-MUST-NOT-LEAK";
    let dir = startup_test_dir("parse");
    let path = dir.join("warden.toml");
    std::fs::write(
        &path,
        format!(
            "schema_version = 1\n[bridge]\nurl = \"http://127.0.0.1:9/api/\"\n\
                 api_key = \"{SECRET}\"\nbroken = [\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let err = load_startup_config(&path).unwrap_err();
    let rendered = format!("{err:?}");
    assert_eq!(config_load_failure_class(&err), "parse");
    assert!(
        !rendered.contains(SECRET),
        "startup failure must not echo rejected content: {rendered}"
    );
    assert!(
        rendered.contains("loading config"),
        "the original startup context is preserved: {rendered}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_load_failure_classes_are_stated_without_guessing() {
    let parse = anyhow::anyhow!("parsing config /x: invalid TOML at line 2, column 1")
        .context("loading config /x");
    assert_eq!(config_load_failure_class(&parse), "parse");
    let validation = anyhow::anyhow!("invalid config /x: schema_version = 0 is not supported");
    assert_eq!(config_load_failure_class(&validation), "validation");
    let read = anyhow::anyhow!("reading config /x: final-component symlink is refused");
    assert_eq!(config_load_failure_class(&read), "integrity_or_io");
    let parent = anyhow::anyhow!("opening config directory for /x: parent directory uid is not 0");
    assert_eq!(config_load_failure_class(&parent), "integrity_or_io");
    assert_eq!(
        config_load_failure_class(&anyhow::anyhow!("something else")),
        "unknown"
    );
}

/// The table behind the SIGHUP rebuild. Written after the source-text anchor
/// for the same rule was measured to be vacuous — it stayed green with
/// `|| fresh_require_anchored != old_require_anchored` deleted, because the
/// needle it searched for is itself a string in this file.
#[test]
fn the_responder_is_rebuilt_when_either_setting_moves() {
    // (mode, require_anchored_identity)
    let anchored_enforce = (Mode::Enforce, true);
    assert!(
        !responder_needs_rebuild(anchored_enforce, anchored_enforce),
        "nothing moved: no rebuild, and no reload line claiming one"
    );
    assert!(
        responder_needs_rebuild(anchored_enforce, (Mode::Observe, true)),
        "a mode change alone must rebuild — the W-04 case"
    );
    assert!(
        responder_needs_rebuild(anchored_enforce, (Mode::Enforce, false)),
        "the anchoring policy alone must rebuild — the W2K-25 case, which W-04 \
             would have logged as applied while keeping the old responder"
    );
    assert!(
        responder_needs_rebuild(anchored_enforce, (Mode::Observe, false)),
        "both moved at once"
    );
    assert!(
        responder_needs_rebuild((Mode::Observe, false), (Mode::Observe, true)),
        "opting back into the safe policy from the permissive one is also a change"
    );
}

#[test]
fn the_policy_log_words_a_bool_the_way_the_config_file_does() {
    // The SIGHUP line prints `require_anchored_identity {} → {}`; if it printed
    // Rust's Debug for a bool the operator would read a different vocabulary
    // than the one they type into warden.toml.
    assert_eq!(yes_no(true), "true");
    assert_eq!(yes_no(false), "false");
}

/// The CLI is a contract with the operator, and `--socket-snapshot` is the one
/// flag that runs Warden's userspace-only path: it must parse, and an argument
/// that does not exist must still be refused rather than silently ignored.
#[test]
fn the_socket_snapshot_flag_parses_and_an_unknown_one_still_bails() {
    let a = Args::parse(vec!["--socket-snapshot".to_string()].into_iter()).unwrap();
    assert!(a.socket_snapshot);
    assert!(!a.check, "the snapshot gate is not --check");
    assert!(!a.debug);

    let a = Args::parse(
        vec![
            "-c".to_string(),
            "/tmp/w.toml".to_string(),
            "--debug".to_string(),
        ]
        .into_iter(),
    )
    .unwrap();
    assert!(!a.socket_snapshot, "off unless asked for");
    assert_eq!(
        a.config.as_deref(),
        Some(std::path::Path::new("/tmp/w.toml"))
    );

    let err = Args::parse(vec!["--socket-snapshots".to_string()].into_iter())
        .err()
        .map(|e| e.to_string())
        .expect("a misspelled flag must be refused, not ignored");
    assert!(err.contains("unknown argument"), "{err}");
}

/// `--doctor` and `--version` are the two flags an operator reaches for when
/// something does not add up, so they have to exist in the parser, and
/// `--doctor` must not silently mean `--check`: the host section is the whole
/// reason it is a different flag.
#[test]
fn the_doctor_and_version_flags_parse_and_are_distinct() {
    let a = Args::parse(vec!["--doctor".to_string()].into_iter()).unwrap();
    assert!(a.doctor);
    assert!(!a.check, "--doctor is not --check");
    assert!(!a.version);
    assert!(!a.socket_snapshot, "the doctor loads nothing itself");

    let a = Args::parse(vec!["--version".to_string()].into_iter()).unwrap();
    assert!(a.version);
    assert!(!a.doctor);

    // Both at once is the shape a script gets wrong; it must still parse, and
    // the run order (version, then check-or-doctor) is what decides output.
    let a = Args::parse(vec!["--version".to_string(), "--doctor".to_string()].into_iter()).unwrap();
    assert!(a.version && a.doctor);

    for misspelled in ["--doctorr", "--versions", "--docto"] {
        let err = Args::parse(vec![misspelled.to_string()].into_iter())
            .err()
            .map(|e| e.to_string())
            .expect("a misspelled doctor/version flag must be refused, not ignored");
        assert!(err.contains("unknown argument"), "{err}");
    }
}

/// `--health` is the fourth print-and-return question, and the only one about a
/// process that is up right now. Three things have to hold: it parses and stays
/// distinct from the other modes; a misspelling is refused rather than quietly
/// starting the daemon (the worst possible outcome of a typo in a flag name, and
/// the reason `other => bail!` exists); and it refuses the company of the other
/// print-and-return commands exactly like `--explain` does, so no answer is ever
/// dropped in silence. The `--version` + `--health` pair is allowed to parse
/// because the run order — version first, then health — decides, same as the
/// 20a case above.
#[test]
fn the_health_flag_parses_stays_distinct_and_refuses_company() {
    let a = Args::parse(vec!["--health".to_string()].into_iter()).unwrap();
    assert!(a.health);
    assert!(!a.check, "--health is not --check");
    assert!(!a.doctor, "--health is not --doctor");
    assert!(!a.socket_snapshot, "--health takes no snapshot");
    assert!(!a.version);
    assert!(a.explain.is_none(), "--health explains no hypothetical");
    assert!(a.config.is_none(), "no --config means the agent's own path");

    // The path is kept, not dropped: the report names a --config that this
    // command does not use, instead of pretending the flag was never typed.
    let a = Args::parse(
        vec![
            "--config".to_string(),
            "/tmp/other.toml".to_string(),
            "--health".to_string(),
        ]
        .into_iter(),
    )
    .unwrap();
    assert!(a.health);
    assert_eq!(
        a.config.as_deref(),
        Some(std::path::Path::new("/tmp/other.toml"))
    );

    let a = Args::parse(vec!["--version".to_string(), "--health".to_string()].into_iter()).unwrap();
    assert!(a.version && a.health);

    for other in ["--check", "--doctor", "--socket-snapshot"] {
        let err = Args::parse(vec!["--health".to_string(), other.to_string()].into_iter())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| panic!("--health beside {other} must be refused, not ignored"));
        assert!(err.contains("--health cannot be combined"), "{err}");
    }

    // And from the other side: a dry run beside --health must not be the answer
    // that gets dropped.
    let err = Args::parse(
        vec![
            "--explain".to_string(),
            "exec".to_string(),
            "--health".to_string(),
        ]
        .into_iter(),
    )
    .err()
    .map(|e| e.to_string())
    .expect("--explain beside --health must be refused");
    assert!(err.contains("--explain cannot be combined"), "{err}");

    for misspelled in ["--healthh", "--healt", "--health-check", "--running"] {
        let err = Args::parse(vec![misspelled.to_string()].into_iter())
            .err()
            .map(|e| e.to_string())
            .expect("a misspelled health flag must be refused, not ignored");
        assert!(err.contains("unknown argument"), "{err}");
    }
}

#[test]
fn strict_is_a_modifier_of_check_and_doctor_only() {
    let a = Args::parse(vec!["--check".to_string(), "--strict".to_string()].into_iter()).unwrap();
    assert!(a.check && a.strict);
    assert!(HELP.contains("--strict"));

    let a = Args::parse(vec!["--doctor".to_string(), "--strict".to_string()].into_iter()).unwrap();
    assert!(a.doctor && a.strict);

    // A modifier with no question to modify, or beside a mode that never
    // runs the unread-key audit, would be read and dropped in silence.
    for args in [
        vec!["--strict"],
        vec!["--strict", "--health"],
        vec!["--strict", "--socket-snapshot"],
        vec!["--strict", "--version"],
        vec!["--strict", "--replay-quarantine"],
    ] {
        let err = Args::parse(args.iter().map(|s| s.to_string()))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| panic!("{args:?} must refuse --strict"));
        assert!(err.contains("--strict"), "{err}");
    }
}

#[test]
fn strict_check_fails_on_unread_keys_and_passes_on_a_clean_file() {
    let dir = std::env::temp_dir().join(format!("warden-strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("warden.toml");

    // Clean: every key is read -> strict passes. The fixture is a real
    // policy file, so it gets the owner-only mode the trusted loader
    // requires; the test is about unread keys, not permissive files.
    std::fs::write(&path, "mode = \"observe\"\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let clean = config::Config::load(&path).unwrap();
    assert!(clean.unread_keys.is_empty());
    enforce_strict_config(&clean).expect("a fully-read config must pass --check --strict");

    // One orphaned key -> strict fails, and the error names the KEY, never
    // any value (an api_key in an orphaned table must not leak).
    std::fs::write(
        &path,
        "[respond]\nkill_reverse_shell = false\nspool_path = \"/tmp/moved.jsonl\"\n\
             api_key = \"SUPER-SECRET-MUST-NOT-LEAK\"\n",
    )
    .unwrap();
    let dirty = config::Config::load(&path).unwrap();
    assert!(!dirty.unread_keys.is_empty());
    let err = enforce_strict_config(&dirty)
        .err()
        .map(|e| e.to_string())
        .expect("an unread key must fail --check --strict");
    assert!(err.contains("spool_path"), "{err}");
    assert!(err.contains("api_key"), "{err}");
    assert!(
        !err.contains("SUPER-SECRET-MUST-NOT-LEAK"),
        "the error leaked a value: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_is_a_modifier_of_health_only() {
    let a = Args::parse(vec!["--health".to_string(), "--json".to_string()].into_iter()).unwrap();
    assert!(a.health && a.json);
    assert!(HELP.contains("--json"));

    for args in [
        vec!["--json"],
        vec!["--check", "--json"],
        vec!["--json", "--doctor"],
        vec!["--json", "--socket-snapshot"],
        vec!["--json", "--version"],
    ] {
        let err = Args::parse(args.iter().map(|s| s.to_string()))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| panic!("{args:?} must refuse --json"));
        assert!(err.contains("--json"), "{err}");
    }
}

#[test]
fn replay_quarantine_is_a_flag_of_its_own() {
    let a = Args::parse(vec!["--replay-quarantine".to_string()].into_iter()).unwrap();
    assert!(a.replay_quarantine);
    assert!(!a.check && !a.doctor && !a.health && !a.socket_snapshot);
    assert!(HELP.contains("--replay-quarantine"));

    // It mutates the spool; pairing it with a print-and-exit mode would
    // silently do one and skip the other.
    for other in [
        "--check",
        "--doctor",
        "--health",
        "--socket-snapshot",
        "--version",
    ] {
        let err =
            Args::parse(vec!["--replay-quarantine".to_string(), other.to_string()].into_iter())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| panic!("replay beside {other} must be refused"));
        assert!(
            err.contains("--replay-quarantine cannot be combined"),
            "{err}"
        );
    }
}

/// W2K-23's rule applied to the parser: a flag whose only consumer is another
/// flag must not be silently accepted when that other flag is absent. `--event`
/// feeds `--explain`, so alone it would be read, stored, and never looked at.
#[test]
fn an_event_record_without_the_question_it_belongs_to_is_refused() {
    let err = Args::parse(
        vec![
            "--event".to_string(),
            "path=/bin/bash".to_string(),
            "--check".to_string(),
        ]
        .into_iter(),
    )
    .err()
    .map(|e| e.to_string())
    .expect("--event without --explain must be refused, not dropped");
    assert!(err.contains("--event feeds --explain"), "{err}");

    // Same with --health, where the temptation is to think the fields describe a
    // live process: they describe a hypothetical, and --health reads /proc.
    let err = Args::parse(
        vec![
            "--health".to_string(),
            "--event".to_string(),
            "pid=1".to_string(),
        ]
        .into_iter(),
    )
    .err()
    .map(|e| e.to_string())
    .expect("--event beside --health must be refused too");
    assert!(err.contains("--event feeds --explain"), "{err}");

    // The pair the refusal exists to protect still works.
    let a = Args::parse(
        vec![
            "--explain".to_string(),
            "exec".to_string(),
            "--event".to_string(),
            "path=/bin/bash".to_string(),
        ]
        .into_iter(),
    )
    .unwrap();
    assert_eq!(a.event, vec!["path=/bin/bash".to_string()]);
}

/// Every mode the parser accepts must also be in the usage text: a flag that
/// parses but is undocumented is a flag nobody on a live host will find, and a
/// documented flag that was renamed away is a lie about the CLI.
#[test]
fn the_usage_text_names_every_flag_the_parser_accepts() {
    for flag in [
        "--config",
        "--check",
        "--doctor",
        "--health",
        "--explain",
        "--event",
        "--version",
        "--debug",
        "--socket-snapshot",
        "--broker",
        "--broker-socket",
        "--broker-core-uid",
        "--broker-core-gid",
        "--broker-socket-mode",
        "--broker-socket-gid",
        "--broker-uid",
        "--broker-gid",
        "--priv-broker",
        "--priv-socket",
        "--priv-core-uid",
        "--priv-core-gid",
        "--priv-socket-mode",
        "--priv-socket-gid",
        "--priv-uid",
        "--priv-gid",
    ] {
        assert!(HELP.contains(flag), "`{flag}` parses but is not in --help");
    }
    // `--health`'s own promise, in the place an operator reads it before the
    // output exists: the cap-less claim and the declared blind spots.
    let health_line = HELP
        .lines()
        .find(|l| l.trim_start().starts_with("--health"))
        .expect("--health documented");
    assert!(health_line.contains("no bpf() syscall"), "{health_line}");
    assert!(health_line.contains("cannot see/"), "{health_line}");
    assert!(health_line.contains("RUNNING"), "{health_line}");
}

/// `--explain` takes a kind and any number of `--event key=value` pairs, and
/// it is the one command whose answer depends on the config being loaded — so
/// the parser must keep the pairs and must refuse being paired with a command
/// that prints and returns (`--check`, `--doctor`, `--health`,
/// `--socket-snapshot`), which would otherwise drop the dry run silently.
#[test]
fn explain_takes_a_kind_and_its_event_pairs_and_refuses_to_be_second() {
    let a = Args::parse(
        vec![
            "--explain".to_string(),
            "connect".to_string(),
            "--event".to_string(),
            "dest=203.0.113.7:443".to_string(),
            "--event".to_string(),
            "proto=tcp".to_string(),
        ]
        .into_iter(),
    )
    .unwrap();
    assert_eq!(a.explain.as_deref(), Some("connect"));
    assert_eq!(a.event.len(), 2, "repeated --event accumulates");
    assert_eq!(a.event[0], "dest=203.0.113.7:443");
    assert!(!a.check && !a.doctor && !a.socket_snapshot);

    // A kind is not optional: an empty dry run has no answer to give.
    let err = Args::parse(vec!["--explain".to_string()].into_iter())
        .err()
        .map(|e| e.to_string())
        .expect("--explain without a kind must be refused");
    assert!(err.contains("needs an event kind"), "{err}");

    // The value is required too, or `--event` would swallow the next flag.
    let err = Args::parse(
        vec![
            "--explain".to_string(),
            "exec".to_string(),
            "--event".to_string(),
        ]
        .into_iter(),
    )
    .err()
    .map(|e| e.to_string())
    .expect("--event without key=value must be refused");
    assert!(err.contains("--event needs"), "{err}");

    // One question per run: beside a print-and-return command the dry run
    // would never be reached.
    for other in ["--check", "--doctor", "--health", "--socket-snapshot"] {
        let err = Args::parse(
            vec![
                "--explain".to_string(),
                "exec".to_string(),
                other.to_string(),
            ]
            .into_iter(),
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_else(|| panic!("--explain beside {other} must be refused, not ignored"));
        assert!(err.contains("--explain cannot be combined"), "{err}");
    }

    // The kind token itself is not validated here — `explain::Request::parse`
    // owns that, because the list of kinds and their keys is one table.
    let a = Args::parse(vec!["--explain".to_string(), "nonsense".to_string()].into_iter()).unwrap();
    assert_eq!(a.explain.as_deref(), Some("nonsense"));
}

#[test]
fn an_unchanged_restart_required_section_reports_nothing() {
    // The warning has to stay silent when there is nothing to warn about, or
    // it becomes the noise an operator learns to skip.
    let b = bridge("url = \"http://c:9000/x\"\napi_key = \"k\"\n");
    let h = heartbeat("url = \"http://hb:9000/b\"\n");
    assert!(unapplied_bridge_changes(Some(&b), Some(&b)).is_empty());
    assert!(unapplied_heartbeat_changes(Some(&h), Some(&h)).is_empty());
    assert!(unapplied_bridge_changes(None, None).is_empty());
    assert!(unapplied_heartbeat_changes(None, None).is_empty());
}

#[test]
fn a_repointed_bridge_url_is_named() {
    // W-R7: the expensive misreading is "SIGHUP said reloaded, so findings go
    // to the new collector now". Naming the field is what prevents it.
    let a = bridge("url = \"http://old:9000/x\"\napi_key = \"k\"\n");
    let b = bridge("url = \"http://new:9000/x\"\napi_key = \"k\"\n");
    assert_eq!(
        unapplied_bridge_changes(Some(&a), Some(&b)),
        vec!["[bridge] url".to_string()]
    );
}

#[test]
fn several_changed_bridge_fields_are_reported_together() {
    let a = bridge("url = \"http://c:9000/x\"\napi_key = \"k\"\ntimeout_ms = 5000\n");
    let b = bridge("url = \"http://d:9000/x\"\napi_key = \"k\"\ntimeout_ms = 1000\n");
    assert_eq!(
        unapplied_bridge_changes(Some(&a), Some(&b)),
        vec!["[bridge] url, timeout_ms".to_string()]
    );
}

#[test]
fn a_changed_api_key_is_named_but_never_printed() {
    // The value must not reach the journal — naming it is the whole fix, and
    // printing it would make the warning a credential leak.
    let a = bridge("url = \"http://c:9000/x\"\napi_key = \"OLD-CREDENTIAL\"\n");
    let b = bridge("url = \"http://c:9000/x\"\napi_key = \"NEW-CREDENTIAL\"\n");
    let changes = unapplied_bridge_changes(Some(&a), Some(&b));
    assert_eq!(changes, vec!["[bridge] api_key".to_string()]);
    assert!(
        !changes[0].contains("CREDENTIAL"),
        "value leaked: {changes:?}"
    );
}

#[test]
fn a_changed_heartbeat_secret_is_named_but_never_printed() {
    let a = heartbeat("url = \"http://hb:9000/b\"\nsecret = \"OLD-SHARED\"\n");
    let b = heartbeat("url = \"http://hb:9000/b\"\nsecret = \"NEW-SHARED\"\n");
    let changes = unapplied_heartbeat_changes(Some(&a), Some(&b));
    assert_eq!(changes, vec!["[heartbeat] secret".to_string()]);
    assert!(!changes[0].contains("SHARED"), "value leaked: {changes:?}");
}

#[test]
fn adding_or_removing_a_consumer_needs_a_restart_too() {
    // Enable-then-reload is the case an operator is most likely to try: the
    // uplink they just configured is exactly the one that will not start.
    let b = bridge("url = \"http://c:9000/x\"\napi_key = \"k\"\n");
    let h = heartbeat("url = \"http://hb:9000/b\"\n");
    assert_eq!(unapplied_bridge_changes(None, Some(&b)).len(), 1);
    assert_eq!(unapplied_bridge_changes(Some(&b), None).len(), 1);
    assert_eq!(unapplied_heartbeat_changes(None, Some(&h)).len(), 1);
    assert_eq!(unapplied_heartbeat_changes(Some(&h), None).len(), 1);
}

#[test]
fn duplicate_findings_are_logged_once_per_window() {
    let mut t = FindingLogThrottle::new(Duration::from_secs(10));
    let t0 = Instant::now();
    assert!(t.admit(7, "endpoint:file_tamper", t0));
    assert!(!t.admit(7, "endpoint:file_tamper", t0 + Duration::from_secs(1)));
    // A different actor or a different finding type is still its own line.
    assert!(t.admit(8, "endpoint:file_tamper", t0 + Duration::from_secs(1)));
    assert!(t.admit(7, "endpoint:mount", t0 + Duration::from_secs(1)));
    // The window is exclusive at its end: the first line may reappear.
    assert!(t.admit(7, "endpoint:file_tamper", t0 + Duration::from_secs(10)));
}

#[test]
fn the_log_throttle_forgets_stale_actors_when_it_grows() {
    // Same failure mode the file-burst map had: one entry per pid forever.
    // The tick's prune must clear actors whose last line is outside the
    // window once the map is large enough to justify the walk.
    let mut t = FindingLogThrottle::new(Duration::from_secs(1));
    let t0 = Instant::now();
    for pid in 0..LOG_THROTTLE_PRUNE_AT as u32 + 512 {
        assert!(t.admit(pid, "endpoint:file_tamper", t0));
    }
    assert!(t.seen.len() > LOG_THROTTLE_PRUNE_AT);
    t.prune(t0 + Duration::from_secs(5));
    assert!(t.seen.is_empty());
}

#[test]
fn p1_12_ring_loss_ratio_resets_across_loss_clean_quiet_and_unreadable_windows() {
    // loss window
    let loss = compute_ring_loss_ratio(true, 90, 10);
    assert_eq!(loss, Some(0.1));
    // loss -> clean window resets to Some(0.0)
    assert_eq!(compute_ring_loss_ratio(true, 100, 0), Some(0.0));
    // loss -> quiet window resets to None
    assert_eq!(compute_ring_loss_ratio(true, 0, 0), None);
    // loss -> unreadable counter resets to None
    assert_eq!(compute_ring_loss_ratio(false, 100, 5), None);
}

#[test]
fn broker_cli_is_explicit_about_roles_and_peer_credentials() {
    let flags = |items: &[&str]| -> Result<Args, String> {
        Args::parse(items.iter().map(|s| s.to_string())).map_err(|e| e.to_string())
    };

    let broker = flags(&[
        "--broker",
        "--broker-socket",
        "/run/warden/bpf.sock",
        "--broker-core-uid",
        "1000",
        "--broker-core-gid",
        "1000",
        "--broker-socket-mode",
        "0660",
        "--broker-socket-gid",
        "1001",
    ])
    .expect("valid broker command");
    assert!(broker.broker);
    assert_eq!(
        broker.broker_socket.as_deref(),
        Some(std::path::Path::new("/run/warden/bpf.sock"))
    );
    assert_eq!(broker.broker_core_uid, Some(1000));
    assert_eq!(broker.broker_core_gid, Some(1000));
    assert_eq!(broker.broker_socket_mode, Some(0o660));
    assert_eq!(broker.broker_socket_gid, Some(1001));

    let core = flags(&[
        "--broker-socket",
        "/run/warden/bpf.sock",
        "--broker-uid",
        "0",
        "--broker-gid",
        "0",
    ])
    .expect("valid core broker attach command");
    assert!(!core.broker);
    assert_eq!(core.broker_uid, Some(0));
    assert_eq!(core.broker_gid, Some(0));

    for (args, needle) in [
        (vec!["--broker"], "--broker needs --broker-socket"),
        (
            vec!["--broker", "--broker-socket", "/run/w.sock"],
            "--broker needs --broker-core-uid",
        ),
        (
            vec![
                "--broker",
                "--broker-socket",
                "/run/w.sock",
                "--broker-core-uid",
                "1000",
            ],
            "--broker needs --broker-core-uid",
        ),
        (
            vec![
                "--broker",
                "--broker-socket",
                "/run/w.sock",
                "--broker-core-uid",
                "1000",
                "--broker-core-gid",
                "1000",
                "--broker-uid",
                "0",
            ],
            "--broker-uid/--broker-gid are core-side",
        ),
        (
            vec![
                "--broker",
                "--broker-socket",
                "/run/w.sock",
                "--broker-core-uid",
                "1000",
                "--broker-core-gid",
                "1000",
                "--config",
                "/etc/warden.toml",
            ],
            "--broker reads no config file",
        ),
        (
            vec![
                "--broker",
                "--broker-socket",
                "/run/w.sock",
                "--broker-core-uid",
                "1000",
                "--broker-core-gid",
                "1000",
                "--check",
            ],
            "--broker is a standalone daemon mode",
        ),
        (
            vec!["--broker-socket-mode", "0600"],
            "only apply with --broker",
        ),
        (
            vec!["--broker-core-uid", "1000"],
            "only apply with --broker",
        ),
        (vec!["--broker-uid", "0"], "require --broker-socket"),
        (
            vec!["--broker-socket", "/run/w.sock", "--check"],
            "--broker-socket attaches the daemon through the broker",
        ),
    ] {
        let err = flags(&args)
            .err()
            .expect("invalid broker CLI must be refused");
        assert!(err.contains(needle), "args={args:?}: {err}");
    }

    for bad_mode in ["0666", "0644", "abc", "0o777"] {
        let err = flags(&[
            "--broker",
            "--broker-socket",
            "/run/w.sock",
            "--broker-core-uid",
            "1000",
            "--broker-core-gid",
            "1000",
            "--broker-socket-mode",
            bad_mode,
        ])
        .err()
        .expect("bad socket mode must be refused");
        assert!(
            err.contains("--broker-socket-mode must be 0600 or 0660") || err.contains("octal"),
            "mode={bad_mode}: {err}"
        );
    }
    let ok_mode = flags(&[
        "--broker",
        "--broker-socket",
        "/run/w.sock",
        "--broker-core-uid",
        "1000",
        "--broker-core-gid",
        "1000",
        "--broker-socket-mode",
        "0o600",
    ])
    .expect("0o600 accepted");
    assert_eq!(ok_mode.broker_socket_mode, Some(0o600));
}

#[test]
fn priv_broker_cli_is_explicit_about_roles_and_peer_credentials() {
    let flags = |items: &[&str]| -> Result<Args, String> {
        Args::parse(items.iter().map(|s| s.to_string())).map_err(|e| e.to_string())
    };

    let broker = flags(&[
        "--priv-broker",
        "--priv-socket",
        "/run/warden/priv.sock",
        "--priv-core-uid",
        "1000",
        "--priv-core-gid",
        "1000",
        "--priv-socket-mode",
        "0660",
        "--priv-socket-gid",
        "1001",
    ])
    .expect("valid priv broker command");
    assert!(broker.priv_broker);
    assert_eq!(
        broker.priv_socket.as_deref(),
        Some(std::path::Path::new("/run/warden/priv.sock"))
    );
    assert_eq!(broker.priv_core_uid, Some(1000));
    assert_eq!(broker.priv_core_gid, Some(1000));
    assert_eq!(broker.priv_socket_mode, Some(0o660));
    assert_eq!(broker.priv_socket_gid, Some(1001));

    let core = flags(&[
        "--priv-socket",
        "/run/warden/priv.sock",
        "--priv-uid",
        "0",
        "--priv-gid",
        "0",
    ])
    .expect("valid core priv-broker attach command");
    assert!(!core.priv_broker);
    assert_eq!(core.priv_uid, Some(0));
    assert_eq!(core.priv_gid, Some(0));

    // The two opt-in brokers are independent: the core may attach through both,
    // each with its own peer expectations.
    let both = flags(&[
        "--broker-socket",
        "/run/warden/bpf.sock",
        "--priv-socket",
        "/run/warden/priv.sock",
    ])
    .expect("core can configure both brokers");
    assert_eq!(
        both.broker_socket.as_deref().map(|p| p.to_owned()),
        Some("/run/warden/bpf.sock".into())
    );
    assert_eq!(
        both.priv_socket.as_deref().map(|p| p.to_owned()),
        Some("/run/warden/priv.sock".into())
    );

    for (args, needle) in [
        (vec!["--priv-broker"], "--priv-broker needs --priv-socket"),
        (
            vec!["--priv-broker", "--priv-socket", "/run/p.sock"],
            "--priv-broker needs --priv-core-uid",
        ),
        (
            vec![
                "--priv-broker",
                "--priv-socket",
                "/run/p.sock",
                "--priv-core-uid",
                "1000",
            ],
            "--priv-broker needs --priv-core-uid",
        ),
        (
            vec![
                "--priv-broker",
                "--priv-socket",
                "/run/p.sock",
                "--priv-core-uid",
                "1000",
                "--priv-core-gid",
                "1000",
                "--priv-uid",
                "0",
            ],
            "--priv-uid/--priv-gid are core-side",
        ),
        (
            vec![
                "--priv-broker",
                "--priv-socket",
                "/run/p.sock",
                "--priv-core-uid",
                "1000",
                "--priv-core-gid",
                "1000",
                "--config",
                "/etc/warden.toml",
            ],
            "--priv-broker reads no config file",
        ),
        (
            vec![
                "--priv-broker",
                "--priv-socket",
                "/run/p.sock",
                "--priv-core-uid",
                "1000",
                "--priv-core-gid",
                "1000",
                "--check",
            ],
            "--priv-broker is a standalone daemon mode",
        ),
        (
            vec!["--priv-broker", "--broker"],
            "--priv-broker cannot be combined with --broker",
        ),
        (
            vec![
                "--priv-broker",
                "--priv-socket",
                "/run/p.sock",
                "--priv-core-uid",
                "1000",
                "--priv-core-gid",
                "1000",
                "--broker-socket",
                "/run/b.sock",
            ],
            "--priv-broker is a standalone daemon mode",
        ),
        (
            vec![
                "--broker",
                "--broker-socket",
                "/run/b.sock",
                "--broker-core-uid",
                "1000",
                "--broker-core-gid",
                "1000",
                "--priv-socket",
                "/run/p.sock",
            ],
            "--broker is a standalone attach-broker daemon",
        ),
        (
            vec!["--priv-socket-mode", "0600"],
            "only apply with --priv-broker",
        ),
        (
            vec!["--priv-core-uid", "1000"],
            "only apply with --priv-broker",
        ),
        (vec!["--priv-uid", "0"], "require --priv-socket"),
        (
            vec!["--priv-socket", "/run/p.sock", "--check"],
            "--priv-socket routes the daemon's responder",
        ),
    ] {
        let err = flags(&args)
            .err()
            .expect("invalid priv-broker CLI must be refused");
        assert!(err.contains(needle), "args={args:?}: {err}");
    }

    for bad_mode in ["0666", "0644", "abc", "0o777"] {
        let err = flags(&[
            "--priv-broker",
            "--priv-socket",
            "/run/p.sock",
            "--priv-core-uid",
            "1000",
            "--priv-core-gid",
            "1000",
            "--priv-socket-mode",
            bad_mode,
        ])
        .err()
        .expect("bad priv socket mode must be refused");
        assert!(
            err.contains("--priv-socket-mode must be 0600 or 0660") || err.contains("octal"),
            "mode={bad_mode}: {err}"
        );
    }
    let ok_mode = flags(&[
        "--priv-broker",
        "--priv-socket",
        "/run/p.sock",
        "--priv-core-uid",
        "1000",
        "--priv-core-gid",
        "1000",
        "--priv-socket-mode",
        "0o600",
    ])
    .expect("0o600 accepted");
    assert_eq!(ok_mode.priv_socket_mode, Some(0o600));
}

/// M-05 regression: the detached-worker slot table enforces its cap and
/// returns a slot exactly once when the RAII guard drops.
#[test]
fn bounded_remote_op_slots_are_capped_and_released() {
    let mut held = Vec::new();
    for _ in 0..MAX_REMOTE_OPS_IN_FLIGHT {
        held.push(try_acquire_remote_op_slot().expect("slot below cap"));
    }
    assert!(
        try_acquire_remote_op_slot().is_none(),
        "M-05: a request above the in-flight cap must be rejected"
    );
    drop(held.pop().expect("one held slot"));
    let replacement = try_acquire_remote_op_slot().expect("slot released on drop");
    drop(replacement);
    drop(held);
    assert_eq!(
        REMOTE_OPS_IN_FLIGHT.load(Ordering::Acquire),
        0,
        "M-05: all slots must be returned"
    );
}

#[test]
fn wave4_compute_effective_arms_preserves_containment_and_emergency_disarm() {
    // Active containment preserves all three arms when emergency disarm is NOT active.
    let contained = compute_effective_arms(false, false, false, true, false);
    assert!(contained.enforce_arm);
    assert!(contained.egress_arm);
    assert!(contained.egress_pkt_arm);

    // R19-T2-01: Emergency disarm MUST unconditionally clear all three arms even
    // while containment is active so an operator kill-switch cannot be deadlocked.
    let contained_with_disarm = compute_effective_arms(false, false, false, true, true);
    assert!(!contained_with_disarm.enforce_arm);
    assert!(!contained_with_disarm.egress_arm);
    assert!(!contained_with_disarm.egress_pkt_arm);

    // Without containment, emergency disarm clears all three arms.
    let disarmed = compute_effective_arms(true, true, true, false, true);
    assert!(!disarmed.enforce_arm);
    assert!(!disarmed.egress_arm);
    assert!(!disarmed.egress_pkt_arm);

    // Normal operation reflects configured arms directly.
    let normal = compute_effective_arms(true, false, true, false, false);
    assert!(normal.enforce_arm);
    assert!(!normal.egress_arm);
    assert!(normal.egress_pkt_arm);
}

#[test]
fn allocator_return_policy_is_configured_for_long_running_daemon() {
    let daemon_src = include_str!("daemon.rs");
    assert!(
        daemon_src.contains("libc::mallopt(libc::M_MMAP_THRESHOLD, THRESHOLD_BYTES)"),
        "daemon must pin glibc's mmap threshold so freed large tables leave the heap"
    );
    assert!(
        daemon_src.contains("libc::mallopt(libc::M_TRIM_THRESHOLD, THRESHOLD_BYTES)"),
        "daemon must pin glibc's trim threshold so free heap pages are released promptly"
    );
    assert!(
        daemon_src.contains("if last_allocator_trim.elapsed() >= ALLOCATOR_TRIM_INTERVAL"),
        "daemon event loop must periodically call malloc_trim for arena remnants"
    );
    assert!(super::tune_glibc_allocator());
    super::trim_allocator();
}

#[test]
fn wave4_control_plane_invariants_expected_tgid_and_broker_loss() {
    let daemon_src = include_str!("daemon.rs");
    assert!(
        daemon_src.contains("(loader::CFG_AGENT_TGID, loaded.expected_agent_tgid())"),
        "R14-H-01: 10s verifier must use loaded.expected_agent_tgid(), not std::process::id()"
    );
    assert!(
        daemon_src.contains("h.set_broker_healthy(false)"),
        "R10-H-01: broker loss must immediately mark heartbeat broker_healthy=false"
    );
    assert!(
        daemon_src.contains("shutdown.store(true, Ordering::Release);"),
        "R10-H-01: broker loss must initiate fail-closed exit for systemd restart"
    );
    let attach_src = include_str!("loader/attach.rs");
    assert!(
        attach_src.contains("let expected_agent_tgid ="),
        "R14-H-01: attach.rs must capture expected_agent_tgid once at load time"
    );
    let control_src = include_str!("loader/control.rs");
    assert!(
        !control_src.contains("let _ = self.egress_runtime.lpm_policy_mut().sync_with_stats("),
        "R12-M-05: apply_egress_reload must propagate sync_with_stats errors"
    );
    let containment_src = include_str!("containment.rs");
    assert!(
        !containment_src.contains("                self.lift_loaded(loaded, false);\n"),
        "R12-M-07: engage_loaded must check and surface lift_loaded rollback failures"
    );
}

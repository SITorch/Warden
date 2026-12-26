#![cfg(test)]
use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "warden-config-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create the test's own temp dir");
    p
}

#[test]
fn enforce_defaults_to_shadow_with_no_guarded_files() {
    // The safe default and an empty [enforce] section must both be shadow (arm
    // = false) with nothing guarded — the enforcing layer denies NOTHING until
    // an operator both names files and deliberately arms. This is the whole
    // shadow-first safety contract; a regression here could lock a box out.
    let d = Config::safe_default();
    assert!(!d.enforce.arm);
    assert!(d.enforce.guarded_files.is_empty());

    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(!cfg.enforce.arm);
    assert!(cfg.enforce.guarded_files.is_empty());
}

#[test]
fn omitting_the_protect_table_still_protects_self() {
    // The `[protect]` table carries `protect_self = true` in the sample, and
    // the field itself defaults to true. A config that omits the whole table
    // must land in the same place: `Config.protect` is `#[serde(default)]`,
    // so what it gets is `Protect::default()`, and a derived `Default` would
    // have answered `false` here — quietly dropping self-protection for
    // exactly the operator who wrote the least config.
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(
        cfg.protect.protect_self,
        "a config with no [protect] table must still protect Warden's own pid"
    );

    // And the same for an explicitly empty table.
    let cfg: Config = toml::from_str("[protect]\n").unwrap();
    assert!(cfg.protect.protect_self);
    assert!(cfg.protect.targets.is_empty());
}

#[test]
fn a_protect_target_parses_and_is_optional_field_by_field() {
    let cfg: Config = toml::from_str(
        "[protect]\ncomms = [\"granian\"]\n\n\
             [[protect.targets]]\ncomm = \"granian\"\nexe = \"/usr/bin/granian\"\nuid = 999\n\
             cgroup = \"/system.slice/granian.service\"\n\n\
             [[protect.targets]]\ncomm = \"celery\"\n",
    )
    .unwrap();
    assert_eq!(cfg.protect.targets.len(), 2);
    let t = &cfg.protect.targets[0];
    assert_eq!(t.comm.as_deref(), Some("granian"));
    assert_eq!(t.exe.as_deref(), Some("/usr/bin/granian"));
    assert_eq!(t.uid, Some(999));
    assert!(t.names_identity());
    // The second names only comm: a name-only selector, reported as weak.
    assert!(!cfg.protect.targets[1].names_identity());
    assert_eq!(cfg.protect.selector_notices().len(), 2);
}

#[test]
fn protect_selector_notices_are_typed_not_message_sniffed() {
    let cfg: Config = toml::from_str(
        "[protect]\ncomms = [\"granian\"]\ncgroup_contains = [\"ignored.service\", \"\"]\n\n\
             [[protect.targets]]\ncomm = \"celery\"\n",
    )
    .unwrap();

    let notices = cfg.protect.selector_notices();
    let classes: Vec<_> = notices.into_iter().map(|(class, _)| class).collect();
    assert_eq!(
        classes,
        vec![
            ProtectSelectorClass::TripwireOnly,
            ProtectSelectorClass::LooseImmunity,
            ProtectSelectorClass::Ignored,
            ProtectSelectorClass::TripwireOnly,
        ],
        "a cgroup needle containing the word 'ignored' must still be classed as immunizing"
    );
}

#[test]
fn a_guarded_file_parses_and_its_deny_mask_defaults_to_read_write() {
    // An [[enforce.guarded_files]] entry with no `deny` denies read+write (the
    // secret-file default) and does not allow root; the mask is exactly the two
    // intent bits.
    let toml = r#"
mode = "observe"
[enforce]
arm = false
[[enforce.guarded_files]]
path = "/etc/warden/wallet.key"
authorized_uid = 991
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    assert_eq!(cfg.enforce.guarded_files.len(), 1);
    let g = &cfg.enforce.guarded_files[0];
    assert_eq!(g.path, "/etc/warden/wallet.key");
    assert_eq!(g.authorized_uid, 991);
    assert_eq!(g.deny_mask(), WARDEN_INTENT_READ | WARDEN_INTENT_WRITE);
    assert_eq!(g.flags(), 0); // allow_root off → no ALLOW_ROOT bit
}

#[test]
fn credential_detection_and_sensitive_files_default_to_safe_report_only_values() {
    // A config that omits both new tables must still get the audit stream on
    // (it cannot kill or deny) and NO sensitive paths (observation has a cost
    // and a default must not invent secrets worth watching).
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(cfg.credential_detection.enabled);
    assert!(cfg.credential_detection.state_emit);
    assert!(cfg.credential_detection.attempt_emit);
    assert!(cfg.credential_detection.app_only);
    assert!(cfg.credential_detection.executable_context);
    assert!(cfg.credential_detection.report_expected_plumbing);
    assert!(!cfg.credential_detection.sensitive_capabilities.is_empty());
    assert!(cfg.sensitive_files.files.is_empty());
    cfg.validate().unwrap();
}

#[test]
fn unknown_capability_names_are_refused_only_when_the_audit_is_enabled() {
    let make = |enabled: bool| {
        format!(
            "mode = \"observe\"\n[credential_detection]\nenabled = {enabled}\n\
                 sensitive_capabilities = [\"CAP_SYS_ADMIN\", \"CAP_NOT_A_CAP\"]\n"
        )
    };
    let err = toml::from_str::<Config>(&make(true))
        .unwrap()
        .validate()
        .unwrap_err()
        .to_string();
    assert!(err.contains("sensitive_capabilities[1]"), "{err}");
    assert!(err.contains("CAP_NOT_A_CAP"), "{err}");

    // When the whole stream is off, a stale name cannot lower any risk score,
    // so the document is accepted rather than blocking an otherwise valid policy.
    toml::from_str::<Config>(&make(false))
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn sensitive_files_require_an_absolute_path_and_a_real_intent() {
    for body in [
            "[sensitive_files]\nfiles = []\n",
            "[[sensitive_files.files]]\npath = \"/etc/shadow\"\nintents = [\"read\", \"w\", \"execute\"]\nlabel = \"password database\"\n",
        ] {
            toml::from_str::<Config>(&format!("mode = \"observe\"\n{body}"))
                .unwrap()
                .validate()
                .unwrap();
        }
    let good: Config = toml::from_str(
            "mode = \"observe\"\n[[sensitive_files.files]]\npath = \"/etc/shadow\"\nintents = [\"read\", \"w\"]\n",
        )
        .unwrap();
    assert_eq!(
        good.sensitive_files.files[0].intent_mask(),
        WARDEN_INTENT_READ | WARDEN_INTENT_WRITE
    );

    for (body, fragment) in [
        (
            "[[sensitive_files.files]]\npath = \"relative\"\nintents = [\"read\"]\n",
            "files[0].path",
        ),
        (
            "[[sensitive_files.files]]\npath = \"/\"\nintents = [\"read\"]\n",
            "files[0].path",
        ),
        (
            "[[sensitive_files.files]]\npath = \"/etc/shadow\"\nintents = []\n",
            "files[0].intents is empty",
        ),
        (
            "[[sensitive_files.files]]\npath = \"/etc/shadow\"\nintents = [\"delete\"]\n",
            "files[0].intents[0]",
        ),
    ] {
        let err = toml::from_str::<Config>(&format!("mode = \"observe\"\n{body}"))
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains(fragment), "{err}");
    }
}

#[test]
fn a_guarded_file_whose_uid_contradicts_allow_root_is_refused() {
    // authorized_uid is the permitted uid. 0 therefore permits root, while
    // allow_root = false promises root is denied. The kernel would enforce
    // the former and every human reading the config would believe the
    // latter, so the config must not load at all.
    let toml = r#"
mode = "enforce"
[enforce]
arm = true
[[enforce.guarded_files]]
path = "/etc/warden/warden.toml"
authorized_uid = 0
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("/etc/warden/warden.toml"),
        "error names the entry: {err}"
    );
    assert!(
        err.contains("allow_root"),
        "error says how to resolve it: {err}"
    );
}

#[test]
fn a_guarded_file_saying_root_is_its_authorised_uid_is_accepted() {
    // The same uid 0, this time stating what it means. Redundant with
    // allow_root alone, but honest — and the only spelling of "root may
    // touch this" the loader accepts.
    let toml = r#"
[[enforce.guarded_files]]
path = "/var/log/warden/audit.log"
authorized_uid = 0
allow_root = true
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    cfg.validate().expect("all 3 fields present should pass");
}

#[test]
fn a_guarded_file_with_a_non_absolute_authorized_exe_is_refused() {
    // authorized_exe is stat()ed to a (dev, ino) key and compared against
    // task->mm->exe_file. '/' or a relative path can never name a binary, and
    // an empty string would fail closed silently at runtime; reject at --check.
    for bad in ["", "/", "usr/local/bin/vault", " vault"] {
        let toml = format!(
            "[[enforce.guarded_files]]\npath = \"/etc/warden/wallet.key\"\n\
                 authorized_uid = 1000\nauthorized_exe = {bad:?}\n"
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let err = cfg
            .validate()
            .expect_err("a non-absolute authorized_exe must be refused")
            .to_string();
        assert!(
            err.contains("authorized_exe") && err.contains("absolute"),
            "error explains the requirement for {bad:?}: {err}"
        );
    }
}

#[test]
fn a_guarded_file_with_an_absolute_authorized_exe_is_accepted() {
    let toml = r#"
[[enforce.guarded_files]]
path = "/etc/warden/wallet.key"
authorized_uid = 1000
authorized_exe = "/usr/local/bin/vault"
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    assert!(cfg.validate().is_ok());
}

#[test]
fn a_burst_rule_with_no_window_is_refused() {
    // window 0 evicts every earlier op, so the threshold can never be
    // reached; refusing at load beats running with a rule that looks armed.
    let cfg: Config = toml::from_str(
        r#"
[file_rules]
burst_threshold = 5
burst_window_secs = 0
"#,
    )
    .unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("burst_window_secs"), "{err}");
    assert!(err.contains("burst_threshold"), "{err}");
}

#[test]
fn a_disabled_burst_rule_may_keep_a_zero_window() {
    let cfg: Config = toml::from_str(
        r#"
[file_rules]
burst_threshold = 0
burst_window_secs = 0
"#,
    )
    .unwrap();
    assert!(cfg.validate().is_ok());
}

#[test]
fn an_empty_or_blank_protect_target_is_refused() {
    for toml_src in [
        "[[protect.targets]]\n",
        "[[protect.targets]]\nexe = \"   \"\n",
    ] {
        let cfg: Config = toml::from_str(toml_src).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("protect.targets[0]"), "{toml_src}: {err}");
        assert!(err.contains("protects nobody"), "{toml_src}: {err}");
    }
}

#[test]
fn a_staging_prefix_that_cannot_match_anything_is_refused() {
    // W2K-15 compares `untrusted_exe_prefixes` against absolute executable
    // paths. A relative or blank entry matches nothing — dead policy that
    // reads as an armed rule — and "/" flags every exec on the host, so all
    // three spellings are refused at load rather than discovered in a log.
    for prefix in ["\"tmp\"", "\"\"", "\"/\"", "\"  /dev/shm  \""] {
        let cfg: Config = toml::from_str(&format!(
            "[exec_rules]\nshell_comms = [\"bash\"]\nuntrusted_exe_prefixes = [{prefix}]\n"
        ))
        .unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("untrusted_exe_prefixes[0]"), "{prefix}: {err}");
        assert!(err.contains("directory prefix"), "{prefix}: {err}");
    }
    // A deeper-than-root absolute path is accepted, as is an empty list,
    // which is the documented way to turn the rule off.
    for body in [
        "untrusted_exe_prefixes = []",
        "untrusted_exe_prefixes = [\"/tmp\", \"/var/tmp\"]",
    ] {
        let cfg: Config =
            toml::from_str(&format!("[exec_rules]\nshell_comms = [\"bash\"]\n{body}\n")).unwrap();
        assert!(cfg.validate().is_ok(), "{body}");
    }
}

#[test]
fn the_staging_prefixes_default_and_the_allowlist_are_optional() {
    // An operator's file written before W2K-15 must keep parsing with the
    // rule armed on the shipped defaults, `[app] exe_allowlist` must stay
    // optional now that a rule reads it, and a `[exec_rules]` block written
    // only to set the new prefix list must not demand the old keys.
    let cfg: Config = toml::from_str("[app]\ncgroup_contains = [\"x\"]\n").unwrap();
    assert_eq!(
        cfg.exec_rules.untrusted_exe_prefixes,
        vec![
            "/tmp".to_string(),
            "/var/tmp".to_string(),
            "/dev/shm".to_string(),
            "/run/user".to_string()
        ]
    );
    assert_eq!(
        cfg.exec_rules.shell_comms,
        vec!["sh", "bash", "dash", "zsh", "nc", "ncat", "socat", "perl", "ruby"]
    );
    assert!(cfg.app.exe_allowlist.is_empty());
    assert!(cfg.validate().is_ok());

    let cfg: Config =
        toml::from_str("[exec_rules]\nuntrusted_exe_prefixes = [\"/srv/stage\"]\n").unwrap();
    assert_eq!(
        cfg.exec_rules.untrusted_exe_prefixes,
        ["/srv/stage".to_string()]
    );
    assert_eq!(
        cfg.exec_rules.shell_comms.len(),
        9,
        "still the shipped list"
    );
    assert!(cfg.validate().is_ok());
}

#[test]
fn the_loader_exe_allowlist_is_optional_and_its_entries_must_be_paths() {
    // W2K-18. Two halves, and the second is the one that matters operationally.
    //
    // (a) Back-compat: a file written before the rule existed must still parse,
    // with the list EMPTY. Empty is not "allow nothing by name" — it is "nothing
    // on this host is authorized by identity", which `--check` prints every run.
    let cfg: Config = toml::from_str("[app]\ncgroup_contains = [\"x\"]\n").unwrap();
    assert!(
        cfg.bpf_rules.allow_loader_exes.is_empty(),
        "a pre-W2K-18 file must not gain an armed exe allowlist"
    );
    assert_eq!(cfg.bpf_rules.allow_loaders, vec!["warden".to_string()]);
    assert!(cfg.validate().is_ok());

    // (b) A dead entry here does not merely fail to match: it reads as a pinned
    // loader while authorizing nothing, which is the silent-failure shape W-R4
    // exists to prevent. Relative (can never equal a /proc/<pid>/exe target),
    // blank, "/" (would be a path root, not a file), and whitespace-padded all
    // get refused at load rather than discovered in a log.
    for exe in ["\"\"", "\"bpftool\"", "\"/\"", "\"  /usr/sbin/bpftool  \""] {
        let cfg: Config =
            toml::from_str(&format!("[bpf_rules]\nallow_loader_exes = [{exe}]\n")).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("allow_loader_exes[0]"), "{exe}: {err}");
        assert!(err.contains("absolute"), "{exe}: {err}");
    }
    for body in [
        "allow_loader_exes = []",
        "allow_loader_exes = [\"/usr/local/sbin/warden\", \"/usr/sbin/bpftool\"]",
    ] {
        let cfg: Config = toml::from_str(&format!("[bpf_rules]\n{body}\n")).unwrap();
        assert!(cfg.validate().is_ok(), "{body}");
    }
    // The index is named, so a long list points at the bad line.
    let cfg: Config =
        toml::from_str("[bpf_rules]\nallow_loader_exes = [\"/usr/sbin/ok\", \"relative/nope\"]\n")
            .unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("allow_loader_exes[1]"), "{err}");
}

#[test]
fn the_privilege_exe_allowlist_is_optional_and_its_entries_must_be_paths() {
    // W2K-30a, the same two halves as the loader list above.
    //
    // (a) Back-compat: a file written before this field existed still parses,
    // with the list EMPTY. Empty is not "nothing is plumbing" — the comm list
    // still answers, now only where the readable executable agrees with the
    // name — it is "nothing here is authorised by path", which `--check` names.
    let cfg: Config = toml::from_str("[app]\ncgroup_contains = [\"x\"]\n").unwrap();
    assert!(
        cfg.cred_rules
            .expected_privilege_exes
            .contains(&"/usr/bin/sudo".to_string()),
        "W8-HI-07: default expected_privilege_exes must pin canonical system binaries"
    );
    assert!(cfg
        .cred_rules
        .expected_privilege_comms
        .contains(&"sudo".to_string()));
    assert!(cfg.validate().is_ok());

    // (b) A dead entry is worse than a non-match here: it reads as pinned
    // identity while authorizing nothing. Relative, blank, "/", and a padded path
    // are refused at load, indexed so a long list points at the bad line.
    for exe in ["\"\"", "\"sudo\"", "\"/\"", "\"  /usr/bin/sudo  \""] {
        let cfg: Config = toml::from_str(&format!(
            "[cred_rules]\nexpected_privilege_exes = [{exe}]\n"
        ))
        .unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("expected_privilege_exes[0]"), "{exe}: {err}");
        assert!(err.contains("absolute"), "{exe}: {err}");
    }
    for body in [
        "expected_privilege_exes = []",
        "expected_privilege_exes = [\"/usr/bin/sudo\", \"/usr/sbin/sshd\"]",
    ] {
        let cfg: Config = toml::from_str(&format!("[cred_rules]\n{body}\n")).unwrap();
        assert!(cfg.validate().is_ok(), "{body}");
    }
    let cfg: Config =
        toml::from_str("[cred_rules]\nexpected_privilege_exes = [\"/usr/bin/sudo\", \"su\"]\n")
            .unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("expected_privilege_exes[1]"), "{err}");
}

#[test]
fn every_uplink_shape_is_classified_as_the_address_it_really_is() {
    // W2K-19. The whole enforceable claim rests on this table, so every range
    // that changes an answer is a row: the CGNAT boundaries (100.64.0.0 and
    // 100.127.255.255 are overlay-network addresses, 100.128.0.0 is not), the
    // IPv4-mapped IPv6 form that would otherwise smuggle a public v4 past the
    // rule, and the shapes a URL carries around the host — port, userinfo,
    // brackets. `Name` is the conservative bucket: an unclassifiable host is
    // reported, never refused on a guess.
    let cases: &[(&str, UplinkTarget)] = &[
        ("http://127.0.0.1:9099/api/", UplinkTarget::Loopback),
        ("http://localhost:9099/api/", UplinkTarget::Name),
        ("http://[::1]:9099/beat", UplinkTarget::Loopback),
        ("http://10.8.0.5:9099/x", UplinkTarget::Private),
        ("http://172.16.0.1/x", UplinkTarget::Private),
        ("http://192.168.100.10:9099/api/", UplinkTarget::Private),
        ("http://100.64.0.0/x", UplinkTarget::Private),
        ("http://100.127.255.255/x", UplinkTarget::Private),
        ("http://100.128.0.0/x", UplinkTarget::Public),
        ("http://169.254.1.1/x", UplinkTarget::Private),
        ("http://[fd00::5]:9099/beat", UplinkTarget::Private),
        ("http://[fe80::1%eth0]/beat", UplinkTarget::Name),
        ("http://[fe80::1]/beat", UplinkTarget::Private),
        ("http://1.1.1.1/x", UplinkTarget::Public),
        ("http://[2606:4700::1]/x", UplinkTarget::Public),
        // A public v4 written in IPv6-dotted form is still a public v4.
        ("http://[::ffff:8.8.8.8]/x", UplinkTarget::Public),
        ("http://[::ffff:192.168.1.9]/x", UplinkTarget::Private),
        // The host is the authority, not the userinfo or the port.
        ("http://user:pass@8.8.4.4:8080/p", UplinkTarget::Public),
        ("http://8.8.4.4", UplinkTarget::Public),
        // Not classifiable — reported as a name, and never refused on a guess.
        ("http://cloud.warden.internal:9099/api/", UplinkTarget::Name),
        ("cloud:9099", UplinkTarget::Name),
        ("http:///no-host", UplinkTarget::Name),
    ];
    for (url, want) in cases {
        assert_eq!(classify_uplink(url), *want, "{url}");
    }
}

#[test]
fn a_cleartext_uplink_to_a_routable_address_is_refused_unless_attested() {
    // W2K-19: the sentence "TLS terminates at the edge, the Warden→edge hop is a
    // trusted path" was only prose. Now a publicly routable IP literal over
    // cleartext HTTP does not load, because that request carries `X-API-Key` and
    // every finding's command line, executable path and pid.
    let public = |url: &str, extra: &str| {
        let cfg: Config = toml::from_str(&format!(
            "[bridge]\nurl = \"{url}\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n{extra}\n"
        ))
        .unwrap();
        cfg.validate().err().map(|e| e.to_string())
    };

    let err = public("http://203.0.113.9:9099/api/v1/", "").expect("must refuse");
    assert!(err.contains("bridge.url"), "{err}");
    assert!(err.contains("PUBLICLY ROUTABLE"), "{err}");
    assert!(err.contains("allow_public_plaintext"), "{err}");

    // The same target, attested, loads — and the loopback/private/hostname
    // shapes that the live deployment and every documented install use are
    // untouched, which is what makes this a guard rather than a breaking change.
    assert!(public(
        "http://203.0.113.9:9099/api/v1/",
        "allow_public_plaintext = true"
    )
    .is_none());
    for url in [
        "http://127.0.0.1:9099/api/v1/ingest/findings",
        "http://192.168.100.10:9099/api/",
        "http://100.64.0.10/api/",
        "http://[::1]:9099/api/",
        "http://cloud.warden.internal:9099/api/",
    ] {
        assert!(public(url, "").is_none(), "{url} must load");
    }

    // Same rule, same reasoning, on the beat: an off-box switch whose beats are
    // readable tells an attacker when the host went quiet.
    let hb = |url: &str, extra: &str| {
        let cfg: Config =
            toml::from_str(&format!("[heartbeat]\nurl = \"{url}\"\n{extra}\n")).unwrap();
        cfg.validate().err().map(|e| e.to_string())
    };
    let err = hb("http://203.0.113.9:9099/beat", "").expect("must refuse");
    assert!(err.contains("heartbeat.url"), "{err}");
    assert!(hb("http://127.0.0.1:9099/beat", "").is_none());
    assert!(hb(
        "http://203.0.113.9:9099/beat",
        "allow_public_plaintext = true"
    )
    .is_none());
}

#[test]
fn a_name_that_resolves_to_a_public_address_is_refused_before_it_sends() {
    // W2K-28: the W2K-19 gate could only classify a URL written as an IP
    // literal, so spelling the same destination as a NAME walked around it. The
    // answer of one bounded startup lookup is now judged by the same rule.
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n",
        )
        .unwrap();
    let err = resolve_uplink_names(&cfg, |_| Ok(vec!["8.8.8.8".parse().unwrap()]))
        .err()
        .map(|e| e.to_string())
        .expect("a public answer must be refused");
    assert!(err.contains("bridge.url"), "{err}");
    assert!(err.contains("PUBLICLY ROUTABLE"), "{err}");
    assert!(err.contains("8.8.8.8"), "{err}");
    assert!(err.contains("allow_public_plaintext"), "{err}");
    assert!(err.contains("NAME was not a way around"), "{err}");

    // The same attestation that lets a literal through lets the name through —
    // and says so in the note, because the flag is a claim about a path Warden
    // cannot see, not a transport.
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\nallow_public_plaintext = true\n",
        )
        .unwrap();
    let notes = resolve_uplink_names(&cfg, |_| Ok(vec!["8.8.8.8".parse().unwrap()]))
        .expect("attested path loads");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("PUBLICLY ROUTABLE"), "{}", notes[0]);
    assert!(notes[0].contains("allow_public_plaintext"), "{}", notes[0]);
}

#[test]
fn a_name_that_answers_inside_a_trusted_range_is_reported_not_refused() {
    // The deployment this gate must NOT break: an internal name whose record
    // points at a private or loopback address. Note the ranges are named in the
    // note — an operator reading `--check` sees the address AND the judgement.
    for (answer, phrase) in [
        ("10.8.0.5", "private range"),
        ("100.64.0.10", "private range"),
        ("192.168.100.10", "private range"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("fd00::5", "private range"),
        // An IPv4-mapped IPv6 answer is judged by the v4 it carries, exactly as
        // a literal of the same shape is.
        ("::ffff:10.8.0.5", "private range"),
    ] {
        let cfg: Config = toml::from_str(
                "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n",
            )
            .unwrap();
        let ip: IpAddr = answer.parse().unwrap();
        let shown = ip.to_string();
        let notes = resolve_uplink_names(&cfg, |_| Ok(vec![ip]))
            .unwrap_or_else(|e| panic!("{answer} must not be refused: {e}"));
        assert_eq!(notes.len(), 1, "{answer}: {notes:?}");
        assert!(notes[0].contains(&shown), "{}", notes[0]);
        assert!(notes[0].contains(phrase), "{}", notes[0]);
        assert!(!notes[0].contains("PUBLICLY"), "{}", notes[0]);
    }
}

#[test]
fn one_public_answer_in_a_multi_record_name_refuses_the_uplink() {
    // `BridgeClient::resolve` takes the FIRST address the resolver returns, and
    // the order is the resolver's to choose. A name with both a private and a
    // public record is therefore a name that can answer publicly, so the gate
    // asks whether ANY answer is routable — not whether the first one was.
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n",
        )
        .unwrap();
    let err = resolve_uplink_names(&cfg, |_| {
        Ok(vec![
            "10.8.0.5".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        ])
    })
    .err()
    .map(|e| e.to_string())
    .expect("a routable record among the answers must refuse");
    assert!(err.contains("203.0.113.9"), "{err}");
    assert!(err.contains("10.8.0.5"), "{err}");

    // IPv6-only public answer: same rule, same refusal.
    let err = resolve_uplink_names(&cfg, |_| Ok(vec!["2606:4700::1".parse().unwrap()]))
        .err()
        .map(|e| e.to_string())
        .expect("a public v6 answer must refuse");
    assert!(err.contains("2606:4700::1"), "{err}");
}

#[test]
fn an_unresolvable_name_warns_and_the_host_still_starts() {
    // The resolver is a network service, and a dead one is not a security
    // decision. Refusing to start because DNS did not answer would turn an
    // outage into a host with no detection agent — and the crash-loop history
    // (P0-1) is why a config gate that depends on the network has to be able to
    // say "unknown" without stopping the process.
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n",
        )
        .unwrap();
    let notes = resolve_uplink_names(&cfg, |_| {
        anyhow::bail!("DNS lookup failed: no route to host")
    })
    .expect("a failed lookup must not refuse the config");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("could not be classified"), "{}", notes[0]);
    assert!(notes[0].contains("no route to host"), "{}", notes[0]);
    assert!(notes[0].contains("still starts"), "{}", notes[0]);

    // An answer of zero addresses is the same case: nothing was classified.
    let notes = resolve_uplink_names(&cfg, |_| Ok(vec![])).expect("no answers must not refuse");
    assert!(
        notes[0].contains("resolved to no addresses"),
        "{}",
        notes[0]
    );
}

#[test]
fn an_ip_literal_uplink_costs_no_dns_lookup_at_all() {
    // The shipped shape — and every install that followed the documented
    // example — must still start with zero resolver calls: no stall, no
    // network dependency, no new startup cost. This is the assertion that keeps
    // the gate from quietly making Warden's startup depend on DNS.
    let looked_up = std::sync::atomic::AtomicUsize::new(0);
    let count = |host: &str| {
        looked_up.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(vec![host.parse::<IpAddr>().unwrap()])
    };
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://127.0.0.1:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n[heartbeat]\nurl = \"http://10.8.0.9:9000/beat\"\n",
        )
        .unwrap();
    assert!(resolve_uplink_names(&cfg, count).unwrap().is_empty());
    assert_eq!(looked_up.load(std::sync::atomic::Ordering::SeqCst), 0);

    // An attested public LITERAL is also already judged by `validate()`, so it
    // does not come back here for a second opinion.
    let cfg: Config = toml::from_str(
            "[bridge]\nurl = \"http://203.0.113.9/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\nallow_public_plaintext = true\n",
        )
        .unwrap();
    assert!(resolve_uplink_names(&cfg, count).unwrap().is_empty());
    assert_eq!(looked_up.load(std::sync::atomic::Ordering::SeqCst), 0);

    // No uplink at all — the safe default an agent runs with when no `--config`
    // was given — resolves nothing either.
    assert!(resolve_uplink_names(&Config::safe_default(), count)
        .unwrap()
        .is_empty());
    assert_eq!(looked_up.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn the_heartbeat_name_gets_the_same_gate_and_both_are_reported_in_order() {
    // Same exposure rule as W2K-19 already applies to the beat: a beat anyone on
    // the path can read tells them when this host went quiet. And with both
    // uplinks named, `--check` must print both lines, bridge first, the order
    // the rest of the transport lines use.
    let hb: Config =
        toml::from_str("[heartbeat]\nurl = \"http://collector.internal:9000/beat\"\n").unwrap();
    let err = resolve_uplink_names(&hb, |_| Ok(vec!["203.0.113.10".parse().unwrap()]))
        .err()
        .map(|e| e.to_string())
        .expect("a public beat collector must be refused");
    assert!(err.contains("heartbeat.url"), "{err}");
    let hb_attested: Config =
            toml::from_str("[heartbeat]\nurl = \"http://collector.internal:9000/beat\"\nallow_public_plaintext = true\n")
                .unwrap();
    assert!(
        resolve_uplink_names(&hb_attested, |_| Ok(vec!["203.0.113.10".parse().unwrap()]))
            .map(|n| n.len() == 1)
            .unwrap_or(false)
    );

    let both: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/api/\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n[heartbeat]\nurl = \"http://collector.internal:9000/beat\"\n",
        )
        .unwrap();
    let notes = resolve_uplink_names(&both, |host| {
        Ok(vec![if host.starts_with("cloud") {
            "10.8.0.5".parse().unwrap()
        } else {
            "100.64.0.10".parse().unwrap()
        }])
    })
    .unwrap();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes[0].contains("bridge uplink host cloud.warden.internal"),
        "{}",
        notes[0]
    );
    assert!(
        notes[1].contains("heartbeat uplink host collector.internal"),
        "{}",
        notes[1]
    );
    assert!(notes[1].contains("100.64.0.10"), "{}", notes[1]);
}

#[test]
fn the_real_resolver_answers_a_literal_without_reaching_the_network() {
    // `lookup_uplink_host` is the function that actually touches the resolver,
    // so the one thing that can be asserted about it without a network is that
    // an IP literal short-circuits it. The shipped config shape depends on this
    // (the test above proves the CALLER skips it; this proves the function
    // would too if asked directly).
    assert_eq!(
        lookup_uplink_host("127.0.0.1").unwrap(),
        vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        lookup_uplink_host("::1").unwrap(),
        vec!["::1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        lookup_uplink_host("203.0.113.9").unwrap(),
        vec!["203.0.113.9".parse::<IpAddr>().unwrap()]
    );
    // The failure and timeout paths of the REAL resolver are not exercised here:
    // a unit test cannot make DNS hang or go away. They are covered by an
    // injected Err in `an_unresolvable_name_warns_and_the_host_still_starts`,
    // and the 2 s deadline itself is measured live (report §80).
}

#[test]
fn the_check_line_names_the_side_of_the_line_for_each_uplink() {
    // `--check` is the only place an operator reads this. A loopback target must
    // not be described like a public one, and a name must not be described like
    // an IP — the honest statement about a name is that Warden cannot classify it.
    let loopback: Config = toml::from_str(
        "[bridge]\nurl = \"http://127.0.0.1:9099/x\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\n",
    )
    .unwrap();
    let line = uplink_constraint_line(&loopback);
    assert!(line.contains("bridge transport"), "{line}");
    assert!(line.contains("loopback"), "{line}");
    assert!(!line.contains("PUBLIC"), "{line}");

    let named: Config = toml::from_str(
            "[bridge]\nurl = \"http://cloud.warden.internal:9099/x\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\nallow_public_plaintext = true\n",
        )
        .unwrap();
    let line = uplink_constraint_line(&named);
    assert!(line.contains("host NAME"), "{line}");
    assert!(line.contains("resolves to"), "{line}");

    let attested: Config = toml::from_str(
            "[bridge]\nurl = \"http://203.0.113.9/x\"\napi_key = \"k\"\nspool_path = \"/tmp/t\"\nallow_public_plaintext = true\n[heartbeat]\nurl = \"http://203.0.113.10/beat\"\nallow_public_plaintext = true\n",
        )
        .unwrap();
    let line = uplink_constraint_line(&attested);
    assert!(line.contains("bridge transport"), "{line}");
    assert!(line.contains("heartbeat transport"), "{line}");
    assert!(line.contains("PUBLIC address"), "{line}");

    let none: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(uplink_constraint_line(&none).contains("no uplink configured"));
}

#[test]
fn an_mtls_heartbeat_is_not_described_as_cleartext() {
    // D6: heartbeat mirrors bridge — a complete mTLS triple means the
    // cleartext-gate commentary does not apply, even when the URL is a NAME.
    let mtls: Config = toml::from_str(
        "[heartbeat]\nurl = \"https://collector.internal/beat\"\n\
             tls_ca_file = \"/tmp/ca.pem\"\ntls_cert_file = \"/tmp/cert.pem\"\n\
             tls_key_file = \"/tmp/key.pem\"\n",
    )
    .unwrap();
    let line = uplink_constraint_line(&mtls);
    assert!(line.contains("heartbeat transport"), "{line}");
    assert!(line.contains("MUTUAL TLS"), "{line}");
    assert!(
        !line.contains("cleartext HTTP"),
        "an mTLS heartbeat must not be described as cleartext: {line}"
    );

    // A partial triple is refused by `validate`, never silently downgraded;
    // the line likewise describes the transport as cleartext.
    let partial: Config = toml::from_str(
        "[heartbeat]\nurl = \"https://collector.internal/beat\"\n\
             tls_ca_file = \"/tmp/ca.pem\"\n",
    )
    .unwrap();
    let line = uplink_constraint_line(&partial);
    assert!(line.contains("cleartext"), "{line}");
    assert!(!line.contains("MUTUAL TLS"), "{line}");
}

#[test]
fn the_runtime_defaults_reproduce_the_shipped_behaviour() {
    // W2K-13 added two knobs, and the whole point is that an operator who never
    // hears about them gets exactly what Warden ships with: the 4 MiB ring
    // baked into `bpf/warden.bpf.c`, and an enrichment cache short enough that
    // no finding is ever judged against attribution more than a tenth of a
    // second old.
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert_eq!(cfg.runtime.ring_size_kib, DEFAULT_RING_KIB);
    assert_eq!(cfg.runtime.ring_bytes(), 4 * 1024 * 1024);
    assert_eq!(cfg.runtime.effective_ring_bytes(4096), 4 * 1024 * 1024);
    assert_eq!(
        cfg.runtime.effective_ring_bytes(65536),
        4 * 1024 * 1024,
        "4096 KiB is 64 pages of 64 KiB, so the shipped size survives rounding on \
             a large-page kernel too"
    );
    assert!(cfg.runtime.ring_size_problem(4096).is_none());
    assert!(cfg.runtime.ring_size_problem(65536).is_none());
    assert_eq!(
        cfg.runtime.enrich_cache_ttl(),
        Some(std::time::Duration::from_millis(DEFAULT_ENRICH_CACHE_MS))
    );
    assert!(cfg.validate().is_ok());
    assert!(Config::safe_default().validate().is_ok());
}

#[test]
fn resource_budget_defaults_match_the_unit_and_drift_is_refused() {
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert_eq!(cfg.resources.memory_max_mb, crate::resources::MEMORY_MAX_MB);
    assert_eq!(
        cfg.resources.cpu_quota_percent,
        crate::resources::CPU_QUOTA_PERCENT
    );
    assert_eq!(cfg.resources.tasks_max, crate::resources::TASKS_MAX);
    assert_eq!(
        cfg.resources.open_files_max,
        crate::resources::OPEN_FILES_MAX
    );
    assert_eq!(cfg.resources.io_weight, crate::resources::IO_WEIGHT);
    assert!(cfg.validate().is_ok());

    let drifted: Config =
        toml::from_str("mode = \"observe\"\n[resources]\nmemory_max_mb = 1024\n").unwrap();
    let err = drifted.validate().unwrap_err().to_string();
    assert!(err.contains("resources.memory_max_mb"), "{err}");
    assert!(err.contains("systemd/warden.service"), "{err}");
}

#[test]
fn phase3_deny_destinations_default_empty_and_parse_without_changing_posture() {
    // A deny rule is inert policy data in this build (no kernel primitive),
    // so it must not become fatal config, must not flip mode, and must not
    // appear as protection. Default = empty: an operator who never hears
    // about the field sees no behaviour change.
    let bare: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(bare.network_rules.deny_destinations.is_empty());
    assert_eq!(bare.mode, Mode::Observe);

    let with_rules: Config = toml::from_str(
        "mode = \"observe\"\n\
             [network_rules]\n\
             deny_destinations = [\"203.0.113.9:4444\", \"198.51.100.7\"]\n",
    )
    .unwrap();
    assert_eq!(
        with_rules.network_rules.deny_destinations,
        vec!["203.0.113.9:4444", "198.51.100.7"]
    );
    assert_eq!(with_rules.mode, Mode::Observe, "a rule cannot flip posture");
    assert!(with_rules.validate().is_ok());
    // The parsed field feeds the honest startup posture, which must never
    // claim enforcement just because a rule was written down.
    let posture = crate::policy::PolicyPosture::new(
        with_rules.mode,
        with_rules.network_rules.deny_destinations.len(),
    );
    assert_eq!(
        posture.enforcement,
        crate::policy::EnforcementState::Observe
    );
    assert!(posture.summary().contains("NOT be blocked"));
}

#[test]
fn a_ring_the_kernel_would_silently_resize_is_refused() {
    // The ring is allocated as a power-of-two number of pages. Accept 200 and
    // the host gets 256 — and every "N events dropped" the counters report is
    // then measured against a capacity the config never named.
    for (kib, page, want) in [
        (200u32, 4096u32, 256),
        (96, 4096, 128),
        (192, 65536, 256),
        (65, 4096, 128),
    ] {
        let rt = Runtime {
            ring_size_kib: kib,
            ..Runtime::default()
        };
        assert_eq!(
            rt.effective_ring_bytes(page),
            want * 1024,
            "{kib} KiB on a {page}-byte page host"
        );
        let problem = rt
            .ring_size_problem(page)
            .unwrap_or_else(|| panic!("{kib} KiB should be refused"));
        assert!(problem.contains("rounds up to"), "{problem}");
        assert!(
            problem.contains(&format!("Say {want} instead")),
            "the message must name the size the operator gets: {problem}"
        );
    }
    // Sizes the kernel honours verbatim, at both page sizes.
    for (kib, page) in [
        (64u32, 4096u32),
        (256, 4096),
        (16384, 4096),
        (64, 65536),
        (128, 65536),
    ] {
        let rt = Runtime {
            ring_size_kib: kib,
            ..Runtime::default()
        };
        assert_eq!(rt.effective_ring_bytes(page), kib * 1024);
        assert!(rt.ring_size_problem(page).is_none(), "{kib} KiB");
    }
    // Out-of-range values are refused by range, not by rounding.
    for kib in [0u32, 32, MAX_RING_KIB + 1024] {
        let rt = Runtime {
            ring_size_kib: kib,
            ..Runtime::default()
        };
        let problem = rt.ring_size_problem(4096).expect("refused");
        assert!(problem.contains("outside the supported range"), "{problem}");
    }
    // …and the same through the real load path, so a file with 200 KiB never
    // reaches a running Warden.
    let cfg: Config = toml::from_str("[runtime]\nring_size_kib = 200\n").unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("runtime.ring_size_kib"), "{err}");
    assert!(err.contains("rounds up to"), "{err}");
}

#[test]
fn the_ring_default_is_the_ring_baked_into_the_shipped_object() {
    // W2K-13 turned the ring into policy, but `bpf/warden.bpf.c` still bakes a
    // size into the object this binary embeds, and the loader overrides it when
    // the map is created. If the two drift, the *default* config quietly changes
    // the capacity every drop counter is a fraction of — which is the W-02
    // failure in a new hat. So: read the shipping bytes, not a comment.
    fn embedded_object() -> &'static [u8] {
        aya::include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.o"))
    }
    let obj = aya_obj::Object::parse(embedded_object()).expect("parse the embedded eBPF object");
    let ring = obj
        .maps
        .get("events")
        .expect("the embedded object has no `events` ring buffer");
    assert_eq!(
        DEFAULT_RING_KIB * 1024,
        ring.max_entries(),
        "`[runtime].ring_size_kib` defaults to {DEFAULT_RING_KIB} KiB but the object \
             baked into the binary says otherwise; a config that says nothing would then \
             resize the ring the drop counters were measured against"
    );
}

#[test]
fn the_enrichment_cache_window_is_bounded_or_disabled() {
    // 0 is a real policy ("read /proc for every event, like before W2K-13"), so
    // it must stay accepted; a window long enough to age a finding is not a
    // performance knob any more, so it is refused.
    for ms in [0u64, 1, DEFAULT_ENRICH_CACHE_MS, MAX_ENRICH_CACHE_MS] {
        let cfg: Config = toml::from_str(&format!("[runtime]\nenrich_cache_ms = {ms}\n")).unwrap();
        assert!(cfg.validate().is_ok(), "{ms} ms");
    }
    let cfg: Config = toml::from_str("[runtime]\nenrich_cache_ms = 5001\n").unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("enrich_cache_ms"), "{err}");
    assert!(err.contains("ceiling"), "{err}");
    assert_eq!(
        Runtime {
            enrich_cache_ms: 0,
            ..Runtime::default()
        }
        .enrich_cache_ttl(),
        None
    );
}

#[test]
fn bridge_values_that_can_only_fail_are_refused() {
    // Each of these looks configured but guarantees no delivery: a zero
    // queue, a zero spool cap (drop everything on outage), and a zero
    // timeout (expire before connect).
    for (field, body) in [
        ("queue_max", "queue_max = 0"),
        ("spool_max_bytes", "spool_max_bytes = 0"),
        ("timeout_ms", "timeout_ms = 0"),
    ] {
        let toml_src =
            format!("[bridge]\nurl = \"http://127.0.0.1:9/x\"\napi_key = \"k\"\n{body}\n");
        let cfg: Config = toml::from_str(&toml_src).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains(field), "{field}: {err}");
    }
}

#[test]
fn an_enabled_snapshot_that_starves_or_says_nothing_is_refused() {
    // Each of these is a pull path that costs the loop without paying the
    // operator anything: a cadence that never sleeps (it walks /proc inside
    // the loop that drains the ring), a report bound of zero (the tables are
    // read and nothing is ever named), and attribution with no pid budget
    // (every socket comes back with an unknown owner, which is the exact
    // thing attribution exists to avoid).
    for (want, body) in [
        ("interval_secs", "interval_secs = 1"),
        ("report_max_sockets", "report_max_sockets = 0"),
        (
            "attribute_max_pids",
            "attribute = true\nattribute_max_pids = 0",
        ),
    ] {
        let cfg: Config =
            toml::from_str(&format!("[network_snapshot]\nenabled = true\n{body}\n")).unwrap();
        assert!(cfg.network_snapshot.enabled);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
    }

    // The same values are legal once the pull path is off: the floor is about
    // the walk, and a disabled section performs none.
    let cfg: Config = toml::from_str(
        "[network_snapshot]\nenabled = false\ninterval_secs = 1\nreport_max_sockets = 0\n",
    )
    .unwrap();
    assert!(cfg.validate().is_ok(), "off must not be refused");
}

/// The section is additive: absent means off, and a host that has not opted
/// in pays no /proc walk. This is the shipped default, so it is pinned here
/// rather than left to the `Default` impl alone.
#[test]
fn the_pull_path_is_off_until_an_operator_turns_it_on() {
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(
        !cfg.network_snapshot.enabled,
        "the socket snapshot must not activate itself"
    );
    assert_eq!(cfg.network_snapshot.interval_secs, 300);
    assert_eq!(cfg.network_snapshot.report_max_sockets, 32);
    assert_eq!(cfg.network_snapshot.attribute_max_pids, 4096);
    // Attribution is on *within* the section: when an operator enables the
    // pull path, an unattributed socket table is `netstat`, not Warden.
    assert!(cfg.network_snapshot.attribute);

    let cfg: Config =
        toml::from_str("[network_snapshot]\nenabled = true\ninterval_secs = 900\n").unwrap();
    assert!(cfg.network_snapshot.enabled);
    assert_eq!(cfg.network_snapshot.interval_secs, 900);
    assert!(cfg.validate().is_ok());
}

#[test]
fn deny_mask_honours_explicit_intents_and_allow_root() {
    // An append-only audit log: deny only write, but allow the root-owned
    // writer. The mask is write-only and the ALLOW_ROOT flag is set. Case and
    // whitespace are normalised; an unknown intent word is ignored (never
    // widens the deny set — fail toward not locking the box out).
    let toml = r#"
mode = "enforce"
[enforce]
arm = true
[[enforce.guarded_files]]
path = "/var/log/warden/audit.log"
authorized_uid = 0
deny = [" Write ", "bogus"]
allow_root = true
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    assert!(cfg.enforce.arm);
    let g = &cfg.enforce.guarded_files[0];
    assert_eq!(g.deny_mask(), WARDEN_INTENT_WRITE); // "bogus" dropped
    assert_eq!(g.flags(), WARDEN_GUARD_ALLOW_ROOT);
}

#[test]
fn deny_mask_can_express_all_three_intents() {
    let toml = r#"
[[enforce.guarded_files]]
path = "/opt/app/signer"
authorized_uid = 991
deny = ["read", "write", "exec"]
"#;
    let cfg: Config = toml::from_str(toml).unwrap();
    let g = &cfg.enforce.guarded_files[0];
    assert_eq!(
        g.deny_mask(),
        WARDEN_INTENT_READ | WARDEN_INTENT_WRITE | WARDEN_INTENT_EXEC
    );
}

// ---- W2K-17: property tests over arbitrary config input ------------------

const CFG_SEED: u64 = 0x5EED_C0F1;
const CFG_ITERS: u32 = 2048;

/// The three intent bits plus nothing — the only mask the kernel understands.
const ALL_INTENTS: u32 = WARDEN_INTENT_READ | WARDEN_INTENT_WRITE | WARDEN_INTENT_EXEC;

#[test]
fn the_config_parser_surves_arbitrary_documents_and_only_refuses() {
    // Warden reads its policy from a file an operator edited under pressure,
    // and the loader runs as root before anything is sanitised. Two
    // properties hold the line: (1) no input panics — a panic here is a
    // supervisor restart loop on a host that is already under attack, and
    // (2) the only failure mode is a refusal, never a partial config. The
    // corpus mixes raw noise (`text`) with structure-shaped documents
    // (`tomlish`) so both the reject path and the accept path get driven.
    for i in 0..CFG_ITERS {
        let mut a = crate::arb::Arb::new(CFG_SEED + i as u64);
        let src = if i % 2 == 0 {
            a.text_below(400)
        } else {
            a.tomlish()
        };
        match toml::from_str::<Config>(&src) {
            Ok(cfg) => {
                // An accepted document must be usable: validate may refuse,
                // but it may not panic and it may not refuse silently.
                if let Err(e) = cfg.validate() {
                    let msg = e.to_string();
                    assert!(
                        !msg.trim().is_empty(),
                        "iteration {i}: validation refused with no reason\n---\n{src}\n---"
                    );
                }
            }
            Err(e) => {
                // A parse error is a message, not a crash; it is what the
                // operator sees before the restart loop, so it has to say
                // something.
                assert!(
                    !e.to_string().is_empty(),
                    "iteration {i}: parse failure with no message"
                );
            }
        }
    }
}

#[test]
fn a_loaded_config_always_passes_validation_and_keeps_the_shadow_default() {
    // The load path is the contract: `Config::load` validates, SIGHUP keeps
    // the previous config when it refuses, and everything downstream assumes
    // a validated `Config`. So anything that comes out of `load` must
    // validate — if the call ever drops, this is what notices — and a
    // document that never names the two kill-switches must still land
    // observe-only and un-armed, so garbage can never turn prevention on by
    // accident.
    let dir = temp_dir("config-arbitrary");
    let path = dir.join("warden.toml");
    for i in 0..CFG_ITERS {
        let mut a = crate::arb::Arb::new(CFG_SEED + 7919 * i as u64);
        let src = a.tomlish();
        let names = |key: &str| {
            src.lines()
                .any(|l| l.trim_start().starts_with(&format!("{key} =")))
        };
        std::fs::write(&path, &src).expect("write the test's own config");

        match Config::load(&path) {
            Err(_) => continue,
            Ok(cfg) => {
                assert!(
                    cfg.validate().is_ok(),
                    "iteration {i}: load returned a config validation refuses\n---\n{src}\n---"
                );
                if !names("mode") {
                    assert!(
                            matches!(cfg.mode, Mode::Observe),
                            "iteration {i}: a document that never set mode is not observe-only\n---\n{src}\n---"
                        );
                }
                if !names("arm") {
                    assert!(
                        !cfg.enforce.arm,
                        "iteration {i}: a document that never set arm is armed\n---\n{src}\n---"
                    );
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unreadable_deny_list_never_widens_past_the_three_kernel_intents() {
    // `deny_mask` feeds a numeric field straight into the BPF map. Unknown
    // words are ignored on purpose (a typo must not lock the box out of its
    // own files), so the invariant is that the mask is always a subset of
    // the three bits the kernel knows, and that a word never maps to more
    // than its own bit however it is spelled.
    for i in 0..CFG_ITERS {
        let mut a = crate::arb::Arb::new(CFG_SEED + 104729 * i as u64);
        let words: Vec<String> = (0..a.u32_below(8))
            .map(|_| match a.u32_below(3) {
                0 => a.text(12),
                1 => {
                    let known = ["read", "write", "exec", "r", "w", "x", "execute"]
                        [a.u32_below(7) as usize];
                    let mut s = known.to_string();
                    // random case + surrounding whitespace, which the mapper
                    // is documented to normalise
                    s.make_ascii_uppercase();
                    format!("  {s} ")
                }
                _ => a.text(6),
            })
            .collect();
        let g = GuardedFile {
            path: "/x".to_string(),
            authorized_uid: a.u32_below(70000),
            deny: words.clone(),
            allow_root: a.boolean(),
            authorized_exe: None,
        };
        let mask = g.deny_mask();
        assert_eq!(
            mask & !ALL_INTENTS,
            0,
            "iteration {i}: {words:?} produced a mask {mask:#x} outside WARDEN_INTENT_*"
        );
        if g.allow_root {
            assert_eq!(g.flags(), WARDEN_GUARD_ALLOW_ROOT, "iteration {i}");
        } else {
            assert_eq!(g.flags(), 0, "iteration {i}");
        }
        // Every word that was recognised must still be recognised when it is
        // the only entry — a mask never depends on the order or the company
        // of the rest of the list.
        for (n, word) in words.iter().enumerate() {
            let solo = GuardedFile {
                path: "/x".to_string(),
                authorized_uid: 0,
                deny: vec![word.clone()],
                allow_root: false,
                authorized_exe: None,
            };
            let bit = solo.deny_mask();
            assert_eq!(
                bit & !ALL_INTENTS,
                0,
                "iteration {i}: word {n} {word:?} produced {bit:#x}"
            );
            assert!(
                mask & bit == bit,
                "iteration {i}: word {n} {word:?} means {bit:#x} alone but the list {words:?} \
                     lost it ({mask:#x})"
            );
        }
    }
}

// ---- W2K-23: keys Warden never read ----------------------------------------

/// The shipped sample, comment for comment, is what the audit is calibrated
/// against: if a documented key ever stops matching a struct field, that is a
/// real defect and this test says so instead of a host discovering it.
const SAMPLE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/config/warden.toml"));

fn unread_of(text: &str) -> Vec<String> {
    let cfg: Config =
        toml::from_str(text).unwrap_or_else(|e| panic!("the test's own config must parse: {e}"));
    unread_keys(&cfg, text)
}

/// The 2026-11-18 live observe window was dominated by benign bind mounts:
/// systemd-executor building per-unit namespaces, dockerd attaching networks,
/// runc's /proc/bus bind, and the hardened socat forwarder. Their exes are
/// now allowlisted in the shipped sample. This pins that decision AND the
/// carve-out that keeps raw disks and runtime sockets firing even for them.
#[test]
fn shipped_sample_quiets_live_mount_noise_without_disarming_the_carveout() {
    let cfg: Config =
        toml::from_str(SAMPLE).unwrap_or_else(|e| panic!("the shipped sample must parse: {e}"));
    for exe in [
        "/usr/lib/systemd/systemd",
        "/usr/lib/systemd/systemd-executor",
        "/usr/bin/dockerd",
        "/usr/bin/containerd",
        "/usr/bin/runc",
    ] {
        assert!(
            cfg.mount_rules
                .allow_actor_exes
                .iter()
                .any(|a| a.eq_ignore_ascii_case(exe)),
            "the shipped sample must quiet the live {exe} mount noise"
        );
    }
    for source in ["/dev/sd", "/dev/mem", "/var/run/docker.sock"] {
        assert!(
            cfg.mount_rules
                .suppress_exempt_sources
                .iter()
                .any(|s| source.starts_with(s)),
            "a never-benign source must still fire for an allowlisted exe: {source}"
        );
    }
}

#[test]
fn a_key_written_under_the_wrong_section_is_named_with_that_section() {
    // Exactly the live shape: `wire-bridge.sh` appends its own [bridge] at the end
    // of the file, so the sample's commented bridge keys belong to [respond] as far
    // as TOML is concerned. Uncommenting one used to buy a silent no-op.
    let unread =
        unread_of("[respond]\nkill_reverse_shell = false\nspool_path = \"/tmp/moved.jsonl\"\n");
    assert_eq!(unread, vec!["respond.spool_path".to_string()]);
}

#[test]
fn a_misspelled_section_is_reported_as_a_whole_unread_section() {
    let unread = unread_of("mode = \"observe\"\n[brige]\nurl = \"http://127.0.0.1:9/x\"\n");
    assert_eq!(unread, vec!["brige".to_string()]);
}

#[test]
fn a_misspelled_leaf_key_is_named_exactly() {
    let unread =
        unread_of("[bridge]\nurl = \"http://127.0.0.1:9/x\"\napi_key = \"k\"\ntimout_ms = 500\n");
    assert_eq!(unread, vec!["bridge.timout_ms".to_string()]);
}

#[test]
fn a_key_inside_a_guard_entry_carries_which_entry_it_was() {
    // Two entries, one with the typo: the index is what makes the warning
    // actionable, because `[[enforce.guarded_files]]` blocks read alike.
    let unread = unread_of(
        "[[enforce.guarded_files]]\npath = \"/etc/shadow\"\nauthorized_uid = 0\n\
             allow_root = false\nallow_rooot = true\n\
             [[enforce.guarded_files]]\npath = \"/keep\"\nauthorized_uid = 0\nallow_root = true\n",
    );
    assert_eq!(
        unread,
        vec!["enforce.guarded_files[0].allow_rooot".to_string()]
    );
}

#[test]
fn the_shipped_sample_config_leaves_nothing_unread() {
    // The false-positive gate AND the drift gate: every key the sample documents
    // must be a field the structs actually read.
    let cfg: Config = toml::from_str(SAMPLE).expect("the shipped sample must parse");
    let unread = unread_keys(&cfg, SAMPLE);
    assert!(
        unread.is_empty(),
        "the sample names keys Warden does not read: {unread:?}"
    );
}

#[test]
fn a_deploy_shaped_file_with_bridge_appended_last_is_fully_read() {
    // The live file's real structure: [respond], then guard tables, then the
    // marker-managed [bridge] at the very end. Nothing there may look unread.
    let text = "[respond]\nkill_reverse_shell = false\n\n[[enforce.guarded_files]]\n\
                    path = \"/etc/shadow\"\nauthorized_uid = 0\nallow_root = true\n\n\
                    [bridge]\nurl = \"http://127.0.0.1:9099/x\"\nhost = \"debian\"\n\
                    timeout_ms = 3000\napi_key = \"k\"\nspool_path = \"/tmp/s.jsonl\"\n";
    assert!(
        unread_of(text).is_empty(),
        "the deploy shape must read as fully understood"
    );
}

#[test]
fn an_unread_key_is_reported_without_stopping_the_agent() {
    // Deliberate design choice, recorded as a test: a sensor that will not start
    // over a typo is a coverage gap. The audit must be loud, never fatal.
    let dir = temp_dir("unread-key");
    let path = dir.join("warden.toml");
    std::fs::write(
        &path,
        "[respond]\nkill_reverse_shell = false\nspool_path = \"/tmp/moved.jsonl\"\n",
    )
    .expect("write the test's own config");
    // A trusted policy file must not be group-writable; this fixture still
    // tests the unread-key audit, not permissive file handling.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = Config::load(&path).expect("an unread key must not refuse the config");
    assert_eq!(cfg.unread_keys, vec!["respond.spool_path".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_empty_config_and_a_default_one_have_nothing_to_report() {
    assert!(unread_of("mode = \"observe\"\n").is_empty());
    let d = Config::safe_default();
    assert!(d.unread_keys.is_empty());
}

// ── N-05: the per-cgroup volume counters ────────────────────────────────

#[test]
fn the_volume_counters_are_off_until_asked_for_and_default_to_a_quiet_cadence() {
    // The default is a claim about cost: three programs on the TCP/UDP data
    // path of every socket on the host, attached only because an operator read
    // the section above and said yes. A future change that flips this default
    // flips a performance decision on every existing deployment, so it is
    // pinned here rather than left to the struct.
    let cfg: Config = toml::from_str("mode = \"observe\"\n").unwrap();
    assert!(!cfg.net_volume.enabled, "off by default");
    assert_eq!(cfg.net_volume.interval_secs, 60);
    assert_eq!(cfg.net_volume.report_min_bytes, 65536);
    assert_eq!(cfg.net_volume.max_rows_per_tick, 8);
    assert_eq!(cfg.net_volume.cgroup_walk_max, 4096);
    assert_eq!(cfg.net_volume.cgroup_root, Path::new("/sys/fs/cgroup"));
    assert!(!Config::safe_default().net_volume.enabled);
}

#[test]
fn an_enabled_volume_section_that_could_only_ever_report_nothing_is_refused() {
    for (body, needle) in [
        ("interval_secs = 1", "net_volume.interval_secs"),
        ("max_rows_per_tick = 0", "net_volume.max_rows_per_tick"),
        ("cgroup_walk_max = 0", "net_volume.cgroup_walk_max"),
        ("cgroup_root = \"\"", "net_volume.cgroup_root"),
    ] {
        let err = toml::from_str::<Config>(&format!("[net_volume]\nenabled = true\n{body}\n"))
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains(needle), "{body} → {err}");
    }
}

#[test]
fn the_same_zeroes_are_accepted_while_the_sensor_is_off() {
    // Consistent with every other section here: a value that will never be
    // consulted is not a misconfiguration, and refusing it would make it
    // impossible to leave a disabled section in a file for later.
    let cfg = toml::from_str::<Config>(
        "[net_volume]\nenabled = false\ninterval_secs = 1\nmax_rows_per_tick = 0\n\
             cgroup_walk_max = 0\ncgroup_root = \"\"\n",
    )
    .unwrap();
    cfg.validate().unwrap();
    assert!(!cfg.net_volume.enabled);
}

#[test]
fn a_real_volume_policy_round_trips_through_the_schema() {
    // W2K-23's mechanism depends on every field being serialisable, and this
    // section carries the one PathBuf the rest of the config does not.
    let src = "[net_volume]\nenabled = true\ninterval_secs = 90\nreport_min_bytes = 1048576\n\
                   max_rows_per_tick = 12\ncgroup_walk_max = 256\ncgroup_root = \"/tmp/cg\"\n";
    let cfg = toml::from_str::<Config>(src).unwrap();
    cfg.validate().unwrap();
    assert_eq!(
        unread_of(src),
        Vec::<String>::new(),
        "{:?}",
        cfg.unread_keys
    );
    assert_eq!(cfg.net_volume.cgroup_root, Path::new("/tmp/cg"));
    assert_eq!(cfg.net_volume.report_min_bytes, 1_048_576);
}

#[test]
fn phase7_egress_defaults_are_fully_inert() {
    let cfg = toml::from_str::<Config>("").unwrap();
    cfg.validate().unwrap();
    assert!(!cfg.egress.enabled);
    assert!(!cfg.egress.arm);
    assert!(cfg.egress.cgroup_path.is_none());
    assert!(cfg.egress.deny.is_empty());
}

#[test]
fn phase7_arming_without_enabling_is_rejected() {
    let cfg = toml::from_str::<Config>("[egress]\narm = true\n").unwrap();
    assert!(cfg.validate().is_err());
}

fn existing_cgroup_child() -> String {
    let text = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let relative = rest.trim();
            if relative.starts_with('/') && relative != "/" {
                return format!("/sys/fs/cgroup{}", relative.trim_end_matches('/'));
            }
        }
    }
    // A process at the namespace root has no child path to name; pick any
    // real directory under the cgroup2 mount. Never attach in this test.
    let entries = std::fs::read_dir("/sys/fs/cgroup").unwrap();
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            return entry.path().display().to_string();
        }
    }
    panic!("no existing cgroup child is available for a non-attaching validation test");
}

#[test]
fn phase7_enabling_requires_an_isolated_cgroup_and_a_real_rule() {
    let no_path = toml::from_str::<Config>(
        "[egress]\nenabled = true\n[[egress.deny]]\naddress = \"203.0.113.9\"\nport = 443\n",
    )
    .unwrap();
    assert!(no_path.validate().is_err());

    let root = toml::from_str::<Config>(
        "[egress]\nenabled = true\ncgroup_path = \"/sys/fs/cgroup\"\n\
             [[egress.deny]]\naddress = \"203.0.113.9\"\nport = 443\n",
    )
    .unwrap();
    assert!(root.validate().is_err());

    let alias = toml::from_str::<Config>(
        "[egress]\nenabled = true\ncgroup_path = \"/sys/fs/cgroup/../cgroup\"\n\
             [[egress.deny]]\naddress = \"203.0.113.9\"\nport = 443\n",
    )
    .unwrap();
    assert!(alias.validate().is_err());

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("warden-cg-symlink-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let symlink = dir.join("root-alias");
    std::os::unix::fs::symlink("/sys/fs/cgroup", &symlink).unwrap();
    let symlink_cfg = toml::from_str::<Config>(&format!(
        "[egress]\nenabled = true\ncgroup_path = \"{}\"\n\
             [[egress.deny]]\naddress = \"203.0.113.9\"\nport = 443\n",
        symlink.display()
    ))
    .unwrap();
    assert!(symlink_cfg.validate().is_err());
    let _ = std::fs::remove_dir_all(&dir);

    let child = existing_cgroup_child();
    let no_rules = toml::from_str::<Config>(&format!(
        "[egress]\nenabled = true\ncgroup_path = \"{child}\"\n"
    ))
    .unwrap();
    assert!(no_rules.validate().is_err());

    let bad_addr = toml::from_str::<Config>(&format!(
        "[egress]\nenabled = true\ncgroup_path = \"{child}\"\n\
             [[egress.deny]]\naddress = \"evil.example.com\"\nport = 443\n"
    ))
    .unwrap();
    assert!(bad_addr.validate().is_err());

    let src = format!(
        "[egress]\nenabled = true\ncgroup_path = \"{child}\"\narm = false\n\
             [[egress.deny]]\naddress = \"203.0.113.9\"\nport = 4444\nprotocol = \"tcp\"\n"
    );
    let good = toml::from_str::<Config>(&src).unwrap();
    good.validate().unwrap();
    assert_eq!(unread_of(&src), Vec::<String>::new());

    let cidr_src = format!(
        "[egress]\nenabled = true\ncgroup_path = \"{child}\"\narm = true\npkt_arm = true\n\
             [[egress.cidr_deny]]\ncidr = \"169.254.169.254/32\"\nport = 80\nprotocol = \"tcp\"\n"
    );
    let cidr_cfg = toml::from_str::<Config>(&cidr_src).unwrap();
    cidr_cfg.validate().unwrap();
    assert_eq!(unread_of(&cidr_src), Vec::<String>::new());

    let bad_pkt_arm = toml::from_str::<Config>(&format!(
        "[egress]\nenabled = true\ncgroup_path = \"{child}\"\narm = false\npkt_arm = true\n\
             [[egress.cidr_deny]]\ncidr = \"10.0.0.0/8\"\n"
    ))
    .unwrap();
    assert!(bad_pkt_arm.validate().is_err());

    let tap_src = format!(
        "[dpi]\nin_kernel_tap = true\ntap_cgroups = [\"{child}\"]\n\
             dns_pin_deny = [\"*.c2.example\"]\n"
    );
    let tap_cfg = toml::from_str::<Config>(&tap_src).unwrap();
    tap_cfg.validate().unwrap();
    assert_eq!(unread_of(&tap_src), Vec::<String>::new());

    let bad_pin = toml::from_str::<Config>(&format!(
        "[dpi]\nin_kernel_tap = true\ntap_cgroups = [\"{child}\"]\ndns_pin_enforce = true\n"
    ))
    .unwrap();
    assert!(bad_pin.validate().is_err());
}

/// Phase 8 config tests never place an api_key value in an assertion: the
/// hard rule is that credentials are never printed or stored in reports.
fn mtls_fixture(mode: u32) -> (std::path::PathBuf, String) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("warden-cfg-tls-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["ca.pem", "cert.pem", "key.pem"] {
        let path = dir.join(name);
        std::fs::write(&path, b"not-a-real-certificate").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(mode)).unwrap();
    let ca = dir.join("ca.pem").display().to_string();
    let cert = dir.join("cert.pem").display().to_string();
    let key = dir.join("key.pem").display().to_string();
    let toml_src = format!(
        "[bridge]\nurl = \"https://cloud.warden.internal:8443/api/\"\n\
             api_key = \"WARDENCLOUD_TEST_CREDENTIAL\"\n\
             spool_path = \"/tmp/warden-cfg-spool\"\ntls_ca_file = \"{ca}\"\n\
             tls_cert_file = \"{cert}\"\ntls_key_file = \"{key}\"\n"
    );
    (dir, toml_src)
}

#[test]
fn phase8_https_without_complete_mtls_material_is_refused() {
    let cfg = toml::from_str::<Config>(
        "[bridge]\nurl = \"https://cloud.warden.internal/api/\"\napi_key = \"k\"\n\
             spool_path = \"/tmp/warden-cfg-spool\"\n",
    )
    .unwrap();
    let err = format!("{:#}", cfg.validate().unwrap_err());
    assert!(err.contains("mTLS material is missing"), "{err}");
}

#[test]
fn phase8_partial_mtls_material_is_never_a_silent_downgrade() {
    let (dir, full) = mtls_fixture(0o600);
    let partial = full.replacen("tls_ca_file", "# tls_ca_file", 1);
    let cfg = toml::from_str::<Config>(&partial).unwrap();
    let err = format!("{:#}", cfg.validate().unwrap_err());
    assert!(err.contains("material is incomplete"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase8_mtls_material_over_cleartext_http_is_refused() {
    let (dir, full) = mtls_fixture(0o600);
    let clear = full.replace("https://", "http://");
    let cfg = toml::from_str::<Config>(&clear).unwrap();
    let err = format!("{:#}", cfg.validate().unwrap_err());
    assert!(err.contains("not https://"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase8_group_or_world_readable_agent_key_is_refused() {
    let (dir, full) = mtls_fixture(0o644);
    let cfg = toml::from_str::<Config>(&full).unwrap();
    let err = format!("{:#}", cfg.validate().unwrap_err());
    assert!(err.contains("requires 0600"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase8_complete_mtls_config_is_accepted_and_the_line_stays_credential_free() {
    let (dir, full) = mtls_fixture(0o600);
    let cfg = toml::from_str::<Config>(&full).unwrap();
    cfg.validate().unwrap();
    assert!(cfg.bridge.as_ref().unwrap().mtls_enabled());
    let line = uplink_constraint_line(&cfg);
    assert!(line.contains("MUTUAL TLS"), "{line}");
    assert!(!line.contains("WARDENCLOUD_TEST_CREDENTIAL"), "{line}");
    assert!(!line.contains("key.pem"), "{line}");
    let _ = std::fs::remove_dir_all(dir);
}

fn io_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "warden-config-io-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn config_load_rejects_a_final_component_symlink() {
    let dir = io_test_dir("symlink");
    let real = dir.join("real.toml");
    std::fs::write(&real, toml::to_string(&Config::safe_default()).unwrap()).unwrap();
    let link = dir.join("warden.toml");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(Config::load(&link).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn config_load_rejects_group_writable_policy() {
    let dir = io_test_dir("mode");
    let path = dir.join("warden.toml");
    std::fs::write(&path, toml::to_string(&Config::safe_default()).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(Config::load(&path).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

/// A syntax error may sit on the line that carries a credential. The
/// parser's own Display embeds that line, so `Config::load` must report the
/// location and never the source text; otherwise a journal line or a
/// `--health` rendering would copy the rejected secret out of the file.
#[test]
fn a_parse_error_reports_its_location_without_quoting_the_secret_line() {
    const SECRET: &str = "sk-live-THIS-MUST-NOT-APPEAR";
    let dir = io_test_dir("parse-secret");
    let path = dir.join("warden.toml");
    std::fs::write(
        &path,
        format!(
            "schema_version = 1\n[bridge]\nurl = \"http://127.0.0.1:9/api/\"\n\
                 api_key = \"{SECRET}\"\nmalformed = [\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let err = Config::load(&path).unwrap_err();
    let rendered = format!("{err:?}");
    assert!(
        !rendered.contains(SECRET),
        "the rejected line must not be quoted: {rendered}"
    );
    assert!(
        rendered.contains("parsing config"),
        "the stage is still named: {rendered}"
    );
    assert!(
        rendered.contains("line "),
        "the location is still actionable: {rendered}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Type errors originate in serde, whose message can include the rejected
/// value (`invalid type: string \"…\"`). Only the span may be reported.
#[test]
fn a_type_error_does_not_quote_the_rejected_value() {
    const SECRET: &str = "not-a-mode-BUT-A-SECRET";
    let dir = io_test_dir("type-secret");
    let path = dir.join("warden.toml");
    std::fs::write(&path, format!("mode = \"{SECRET}\"\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let err = Config::load(&path).unwrap_err();
    let rendered = format!("{err:?}");
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("invalid TOML"), "{rendered}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_legitimate_atomic_reload_remains_loadable() {
    let dir = io_test_dir("reload");
    let path = dir.join("warden.toml");
    crate::secure_fs::atomic_write(
        &path,
        toml::to_string(&Config::safe_default()).unwrap().as_bytes(),
        0o600,
        crate::secure_fs::TrustPolicy::config(),
    )
    .unwrap();
    assert!(Config::load(&path).is_ok());
    let mut changed = Config::safe_default();
    changed.runtime.enrich_cache_ms += 1;
    crate::secure_fs::atomic_write(
        &path,
        toml::to_string(&changed).unwrap().as_bytes(),
        0o600,
        crate::secure_fs::TrustPolicy::config(),
    )
    .unwrap();
    let loaded = Config::load(&path).unwrap();
    assert_eq!(
        loaded.runtime.enrich_cache_ms,
        changed.runtime.enrich_cache_ms
    );
    assert_eq!(
        std::fs::read_dir(&dir)
            .unwrap()
            .filter(Result::is_ok)
            .count(),
        1,
        "no temporary update file should survive a legitimate reload"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn config_load_refuses_a_symlinked_parent_directory() {
    let dir = temp_dir("config-parent-link");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("linked");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let path = link.join("warden.toml");
    std::fs::write(&path, b"schema_version = 1\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let err = Config::load(&path).unwrap_err();
    assert!(
        format!("{err:?}").contains("symlink"),
        "an ancestor symlink must be named, not followed: {err:?}"
    );
    let obs = Config::inspect_integrity(&path);
    assert!(obs.degraded());
    assert_eq!(obs.refusal, Some("symlink_in_parent_directory"));
    assert!(!obs.file_contents_read);
    let finding = crate::detect::Detector::config_integrity_finding(&obs);
    assert!(!finding.wants_kill);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn integrity_observation_names_a_missing_parent_without_guessing_a_symlink() {
    let dir = temp_dir("config-parent-missing");
    let path = dir.join("absent").join("warden.toml");

    let obs = Config::inspect_integrity(&path);
    assert!(obs.degraded());
    assert_eq!(obs.evidence, "OBSERVED");
    assert_eq!(obs.refusal, Some("missing_parent_directory"));
    assert_ne!(obs.refusal, Some("symlink_in_parent_directory"));
    assert!(!obs.file_contents_read);
    let finding = crate::detect::Detector::config_integrity_finding(&obs);
    assert!(!finding.wants_kill);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn integrity_observation_reports_an_unclassified_parent_failure() {
    let dir = temp_dir("config-parent-not-a-directory");
    let blocker = dir.join("blocker");
    std::fs::write(&blocker, b"this is a file, not a directory\n").unwrap();
    let path = blocker.join("warden.toml");

    let obs = Config::inspect_integrity(&path);
    assert!(
        obs.degraded(),
        "an unclassified refusal must be reported, not treated as clean"
    );
    assert_eq!(obs.evidence, "UNKNOWN");
    assert_eq!(obs.refusal, None);
    assert!(!obs.file_contents_read);
    let finding = crate::detect::Detector::config_integrity_finding(&obs);
    assert!(!finding.wants_kill);
    assert!(finding.summary.contains("DEGRADED"));
    assert!(finding.summary.contains("UNKNOWN"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn integrity_observation_names_a_loose_mode_without_copying_config_content() {
    let dir = io_test_dir("integrity-mode");
    let path = dir.join("warden.toml");
    std::fs::write(
        &path,
        b"api_key = \"WARDENCLOUD_TEST_CREDENTIAL_DO_NOT_COPY\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();

    let observed = Config::inspect_integrity(&path);
    assert!(observed.degraded());
    assert_eq!(observed.mode_octal.as_deref(), Some("0664"));
    assert_eq!(observed.group_world_writable, Some(true));
    assert!(!observed.file_contents_read);

    let finding = crate::detect::Detector::config_integrity_finding(&observed);
    assert!(!finding.wants_kill);
    assert_eq!(
        finding.event_type.as_str(),
        crate::detect::FindingType::SelfTamper.as_str()
    );
    let wire = serde_json::to_string(&finding).unwrap();
    assert!(
        !wire.contains("WARDENCLOUD_TEST_CREDENTIAL_DO_NOT_COPY"),
        "an integrity finding must never carry a policy secret"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn integrity_observation_refuses_a_final_component_symlink() {
    let dir = io_test_dir("integrity-link");
    let real = dir.join("real.toml");
    std::fs::write(&real, b"schema_version = 1\n").unwrap();
    let link = dir.join("warden.toml");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let observed = Config::inspect_integrity(&link);
    assert!(observed.degraded());
    assert_eq!(observed.refusal, Some("final-component symlink"));
    assert_eq!(observed.evidence, "OBSERVED");
    assert!(!observed.file_contents_read);
    let finding = crate::detect::Detector::config_integrity_finding(&observed);
    assert!(!finding.wants_kill);
    assert!(finding.summary.contains("REFUSED"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn xdp_config_defaults_safe_and_validates_invariants() {
    let def = Config::safe_default();
    assert!(!def.xdp.enabled);
    assert_eq!(def.xdp.mode, crate::xdp::XdpMode::Disabled);
    assert!(!def.xdp.allow_generic_fallback);
    assert!(!def.xdp.synproxy);
    assert!(def.validate().is_ok());

    let mut bad_arm = Config::safe_default();
    bad_arm.xdp.mode = crate::xdp::XdpMode::Armed;
    assert!(bad_arm.validate().is_err());

    let mut bad_empty_iface = Config::safe_default();
    bad_empty_iface.xdp.enabled = true;
    assert!(bad_empty_iface.validate().is_err());

    let mut bad_iface = Config::safe_default();
    bad_iface.xdp.enabled = true;
    bad_iface.xdp.interfaces = vec!["eth0/bad".into()];
    assert!(bad_iface.validate().is_err());

    let mut bad_cidr = Config::safe_default();
    bad_cidr.xdp.allow_cidrs = vec!["not-a-cidr/33".into()];
    assert!(bad_cidr.validate().is_err());

    let mut bad_rl = Config::safe_default();
    bad_rl.xdp.per_ip_pps = 500;
    assert!(bad_rl.validate().is_err());

    let mut good = Config::safe_default();
    good.xdp.enabled = true;
    good.xdp.mode = crate::xdp::XdpMode::Shadow;
    good.xdp.interfaces = vec!["eth0".into()];
    good.xdp.allow_cidrs = vec!["10.0.0.0/8".into()];
    good.xdp.shun_cidrs = vec!["198.51.100.0/24".into()];
    good.xdp.per_ip_pps = 1000;
    good.xdp.per_ip_burst = 100;
    good.xdp.synproxy = true;
    assert!(good.validate().is_ok());
}

#[test]
fn remote_commands_require_node_id_replay_path_and_tenant_id() {
    let mut cfg = Config::safe_default();
    cfg.bridge = Some(
        toml::from_str(
            r#"
url = "http://127.0.0.1:8080/api/v1/events"
api_key = "test-token-1234567890abcdef"
"#,
        )
        .expect("parse bridge"),
    );
    cfg.cloud_control.enabled = true;
    cfg.cloud_control.allow_remote_commands = true;
    // Missing node_id -> fail
    assert!(cfg.validate().is_err());

    cfg.cloud_control.node_id = Some("node-01".to_string());
    // Explicitly cleared replay_state_path (WZ-04) -> fail
    cfg.cloud_control.replay_state_path = None;
    assert!(cfg.validate().is_err());

    cfg.cloud_control.replay_state_path = Some(PathBuf::from("/var/lib/warden/replay.txt"));
    // Missing tenant_id (WZ-07) -> fail
    assert!(cfg.validate().is_err());

    cfg.cloud_control.tenant_id = Some("tenant-acme".to_string());
    // All 3 present -> pass
    assert!(cfg.validate().is_ok());
}

#[test]
fn p1_10_cloud_state_path_must_be_absolute_and_tenant_binding_required() {
    let mut cfg = Config::safe_default();
    cfg.bridge = Some(
        toml::from_str(
            r#"
url = "http://127.0.0.1:8080/api/v1/events"
api_key = "test-token-1234567890abcdef"
"#,
        )
        .expect("parse bridge"),
    );
    cfg.cloud_control.enabled = true;
    cfg.cloud_control.apply_signed_bundles = true;
    cfg.cloud_control.tenant_id = Some("tenant-a".into());

    // Relative path like "ledger.txt" -> MUST fail (P1 #10a)
    cfg.cloud_control.replay_state_path = Some(PathBuf::from("ledger.txt"));
    assert!(cfg.validate().is_err());

    // Traversal path -> MUST fail
    cfg.cloud_control.replay_state_path = Some(PathBuf::from("/var/lib/warden/../evil.txt"));
    assert!(cfg.validate().is_err());

    // Absolute normalized path -> pass
    cfg.cloud_control.replay_state_path = Some(PathBuf::from("/var/lib/warden/replay.txt"));
    assert!(cfg.validate().is_ok());

    // Missing tenant_id with apply_signed_bundles = true -> MUST fail (P1 #10b)
    cfg.cloud_control.tenant_id = None;
    assert!(cfg.validate().is_err());

    // Explicit global opt-in -> pass (still preserves empty scope_id)
    cfg.cloud_control.allow_global_unscoped_tenant = true;
    assert!(cfg.validate().is_ok());
}

#[test]
fn wave2_bridge_and_heartbeat_tls_reject_symlinks() {
    let dir = std::env::temp_dir().join(format!(
        "warden-wave2-tls-symlink-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let real_ca = dir.join("real-ca.pem");
    let real_cert = dir.join("real-cert.pem");
    let real_key = dir.join("real-key.pem");
    let link_ca = dir.join("link-ca.pem");
    for f in [&real_ca, &real_cert, &real_key] {
        std::fs::write(f, "dummy-pem").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_ca, &link_ca).unwrap();
    }

    let bridge_toml = format!(
        "mode = \"observe\"\n[bridge]\nurl = \"https://collector.example.com:8443/events\"\napi_key = \"secret-key-0123456789\"\ntls_ca_file = \"{}\"\ntls_cert_file = \"{}\"\ntls_key_file = \"{}\"\n",
        link_ca.display(),
        real_cert.display(),
        real_key.display()
    );
    let bcfg: Config = toml::from_str(&bridge_toml).unwrap();
    let berr = format!(
        "{:#}",
        bcfg.validate()
            .expect_err("R9-H-02: bridge.tls_ca_file symlink must be rejected via dirfd O_NOFOLLOW")
    );
    assert!(
        berr.contains("bridge.tls_ca_file")
            && (berr.contains("secure openat") || berr.contains("symlink")),
        "expected bridge.tls_ca_file secure openat/symlink error, got: {berr}"
    );

    let hb_toml = format!(
        "mode = \"observe\"\n[heartbeat]\nurl = \"https://collector.example.com:8443/hb\"\napi_key = \"secret-key-0123456789\"\ntls_ca_file = \"{}\"\ntls_cert_file = \"{}\"\ntls_key_file = \"{}\"\n",
        link_ca.display(),
        real_cert.display(),
        real_key.display()
    );
    let hcfg: Config = toml::from_str(&hb_toml).unwrap();
    let herr = format!(
        "{:#}",
        hcfg.validate().expect_err(
            "R9-H-02: heartbeat.tls_ca_file symlink must be rejected via dirfd O_NOFOLLOW"
        )
    );
    assert!(
        herr.contains("heartbeat.tls_ca_file")
            && (herr.contains("secure openat") || herr.contains("symlink")),
        "expected heartbeat.tls_ca_file secure openat/symlink error, got: {herr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

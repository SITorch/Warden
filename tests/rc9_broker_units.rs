//! rc.9 opt-in systemd broker boundary tests.
//!
//! The default `warden.service` must remain on local attach until the broker
//! path passes live qualification. These tests pin the opt-in split shape:
//! broker-only capabilities and socket family, numeric core IDs resolved at
//! install time, and a core drop-in that binds core lifetime to the broker.

use std::collections::BTreeMap;
use std::fs;

fn active_directives(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            out.entry(key.trim().to_string())
                .or_default()
                .push(value.trim().to_string());
        }
    }
    out
}

fn last<'a>(map: &'a BTreeMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(|vals| vals.last())
        .map(String::as_str)
}

#[test]
fn default_core_unit_stays_on_local_attach() {
    let unit = fs::read_to_string("systemd/warden.service").expect("warden.service");
    let directives = active_directives(&unit);
    let exec_start = last(&directives, "ExecStart").expect("ExecStart");
    assert!(
        !exec_start.contains("--broker-socket"),
        "default warden.service must not use the broker path before live qualification"
    );
    assert!(
        !directives.contains_key("BindsTo"),
        "default warden.service must not bind to the opt-in broker unit"
    );
    assert!(
        !unit.contains("warden-bpf.service"),
        "default unit must not reference the opt-in broker unit"
    );
    assert!(
        !unit.contains("warden-priv.service"),
        "default unit must not reference the opt-in responder broker unit"
    );
}

#[test]
fn broker_unit_is_hardened_and_limited_to_attach_capabilities() {
    let unit = fs::read_to_string("systemd/warden-bpf.service").expect("warden-bpf.service");
    let directives = active_directives(&unit);

    assert_eq!(last(&directives, "Type"), Some("simple"));
    assert!(
        !directives.contains_key("User"),
        "broker runs as uid 0 so the core's default broker peer 0:0 matches; DAC override is absent"
    );
    let caps = last(&directives, "CapabilityBoundingSet").expect("CapabilityBoundingSet");
    let caps: std::collections::BTreeSet<&str> = caps.split_whitespace().collect();
    let expected: std::collections::BTreeSet<&str> =
        ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_ADMIN", "CAP_NET_ADMIN"]
            .into_iter()
            .collect();
    assert_eq!(caps, expected, "broker caps must be attach-only");
    assert!(!caps.contains("CAP_DAC_OVERRIDE"));
    assert!(!caps.contains("CAP_SYS_PTRACE"));
    assert!(!caps.contains("CAP_KILL"));
    assert_eq!(
        last(&directives, "AmbientCapabilities"),
        Some("CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_NET_ADMIN")
    );
    assert_eq!(
        last(&directives, "RestrictAddressFamilies"),
        Some("AF_UNIX")
    );
    assert_eq!(last(&directives, "NoNewPrivileges"), Some("true"));
    assert_eq!(last(&directives, "ProtectSystem"), Some("strict"));
    assert_eq!(last(&directives, "ProtectHome"), Some("true"));
    assert_eq!(last(&directives, "PrivateTmp"), Some("true"));
    assert_eq!(last(&directives, "PrivateDevices"), Some("true"));
    assert_eq!(last(&directives, "MemoryDenyWriteExecute"), Some("true"));
    assert_eq!(
        last(&directives, "OnFailure"),
        Some("warden-deadman@%n.service")
    );
    assert_eq!(
        last(&directives, "EnvironmentFile"),
        Some("/etc/warden/broker-ids.env")
    );
    let filter = last(&directives, "SystemCallFilter").expect("SystemCallFilter");
    assert!(filter.contains("@system-service"));
    assert!(filter.contains("bpf"));
    assert!(filter.contains("perf_event_open"));
    let exec = last(&directives, "ExecStart").expect("ExecStart");
    assert!(exec.contains("--broker"));
    assert!(exec.contains("--broker-socket /run/warden-bpf/bpf.sock"));
    assert!(exec.contains("--broker-core-uid ${WARDEN_BROKER_CORE_UID}"));
    assert!(exec.contains("--broker-core-gid ${WARDEN_BROKER_CORE_GID}"));
    assert!(
        !exec.contains("--broker-socket-mode") && !exec.contains("--broker-socket-gid"),
        "H-01: the broker lacks CAP_CHOWN and must receive its listener via warden-bpf.socket"
    );
    assert_eq!(last(&directives, "Requires"), Some("warden-bpf.socket"));
    assert_eq!(
        last(&directives, "After"),
        Some("local-fs.target warden-bpf.socket")
    );
    assert_eq!(last(&directives, "Sockets"), Some("warden-bpf.socket"));
    assert!(!directives.contains_key("RuntimeDirectory"));
}

#[test]
fn core_dropin_binds_to_broker_and_reduces_capabilities() {
    let dropin = fs::read_to_string("systemd/warden-broker.conf.example")
        .expect("warden-broker.conf.example");
    let directives = active_directives(&dropin);
    assert_eq!(last(&directives, "Wants"), Some("warden-bpf.service"));
    assert_eq!(last(&directives, "BindsTo"), Some("warden-bpf.service"));
    assert_eq!(last(&directives, "After"), Some("warden-bpf.service"));
    let exec = last(&directives, "ExecStart").expect("ExecStart override");
    assert!(exec.contains("--broker-socket /run/warden-bpf/bpf.sock"));
    assert!(!exec.contains("--broker-uid"));
    assert_eq!(
        last(&directives, "CapabilityBoundingSet"),
        Some("CAP_BPF CAP_SYS_PTRACE CAP_KILL")
    );
    assert_eq!(
        last(&directives, "AmbientCapabilities"),
        Some("CAP_BPF CAP_SYS_PTRACE CAP_KILL")
    );
    assert!(
        directives
            .get("ExecStart")
            .is_some_and(|vals| vals.len() == 2 && vals[0].is_empty()),
        "drop-in must clear the base ExecStart before replacing it"
    );
}

#[test]
fn installer_installs_opt_in_broker_without_enabling_it() {
    let installer = fs::read_to_string("scripts/install_wizard.sh").expect("install wizard");
    assert!(installer.contains("systemd/warden-bpf.service"));
    assert!(installer.contains("WARDEN_BROKER_CORE_UID=%s"));
    assert!(installer.contains("WARDEN_BROKER_CORE_GID=%s"));
    assert!(installer.contains("broker-ids.env"));
    assert!(
        !installer.contains("enable --now warden-bpf.service"),
        "installer must never activate the broker path by default"
    );
    assert!(
        installer.contains("systemctl enable --now warden.service"),
        "default enable path remains the local-attach service"
    );
}

#[test]
fn priv_broker_unit_is_hardened_and_limited_to_responder_capabilities() {
    let unit = fs::read_to_string("systemd/warden-priv.service").expect("warden-priv.service");
    let directives = active_directives(&unit);

    assert_eq!(last(&directives, "Type"), Some("simple"));
    assert_eq!(last(&directives, "User"), Some("warden-priv"));
    assert_eq!(last(&directives, "Group"), Some("warden-priv"));
    let caps = last(&directives, "CapabilityBoundingSet").expect("CapabilityBoundingSet");
    let caps: std::collections::BTreeSet<&str> = caps.split_whitespace().collect();
    let expected: std::collections::BTreeSet<&str> =
        ["CAP_KILL", "CAP_SYS_PTRACE"].into_iter().collect();
    assert_eq!(caps, expected, "priv broker caps must be responder-only");
    for forbidden in [
        "CAP_SYS_ADMIN",
        "CAP_BPF",
        "CAP_PERFMON",
        "CAP_NET_ADMIN",
        "CAP_DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
    ] {
        assert!(!caps.contains(forbidden), "{forbidden} must not be granted");
    }
    assert_eq!(
        last(&directives, "AmbientCapabilities"),
        Some("CAP_KILL CAP_SYS_PTRACE")
    );
    assert_eq!(
        last(&directives, "RestrictAddressFamilies"),
        Some("AF_UNIX")
    );
    assert_eq!(last(&directives, "NoNewPrivileges"), Some("true"));
    assert_eq!(last(&directives, "ProtectSystem"), Some("strict"));
    assert_eq!(last(&directives, "ProtectHome"), Some("true"));
    assert_eq!(last(&directives, "PrivateTmp"), Some("true"));
    assert_eq!(last(&directives, "PrivateDevices"), Some("true"));
    assert_eq!(last(&directives, "MemoryDenyWriteExecute"), Some("true"));
    assert_eq!(
        last(&directives, "OnFailure"),
        Some("warden-deadman@%n.service")
    );
    assert_eq!(
        last(&directives, "EnvironmentFile"),
        Some("/etc/warden/broker-ids.env")
    );
    let filter = last(&directives, "SystemCallFilter").expect("SystemCallFilter");
    assert!(filter.contains("@system-service"));
    assert!(filter.contains("pidfd_open"));
    assert!(filter.contains("pidfd_send_signal"));
    let exec = last(&directives, "ExecStart").expect("ExecStart");
    assert!(exec.contains("--priv-broker"));
    assert!(exec.contains("--priv-socket /run/warden-priv/priv.sock"));
    assert!(exec.contains("--priv-core-uid ${WARDEN_BROKER_CORE_UID}"));
    assert!(exec.contains("--priv-core-gid ${WARDEN_BROKER_CORE_GID}"));
    assert!(
        !exec.contains("--priv-socket-mode") && !exec.contains("--priv-socket-gid"),
        "H-01: the unprivileged broker must receive its listener via warden-priv.socket"
    );
    assert_eq!(last(&directives, "Requires"), Some("warden-priv.socket"));
    assert_eq!(
        last(&directives, "After"),
        Some("local-fs.target warden-priv.socket")
    );
    assert_eq!(last(&directives, "Sockets"), Some("warden-priv.socket"));
    assert!(!directives.contains_key("RuntimeDirectory"));
}

#[test]
fn priv_dropin_binds_to_priv_broker_via_priv_socket() {
    let dropin =
        fs::read_to_string("systemd/warden-priv.conf.example").expect("warden-priv.conf.example");
    let directives = active_directives(&dropin);
    assert_eq!(last(&directives, "Wants"), Some("warden-priv.service"));
    assert_eq!(last(&directives, "BindsTo"), Some("warden-priv.service"));
    assert_eq!(last(&directives, "After"), Some("warden-priv.service"));
    assert_eq!(
        last(&directives, "EnvironmentFile"),
        Some("/etc/warden/broker-ids.env")
    );
    let exec = last(&directives, "ExecStart").expect("ExecStart override");
    assert!(exec.contains("--priv-socket /run/warden-priv/priv.sock"));
    assert!(exec.contains("--priv-uid ${WARDEN_PRIV_UID}"));
    assert!(exec.contains("--priv-gid ${WARDEN_PRIV_GID}"));
    assert!(
        !exec.contains("${WARDEN_BROKER_CORE_UID}"),
        "H-01: core must authenticate the dedicated warden-priv broker account, not its own uid"
    );
    assert!(
        directives
            .get("ExecStart")
            .is_some_and(|vals| vals.len() == 2 && vals[0].is_empty()),
        "drop-in must clear the base ExecStart before replacing it"
    );
}

#[test]
fn installer_installs_opt_in_priv_broker_without_enabling_it() {
    let installer = fs::read_to_string("scripts/install_wizard.sh").expect("install wizard");
    assert!(installer.contains("systemd/warden-priv.service"));
    assert!(installer.contains("TARGET_PRIV_UNIT"));
    assert!(
        installer.contains("Warden_BROKER_CORE_UID")
            || installer.contains("WARDEN_BROKER_CORE_UID=%s"),
        "installer writes the core account ids"
    );
    assert!(
        installer.contains("WARDEN_PRIV_UID=%s") && installer.contains("WARDEN_PRIV_GID=%s"),
        "H-01: installer must provision and record the dedicated warden-priv account ids"
    );
    assert!(
        installer.contains("useradd --system --gid warden-priv"),
        "H-01: installer must create the dedicated warden-priv account"
    );
    assert!(
        installer.contains("warden-priv"),
        "H-01: installer must provision the warden-priv account"
    );
    assert!(
        !installer.contains("enable --now warden-priv.service"),
        "installer must never activate the priv broker path by default"
    );
    assert!(
        installer.contains("systemctl enable --now warden.service"),
        "default enable path remains the local-attach service"
    );
}

#[test]
fn sysusers_provisions_distinct_priv_broker_account() {
    let sysusers = fs::read_to_string("systemd/warden.sysusers").expect("warden.sysusers");
    assert!(sysusers.lines().any(|l| l.starts_with("u warden-priv ")));
    assert_ne!(
        sysusers
            .lines()
            .find(|l| l.starts_with("u warden "))
            .map(|l| l.split_whitespace().nth(1)),
        sysusers
            .lines()
            .find(|l| l.starts_with("u warden-priv "))
            .map(|l| l.split_whitespace().nth(1)),
        "H-01: broker and core must be distinct accounts"
    );
}

#[test]
fn socket_units_provision_listeners_without_chown_capability() {
    for (socket_name, listen_path, service_name) in [
        (
            "systemd/warden-bpf.socket",
            "/run/warden-bpf/bpf.sock",
            "warden-bpf.service",
        ),
        (
            "systemd/warden-priv.socket",
            "/run/warden-priv/priv.sock",
            "warden-priv.service",
        ),
    ] {
        let socket = fs::read_to_string(socket_name).expect("socket unit");
        let directives = active_directives(&socket);
        assert_eq!(
            last(&directives, "ListenSequentialPacket"),
            Some(listen_path),
            "H-01: {socket_name} must provide the SEQPACKET listener"
        );
        assert_eq!(last(&directives, "SocketUser"), Some("root"));
        assert_eq!(last(&directives, "SocketGroup"), Some("warden"));
        assert_eq!(last(&directives, "SocketMode"), Some("0660"));
        assert_eq!(last(&directives, "DirectoryMode"), Some("0755"));
        assert_eq!(last(&directives, "RemoveOnStop"), Some("true"));
        assert_eq!(last(&directives, "PartOf"), Some("warden.service"));
        assert_eq!(last(&directives, "WantedBy"), Some("sockets.target"));

        let service = fs::read_to_string(format!("systemd/{service_name}")).expect("service unit");
        let svc = active_directives(&service);
        assert_eq!(
            last(&svc, "Requires"),
            Some(socket_name.rsplit('/').next().unwrap())
        );
        assert_eq!(
            last(&svc, "Sockets"),
            Some(socket_name.rsplit('/').next().unwrap())
        );
    }
}

//! rule_engine.rs — Declarative Custom Detection Rule Engine (Falco/Tetragon-style
//! multi-predicate rules loadable from TOML/JSON without recompiling Rust).
//!
//! Ships with a high-fidelity built-in Linux APT rule pack (`WRD-101..WRD-105`)
//! and allows SOC teams to add hot-reloadable custom rules matching on:
//! `event_types`, `comm_in`, `exe_prefix`, `cmdline_contains_all`,
//! `cmdline_contains_any`, `cgroup_contains`, `uid_equals`, and `dest_ports`.

use serde::{Deserialize, Serialize};

use crate::detect::{FindingType, ProcessInfo, Severity};

/// Declarative detection rule loadable from TOML or JSON.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub mitre_technique: String,
    /// Severity string: `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`.
    pub severity: String,
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub comm_in: Vec<String>,
    #[serde(default)]
    pub exe_prefix: Option<String>,
    #[serde(default)]
    pub cmdline_contains_all: Vec<String>,
    #[serde(default)]
    pub cmdline_contains_any: Vec<String>,
    #[serde(default)]
    pub cgroup_contains: Option<String>,
    #[serde(default)]
    pub uid_equals: Option<u32>,
    #[serde(default)]
    pub dest_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Matched rule result ready to enrich or emit a `Finding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub mitre_technique: String,
    pub severity: Severity,
}

/// TOML container for loading a custom rule pack file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulePackToml {
    #[serde(default)]
    rules: Vec<CustomRule>,
}

/// Evaluates built-in and operator-defined declarative detection rules.
#[derive(Debug, Clone)]
pub struct CustomRuleEngine {
    rules: Vec<CustomRule>,
}

impl Default for CustomRuleEngine {
    fn default() -> Self {
        Self::with_builtin_pack()
    }
}

impl CustomRuleEngine {
    /// Initialize with Warden's built-in high-fidelity Linux APT rule pack.
    pub fn with_builtin_pack() -> Self {
        Self {
            rules: builtin_apt_rules(),
        }
    }

    /// Load additional rules from a TOML string (`[[rules]]` array) at runtime.
    #[allow(dead_code)]
    pub fn load_toml(&mut self, toml_str: &str) -> anyhow::Result<usize> {
        let pack: RulePackToml = toml::from_str(toml_str)?;
        for rule in &pack.rules {
            validate_custom_rule(rule)?;
        }
        let count = pack.rules.len();
        self.rules.extend(pack.rules);
        Ok(count)
    }

    /// Load rules from a JSON array/object (`[...]` or `{"rules": [...]}`) for signed bundle hot-reload.
    #[allow(dead_code)]
    pub fn load_json_rules(&mut self, json_val: &serde_json::Value) -> anyhow::Result<usize> {
        let rules: Vec<CustomRule> = if let Some(arr) = json_val.as_array() {
            serde_json::from_value(serde_json::Value::Array(arr.clone()))?
        } else if let Some(rules_v) = json_val.get("rules") {
            serde_json::from_value(rules_v.clone())?
        } else {
            anyhow::bail!("rule pack JSON must be an array or an object with 'rules'");
        };
        for rule in &rules {
            validate_custom_rule(rule)?;
        }
        let count = rules.len();
        self.rules.extend(rules);
        Ok(count)
    }

    #[allow(dead_code)]
    pub fn add_rule(&mut self, rule: CustomRule) {
        self.rules.push(rule);
    }

    /// W8-M77: Load a TOML custom rule pack from disk via `secure_fs`
    /// (`O_NOFOLLOW | O_NONBLOCK`, parent-dir verification, owner/mode/hardlink
    /// checks, and a 4 MiB cap).
    pub fn load_toml_file(&mut self, path: &std::path::Path) -> anyhow::Result<usize> {
        use std::io::Read;

        let f = crate::secure_fs::open_trusted_read(path, crate::secure_fs::TrustPolicy::config())?;
        let meta = f.metadata()?;
        const MAX_RULE_BYTES: u64 = 4 * 1024 * 1024;
        if !meta.is_file() || meta.len() > MAX_RULE_BYTES {
            anyhow::bail!("invalid or oversized rule pack {}", path.display());
        }
        let mut buf = String::new();
        f.take(MAX_RULE_BYTES + 1).read_to_string(&mut buf)?;
        if buf.len() as u64 > MAX_RULE_BYTES {
            anyhow::bail!("rule pack exceeds 4 MiB cap: {}", path.display());
        }
        self.load_toml(&buf)
    }

    /// Transactional stage-and-swap hot-reload: builds a fresh staged rule engine
    /// and swaps it into place ONLY if all configured TOML packs parse cleanly.
    pub fn reload_from_paths(&mut self, paths: &[String]) -> (usize, Vec<String>) {
        let mut staged = Self::with_builtin_pack();
        let mut total = 0usize;
        let mut errors = Vec::new();
        for p in paths {
            match staged.load_toml_file(std::path::Path::new(p)) {
                Ok(n) => total += n,
                Err(e) => errors.push(format!("{p}: {e}")),
            }
        }
        if errors.is_empty() {
            *self = staged;
        }
        (total, errors)
    }

    /// Evaluate all enabled rules against a process execution or network event.
    pub fn evaluate(
        &self,
        event_type: FindingType,
        proc: &ProcessInfo,
        dest_port: Option<u16>,
    ) -> Option<RuleMatch> {
        let et_str = event_type.as_str();
        let exe = proc.exe.as_deref().unwrap_or("");
        let cmd_l = proc.cmdline.as_deref().unwrap_or("").to_ascii_lowercase();
        let cg = proc.cgroup.as_deref().unwrap_or("");

        let mut best: Option<RuleMatch> = None;
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if !rule.event_types.is_empty() && !rule.event_types.iter().any(|t| t == et_str) {
                continue;
            }
            if !rule.comm_in.is_empty()
                && !rule
                    .comm_in
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&proc.comm))
            {
                continue;
            }
            if let Some(ref pfx) = rule.exe_prefix {
                // W8-L13: Enforce path-component boundary matching on `exe_prefix`
                // so `/usr/bin/py` does not match `/usr/bin/python3`.
                let matched = exe == pfx.as_str()
                    || (pfx.ends_with('/') && exe.starts_with(pfx.as_str()))
                    || (exe.starts_with(pfx.as_str())
                        && exe.as_bytes().get(pfx.len()) == Some(&b'/'));
                if !matched {
                    continue;
                }
            }
            if let Some(ref needle) = rule.cgroup_contains {
                if !cg.contains(needle.as_str()) {
                    continue;
                }
            }
            if let Some(uid) = rule.uid_equals {
                if proc.uid != uid {
                    continue;
                }
            }
            if !rule.dest_ports.is_empty() {
                let Some(p) = dest_port else {
                    continue;
                };
                if !rule.dest_ports.contains(&p) {
                    continue;
                }
            }
            if !rule.cmdline_contains_all.is_empty()
                && !rule
                    .cmdline_contains_all
                    .iter()
                    .all(|tok| cmd_l.contains(&tok.to_ascii_lowercase()))
            {
                continue;
            }
            if !rule.cmdline_contains_any.is_empty()
                && !rule
                    .cmdline_contains_any
                    .iter()
                    .any(|tok| cmd_l.contains(&tok.to_ascii_lowercase()))
            {
                continue;
            }

            let candidate = RuleMatch {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                mitre_technique: rule.mitre_technique.clone(),
                severity: parse_rule_severity(&rule.severity),
            };
            if best
                .as_ref()
                .is_none_or(|cur| candidate.severity > cur.severity)
            {
                best = Some(candidate);
            }
        }
        best
    }
}

const KNOWN_RULE_EVENT_TYPES: &[&str] = &[
    "endpoint:process_creation",
    "endpoint:self_tamper",
    "endpoint:privilege_change",
    "endpoint:network_connect",
    "endpoint:c2_beaconing",
    "endpoint:module_load",
    "endpoint:file_tamper",
    "endpoint:new_service",
    "endpoint:listen",
    "endpoint:bpf_load",
    "endpoint:mount",
    "endpoint:access_denied",
    "endpoint:self_degraded",
    "endpoint:persistence_chain",
    "endpoint:sensitive_file_observed",
    "endpoint:network_intel",
];

fn validate_custom_rule(rule: &CustomRule) -> anyhow::Result<()> {
    if validate_rule_severity(&rule.severity).is_none() {
        anyhow::bail!(
            "rule '{}' has invalid severity '{}' (expected info|low|medium|high|critical)",
            rule.id,
            rule.severity
        );
    }
    for et in &rule.event_types {
        if !KNOWN_RULE_EVENT_TYPES.contains(&et.as_str()) {
            anyhow::bail!("rule '{}' references unknown event_type '{}'", rule.id, et);
        }
    }
    let has_predicate = !rule.comm_in.is_empty()
        || rule.exe_prefix.as_deref().is_some_and(|s| !s.is_empty())
        || rule
            .cgroup_contains
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || rule.uid_equals.is_some()
        || !rule.dest_ports.is_empty()
        || !rule.cmdline_contains_all.is_empty()
        || !rule.cmdline_contains_any.is_empty();
    if !has_predicate {
        anyhow::bail!(
            "rule '{}' is vacuous (must specify at least one match predicate)",
            rule.id
        );
    }
    Ok(())
}

fn validate_rule_severity(s: &str) -> Option<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn parse_rule_severity(s: &str) -> Severity {
    validate_rule_severity(s).unwrap_or(Severity::Medium)
}

fn builtin_apt_rules() -> Vec<CustomRule> {
    vec![
        CustomRule {
            id: "WRD-101".to_string(),
            name: "Firewall Flush or Defense Disabling (iptables/nft/ufw)".to_string(),
            mitre_technique: "T1562.004".to_string(),
            severity: "critical".to_string(),
            event_types: vec!["endpoint:process_creation".to_string()],
            comm_in: vec![
                "iptables".to_string(),
                "ip6tables".to_string(),
                "nft".to_string(),
                "ufw".to_string(),
            ],
            exe_prefix: None,
            cmdline_contains_all: vec![],
            cmdline_contains_any: vec![
                " -f".to_string(),
                "--flush".to_string(),
                "flush ruleset".to_string(),
                "ufw disable".to_string(),
            ],
            cgroup_contains: None,
            uid_equals: None,
            dest_ports: vec![],
            enabled: true,
        },
        CustomRule {
            id: "WRD-102".to_string(),
            name: "SSH Private Key Archiving or Bulk Exfiltration Prep".to_string(),
            mitre_technique: "T1552.004".to_string(),
            severity: "high".to_string(),
            event_types: vec!["endpoint:process_creation".to_string()],
            comm_in: vec![
                "tar".to_string(),
                "zip".to_string(),
                "scp".to_string(),
                "rsync".to_string(),
            ],
            exe_prefix: None,
            cmdline_contains_all: vec![],
            cmdline_contains_any: vec![".ssh/id_".to_string(), "/etc/shadow".to_string()],
            cgroup_contains: None,
            uid_equals: None,
            dest_ports: vec![],
            enabled: true,
        },
        CustomRule {
            id: "WRD-103".to_string(),
            name: "System-Wide Dynamic Linker Preload Hijack (/etc/ld.so.preload)".to_string(),
            mitre_technique: "T1574.006".to_string(),
            severity: "critical".to_string(),
            event_types: vec!["endpoint:process_creation".to_string()],
            comm_in: vec![],
            exe_prefix: None,
            cmdline_contains_all: vec!["/etc/ld.so.preload".to_string()],
            cmdline_contains_any: vec![
                "echo".to_string(),
                "tee".to_string(),
                "cp ".to_string(),
                "mv ".to_string(),
            ],
            cgroup_contains: None,
            uid_equals: None,
            dest_ports: vec![],
            enabled: true,
        },
        CustomRule {
            id: "WRD-104".to_string(),
            name: "Kernel Module / eBPF Security Knob Weakening via sysctl".to_string(),
            mitre_technique: "T1562.001".to_string(),
            severity: "high".to_string(),
            event_types: vec!["endpoint:process_creation".to_string()],
            comm_in: vec!["sysctl".to_string()],
            exe_prefix: None,
            cmdline_contains_all: vec![],
            cmdline_contains_any: vec![
                "kernel.yama.ptrace_scope=0".to_string(),
                "kernel.kptr_restrict=0".to_string(),
                "kernel.unprivileged_bpf_disabled=0".to_string(),
                "kernel.randomize_va_space=0".to_string(),
            ],
            cgroup_contains: None,
            uid_equals: None,
            dest_ports: vec![],
            enabled: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(comm: &str, cmdline: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 333,
            ppid: 1,
            uid: 0,
            comm: comm.to_string(),
            exe: Some(format!("/usr/sbin/{comm}")),
            cmdline: Some(cmdline.to_string()),
            cgroup: Some("/system.slice/app.service".to_string()),
            starttime: Some(12),
        }
    }

    #[test]
    fn builtin_rules_catch_firewall_flush_and_sysctl_weakening() {
        let eng = CustomRuleEngine::with_builtin_pack();

        let fw = mk_proc("nft", "nft flush ruleset");
        let m1 = eng
            .evaluate(FindingType::ProcessCreation, &fw, None)
            .expect("nft flush ruleset must match WRD-101");
        assert_eq!(m1.rule_id, "WRD-101");
        assert_eq!(m1.severity, Severity::Critical);

        let sysctl = mk_proc("sysctl", "sysctl -w kernel.yama.ptrace_scope=0");
        let m2 = eng
            .evaluate(FindingType::ProcessCreation, &sysctl, None)
            .expect("ptrace_scope=0 must match WRD-104");
        assert_eq!(m2.rule_id, "WRD-104");
    }

    #[test]
    fn loads_custom_toml_rule_pack_without_recompilation() {
        let mut eng = CustomRuleEngine::with_builtin_pack();
        let toml_pack = r#"
            [[rules]]
            id = "CUSTOM-900"
            name = "Suspicious Redis CLI Dump"
            mitre_technique = "T1552"
            severity = "high"
            event_types = ["endpoint:process_creation"]
            comm_in = ["redis-cli"]
            cmdline_contains_all = ["config", "save"]
        "#;
        assert_eq!(eng.load_toml(toml_pack).unwrap(), 1);
        let p = mk_proc("redis-cli", "redis-cli CONFIG SET dir /var/www && save");
        let m = eng
            .evaluate(FindingType::ProcessCreation, &p, None)
            .expect("custom TOML rule must fire");
        assert_eq!(m.rule_id, "CUSTOM-900");
        assert_eq!(m.severity, Severity::High);
    }

    #[test]
    fn transactional_rule_reload_preserves_prior_rules_on_failure() {
        let mut eng = CustomRuleEngine::with_builtin_pack();
        let toml = r#"
[[rules]]
id = "LOCAL-TX-1"
name = "tx test rule"
event_types = ["endpoint:process_creation"]
severity = "high"
mitre_technique = "T1059"
comm_in = ["txprobe"]
"#;
        eng.load_toml(toml).expect("seed custom rule");
        let p = mk_proc("txprobe", "txprobe --run");
        assert!(eng
            .evaluate(FindingType::ProcessCreation, &p, None)
            .is_some());

        let (_, errs) = eng.reload_from_paths(&["/nonexistent/warden-bad-rules.toml".to_string()]);
        assert!(!errs.is_empty());
        // Prior custom rule MUST remain active after failed reload
        assert!(eng
            .evaluate(FindingType::ProcessCreation, &p, None)
            .is_some());
    }
}

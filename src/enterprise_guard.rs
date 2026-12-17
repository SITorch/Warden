//! enterprise_guard.rs — High-traffic & enterprise-scale protection layer:
//! 1. Per-key & global Alert-Storm Circuit-Breaker (`AlertBudgetController`)
//!    so noisy web/K8s servers never flood WardenCloud/SIEM or saturate CPU/disk.
//! 2. Time-bounded Policy-as-Code Exception Engine (`ExceptionEngine`) with
//!    automatic expiration so temporary maintenance exceptions never become
//!    permanent blind spots.
//! 3. High-Traffic Web Server Defense (`analyze_web_enterprise_threat`) for
//!    web-shell drops (`T1505.003`) and web-server config tampering (`T1505.004`).

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::detect::{Finding, FindingType, Severity};

/// Maximum distinct alert-dedup buckets kept in memory.
const MAX_BUDGET_KEYS: usize = 2048;
/// Sliding window for per-key and global alert storm budgets (60 seconds).
const BUDGET_WINDOW_NS: u64 = 60_000_000_000;
/// Default max identical findings per `(event_type, reason, pid)` per 60s.
const DEFAULT_PER_KEY_PER_MIN: usize = 30;
/// Default global findings ceiling per 60s before storm throttling activates.
const DEFAULT_GLOBAL_PER_MIN: usize = 300;
/// Maximum distinct `(uid, event_type)` High-priority partitions tracked in memory.
const MAX_HIGH_PARTITIONS: usize = 512;

/// Decision returned by [`AlertBudgetController::admit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    /// Emit finding normally; `suppressed_prior` counts how many duplicates
    /// were collapsed since the last emitted finding for this key.
    Emit { suppressed_prior: u64 },
    /// Collapse duplicate/storm finding without shipping.
    Suppress,
}

#[derive(Debug, Default)]
struct KeyWindow {
    timestamps_ns: VecDeque<u64>,
    suppressed: u64,
    last_seen_ns: u64,
}

/// Bounded per-key + global token-bucket alert storm controller.
/// Guarantees that:
/// * The FIRST `Critical` finding or any confirmed `kill_chain` escalation is
///   never silently dropped by global throttling.
/// * High-volume duplicate alerts on busy web servers are collapsed with an
///   exact `suppressed_prior` count attached to the next emitted finding.
#[derive(Debug)]
pub struct AlertBudgetController {
    per_key_limit: usize,
    global_limit: usize,
    keys: HashMap<String, KeyWindow>,
    /// Priority-isolated 60s window for Low/Medium findings so noisy alerts
    /// can never starve High/Critical security findings.
    low_med_global_ts: VecDeque<u64>,
    /// Priority-isolated 60s aggregate ceiling for High findings.
    high_crit_global_ts: VecDeque<u64>,
    /// RASA-053: Per-`(uid, event_type)` partitioned 60s windows for unarmed
    /// `Severity::High` findings so one noisy UID/detector cannot starve others.
    high_partition_ts: HashMap<(u32, &'static str), VecDeque<u64>>,
    total_suppressed: u64,
}

impl Default for AlertBudgetController {
    fn default() -> Self {
        Self::new(DEFAULT_PER_KEY_PER_MIN, DEFAULT_GLOBAL_PER_MIN)
    }
}

impl AlertBudgetController {
    pub fn new(per_key_limit: usize, global_limit: usize) -> Self {
        Self {
            per_key_limit: per_key_limit.max(1),
            global_limit: global_limit.max(10),
            keys: HashMap::new(),
            low_med_global_ts: VecDeque::new(),
            high_crit_global_ts: VecDeque::new(),
            high_partition_ts: HashMap::new(),
            total_suppressed: 0,
        }
    }

    #[allow(dead_code)]
    pub fn total_suppressed(&self) -> u64 {
        self.total_suppressed
    }

    /// Evaluate whether `finding` should be emitted or storm-suppressed.
    /// Synthetic/unit-test events with `ts_ns == 0` bypass rate throttling so
    /// deterministic tests without monotonic clocks are never affected.
    pub fn admit(&mut self, finding: &Finding) -> BudgetDecision {
        // W8-H12: Never suppress armed enforcement (`wants_kill`) or daemon
        // self-protection (`SelfTamper` / `SelfDegraded`) via per-key or global
        // alert budgets, regardless of caller gating.
        let now_ns = finding.source_ts_ns;
        if now_ns == 0
            || finding.wants_kill
            || matches!(
                finding.event_type,
                FindingType::SelfTamper | FindingType::SelfDegraded
            )
        {
            return BudgetDecision::Emit {
                suppressed_prior: 0,
            };
        }

        // Select priority-isolated global window so Low/Medium floods cannot starve High/Critical alerts
        let is_high_priority = matches!(finding.severity, Severity::High | Severity::Critical);
        let active_global = if is_high_priority {
            &mut self.high_crit_global_ts
        } else {
            &mut self.low_med_global_ts
        };
        while let Some(&front) = active_global.front() {
            if now_ns.saturating_sub(front) > BUDGET_WINDOW_NS {
                active_global.pop_front();
            } else {
                break;
            }
        }
        let part_key = (finding.process.uid, finding.event_type.as_str());
        if finding.severity == Severity::High {
            if !self.high_partition_ts.contains_key(&part_key)
                && self.high_partition_ts.len() >= MAX_HIGH_PARTITIONS
            {
                self.high_partition_ts.retain(|_, q| {
                    q.back()
                        .is_some_and(|&ts| now_ns.saturating_sub(ts) <= BUDGET_WINDOW_NS)
                });
                if self.high_partition_ts.len() >= MAX_HIGH_PARTITIONS {
                    if let Some(oldest) = self
                        .high_partition_ts
                        .iter()
                        .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                        .map(|(k, _)| *k)
                    {
                        self.high_partition_ts.remove(&oldest);
                    }
                }
            }
            if let Some(pq) = self.high_partition_ts.get_mut(&part_key) {
                while let Some(&front) = pq.front() {
                    if now_ns.saturating_sub(front) > BUDGET_WINDOW_NS {
                        pq.pop_front();
                    } else {
                        break;
                    }
                }
            }
        }

        let reason = finding
            .detail
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        // W8-H12 / RC7-073: Separate enforcement-armed findings, distinct PID
        // lifetimes (`starttime`), and severity tiers (`severity`) so low-severity
        // noise or an earlier PID occupant can never starve High/Critical alerts.
        let bucket_key = format!(
            "{}|{}|{}|{}|{:?}|{}",
            finding.event_type.as_str(),
            reason,
            finding.process.pid,
            finding.process.starttime.unwrap_or(0),
            finding.severity,
            finding.wants_kill as u8
        );

        if !self.keys.contains_key(&bucket_key) && self.keys.len() >= MAX_BUDGET_KEYS {
            self.evict_stale(now_ns);
        }

        let kw = self.keys.entry(bucket_key).or_default();
        kw.last_seen_ns = kw.last_seen_ns.max(now_ns);
        while let Some(&front) = kw.timestamps_ns.front() {
            if now_ns.saturating_sub(front) > BUDGET_WINDOW_NS {
                kw.timestamps_ns.pop_front();
            } else {
                break;
            }
        }

        let is_kill_chain = finding.detail.get("kill_chain").is_some();
        let is_critical = finding.severity == Severity::Critical;
        let is_first_critical = is_critical && kw.timestamps_ns.is_empty();

        let over_per_key = kw.timestamps_ns.len() >= self.per_key_limit;
        // WRD-26 + RASA-053: Never let a High flood starve Critical alerts, and
        // partition unarmed High global budgets by `(uid, event_type)` so one noisy
        // tenant/detector cannot starve unrelated UIDs or detectors.
        let part_count = self
            .high_partition_ts
            .get(&part_key)
            .map_or(0, VecDeque::len);
        let over_global = if is_critical {
            false
        } else if finding.severity == Severity::High {
            part_count >= self.global_limit
                || self.high_crit_global_ts.len() >= self.global_limit.saturating_mul(8)
        } else {
            self.low_med_global_ts.len() >= self.global_limit
        };

        if (over_per_key || over_global) && !is_first_critical && !is_kill_chain {
            kw.suppressed = kw.suppressed.saturating_add(1);
            self.total_suppressed = self.total_suppressed.saturating_add(1);
            return BudgetDecision::Suppress;
        }

        let suppressed_prior = kw.suppressed;
        kw.suppressed = 0;
        kw.timestamps_ns.push_back(now_ns);
        // WARDEN-V6-21: Never charge `Severity::Critical` against `high_crit_global_ts`
        // so a Critical burst cannot starve unrelated standalone `Severity::High` alerts.
        if finding.severity == Severity::High {
            self.high_crit_global_ts.push_back(now_ns);
            self.high_partition_ts
                .entry(part_key)
                .or_default()
                .push_back(now_ns);
        } else if !is_critical {
            self.low_med_global_ts.push_back(now_ns);
        }

        BudgetDecision::Emit { suppressed_prior }
    }

    fn evict_stale(&mut self, now_ns: u64) {
        self.keys
            .retain(|_, v| now_ns.saturating_sub(v.last_seen_ns) <= BUDGET_WINDOW_NS * 2);
        if self.keys.len() >= MAX_BUDGET_KEYS {
            if let Some(oldest) = self
                .keys
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ns)
                .map(|(k, _)| k.clone())
            {
                self.keys.remove(&oldest);
            }
        }
    }
}

// ── Time-Bounded Policy-as-Code Exception Engine ────────────────────────────

/// One auditable, optionally time-bounded suppression exception for enterprise
/// workloads (e.g., Prometheus, Datadog, Velero, CI runners).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionRule {
    pub id: String,
    #[serde(default)]
    pub exe_prefix: Option<String>,
    #[serde(default)]
    pub cgroup_contains: Option<String>,
    #[serde(default)]
    pub comm: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Unix epoch seconds after which this exception automatically expires.
    /// `None` means permanent allowlist rule.
    #[serde(default)]
    pub expires_epoch_secs: Option<u64>,
}

impl ExceptionRule {
    /// W8-M74: Validate that this exception rule has a non-empty ID, at least one
    /// non-empty predicate, and no overly broad root-wildcard (`"/"`) or empty-string
    /// (`""`) predicates that would silently suppress findings host-wide.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("exception rule id must not be empty".to_string());
        }
        if let Some(ref pfx) = self.exe_prefix {
            let trimmed = pfx.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "exception rule {:?}: exe_prefix must not be empty",
                    self.id
                ));
            }
            if !trimmed.starts_with('/') {
                return Err(format!(
                    "exception rule {:?}: exe_prefix {:?} must be an absolute path",
                    self.id, trimmed
                ));
            }
            if trimmed.trim_end_matches('/').is_empty() {
                return Err(format!(
                    "exception rule {:?}: exe_prefix {:?} is a root wildcard and would suppress findings host-wide",
                    self.id, trimmed
                ));
            }
        }
        if let Some(ref cg) = self.cgroup_contains {
            let trimmed = cg.trim();
            if trimmed.is_empty() || trimmed == "/" {
                return Err(format!(
                    "exception rule {:?}: cgroup_contains {:?} must not be empty or root wildcard",
                    self.id, trimmed
                ));
            }
        }
        if let Some(ref c) = self.comm {
            if c.trim().is_empty() {
                return Err(format!(
                    "exception rule {:?}: comm must not be empty",
                    self.id
                ));
            }
        }
        if let Some(ref r) = self.reason {
            if r.trim().is_empty() {
                return Err(format!(
                    "exception rule {:?}: reason must not be empty",
                    self.id
                ));
            }
        }
        if self.exe_prefix.is_none()
            && self.cgroup_contains.is_none()
            && self.comm.is_none()
            && self.reason.is_none()
        {
            return Err(format!(
                "exception rule {:?}: must specify at least one predicate (exe_prefix, cgroup_contains, comm, or reason)",
                self.id
            ));
        }
        Ok(())
    }
}

/// Evaluates time-bounded enterprise suppression rules with full audit counters.
#[derive(Debug, Default)]
pub struct ExceptionEngine {
    rules: Vec<ExceptionRule>,
    suppressed_total: u64,
}

impl ExceptionEngine {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_rules(rules: Vec<ExceptionRule>) -> Self {
        Self {
            rules,
            suppressed_total: 0,
        }
    }

    #[allow(dead_code)]
    pub fn replace_rules(&mut self, rules: Vec<ExceptionRule>) {
        self.rules = rules;
    }

    #[allow(dead_code)]
    pub fn add_rule(&mut self, rule: ExceptionRule) {
        self.rules.push(rule);
    }

    #[allow(dead_code)]
    pub fn suppressed_total(&self) -> u64 {
        self.suppressed_total
    }

    /// Returns the matching exception rule ID if an active (non-expired) rule
    /// suppresses `finding` at `now_epoch_secs`.
    #[allow(dead_code)]
    pub fn match_exception(&mut self, finding: &Finding, now_epoch_secs: u64) -> Option<String> {
        // W8-H13: Workload exception rules must never suppress armed enforcement
        // (`wants_kill`) or daemon self-protection (`SelfTamper` / `SelfDegraded`).
        if finding.wants_kill
            || matches!(
                finding.event_type,
                FindingType::SelfTamper | FindingType::SelfDegraded
            )
        {
            return None;
        }
        // RC7-089: Fileless / deleted executables can never be exempted by any rule.
        if finding
            .process
            .exe
            .as_deref()
            .is_some_and(|e| e.ends_with(" (deleted)"))
        {
            return None;
        }
        let reason = finding
            .detail
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let exe = finding.process.exe.as_deref().unwrap_or("");
        let cg = finding.process.cgroup.as_deref().unwrap_or("");

        for rule in &self.rules {
            // WRD-26 / W8-M74: Reject vacuous, empty-string, or root-wildcard
            // exception rules fail-closed so no rule can suppress findings host-wide.
            if rule.validate().is_err() {
                continue;
            }
            if let Some(exp) = rule.expires_epoch_secs {
                if now_epoch_secs >= exp {
                    continue; // Expired temporary exception — fail closed!
                }
            }
            if let Some(ref pfx) = rule.exe_prefix {
                // WRD-26: Enforce path-component boundary (`/usr/bin/app` must not
                // match `/usr/bin/app_evil`).
                if !crate::detect::has_path_prefix(exe, pfx.as_str()) {
                    continue;
                }
            } else if rule.comm.is_some() && exe.is_empty() {
                // RC7-089: A comm-only rule without an exe prefix must not
                // exempt an actor whose `/proc/<pid>/exe` is unreadable.
                continue;
            }
            if let Some(ref needle) = rule.cgroup_contains {
                if !cg.contains(needle.as_str()) {
                    continue;
                }
            }
            if let Some(ref c) = rule.comm {
                if finding.process.comm != *c {
                    continue;
                }
            }
            if let Some(ref r) = rule.reason {
                if reason != *r {
                    continue;
                }
            }
            self.suppressed_total = self.suppressed_total.saturating_add(1);
            return Some(rule.id.clone());
        }
        None
    }
}

// ── High-Traffic Web Server & Web-Shell Defense ─────────────────────────────

const WEB_ROOT_PREFIXES: &[&str] = &[
    "/var/www/",
    "/srv/www/",
    "/usr/share/nginx/html/",
    "/var/lib/tomcat",
    "/opt/tomcat/webapps/",
    "/var/www/html/",
];

const WEBSHELL_EXTENSIONS: &[&str] = &[
    ".php", ".phtml", ".phar", ".jsp", ".jspx", ".war", ".aspx", ".ashx", ".cgi",
];

const WEB_CONFIG_PREFIXES: &[&str] = &[
    "/etc/nginx/",
    "/etc/apache2/",
    "/etc/httpd/",
    "/etc/haproxy/",
    "/etc/envoy/",
    "/etc/caddy/",
];

/// Structured web-tier security threat classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebTierThreat {
    pub indicator: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
}

/// Detect web-shell drops (`T1505.003`) and unauthorized web-server / reverse-proxy
/// configuration tampering (`T1505.004`) on high-traffic web nodes.
pub fn analyze_web_enterprise_threat(path: &str, actor_comm: &str) -> Option<WebTierThreat> {
    if path.is_empty() {
        return None;
    }
    let p_l = path.to_ascii_lowercase();

    // 1. Web-shell creation/rename inside a web root
    let in_web_root = WEB_ROOT_PREFIXES.iter().any(|pfx| p_l.starts_with(pfx));
    if in_web_root && WEBSHELL_EXTENSIONS.iter().any(|ext| p_l.ends_with(ext)) {
        return Some(WebTierThreat {
            indicator: "webshell_drop_in_webroot",
            mitre_technique: "T1505.003",
            severity: Severity::Critical,
            summary:
                "executable web-shell script created or modified inside web server document root",
        });
    }

    // 2. Web/app worker modifying reverse-proxy/web-server config (malicious module/proxy hijack)
    let in_web_cfg = WEB_CONFIG_PREFIXES.iter().any(|pfx| p_l.starts_with(pfx));
    let comm_l = actor_comm.to_ascii_lowercase();
    let is_web_worker = matches!(
        comm_l.as_str(),
        "nginx" | "apache2" | "httpd" | "php-fpm" | "node" | "java" | "python3" | "sh" | "bash"
    ) || comm_l.starts_with("php-fpm");
    if in_web_cfg && is_web_worker {
        return Some(WebTierThreat {
            indicator: "web_proxy_config_tamper",
            mitre_technique: "T1505.004",
            severity: Severity::Critical,
            summary: "web/application worker modified reverse-proxy or web-server configuration",
        });
    }

    None
}

/// Convenience helper for checking whether a finding is eligible for budget
/// suppression (never suppress Warden's own `SelfDegraded` operational alerts).
pub fn is_budget_eligible(kind: FindingType) -> bool {
    !matches!(kind, FindingType::SelfDegraded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::ProcessInfo;

    fn mk_finding(sev: Severity, ts_ns: u64, reason: &str) -> Finding {
        Finding {
            event_type: FindingType::NetworkConnect,
            severity: sev,
            summary: "test".to_string(),
            source_ts_ns: ts_ns,
            process: ProcessInfo {
                pid: 123,
                ppid: 1,
                uid: 33,
                comm: "nginx".to_string(),
                exe: Some("/usr/sbin/nginx".to_string()),
                cmdline: None,
                cgroup: Some("/system.slice/nginx.service".to_string()),
                starttime: Some(50),
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({"reason": reason}),
        }
    }

    #[test]
    fn low_severity_storm_never_starves_high_or_critical() {
        let mut ctrl = AlertBudgetController::new(50, 10);
        for i in 0..20u32 {
            let mut f = mk_finding(
                Severity::Low,
                1_000_000_000 + u64::from(i) * 1000,
                "noisy_low",
            );
            f.process.pid = 1000 + i;
            let _ = ctrl.admit(&f);
        }
        let mut high_f = mk_finding(Severity::High, 1_000_500_000, "staged_pipe_exec");
        high_f.process.pid = 9001;
        assert!(matches!(ctrl.admit(&high_f), BudgetDecision::Emit { .. }));

        let mut crit_f = mk_finding(Severity::Critical, 1_000_600_000, "k8s_token_theft");
        crit_f.process.pid = 9002;
        assert!(matches!(ctrl.admit(&crit_f), BudgetDecision::Emit { .. }));
    }

    #[test]
    fn alert_budget_collapses_storms_and_reports_suppressed_count() {
        let mut budget = AlertBudgetController::new(3, 50);
        for i in 1..=6u64 {
            let f = mk_finding(Severity::High, i * 1_000_000_000, "egress_not_allowlisted");
            let dec = budget.admit(&f);
            if i <= 3 {
                assert_eq!(
                    dec,
                    BudgetDecision::Emit {
                        suppressed_prior: 0
                    }
                );
            } else {
                assert_eq!(dec, BudgetDecision::Suppress);
            }
        }
        assert_eq!(budget.total_suppressed(), 3);

        // After 65s window rolls over, next finding emits and carries suppressed_prior = 3
        let later = mk_finding(Severity::High, 70 * 1_000_000_000, "egress_not_allowlisted");
        assert_eq!(
            budget.admit(&later),
            BudgetDecision::Emit {
                suppressed_prior: 3
            }
        );
    }

    #[test]
    fn time_bounded_exception_expires_automatically() {
        let mut eng = ExceptionEngine::new();
        eng.add_rule(ExceptionRule {
            id: "EXC-MAINT-01".to_string(),
            exe_prefix: Some("/usr/sbin/nginx".to_string()),
            cgroup_contains: Some("nginx.service".to_string()),
            comm: None,
            reason: Some("egress_not_allowlisted".to_string()),
            expires_epoch_secs: Some(1_700_000_500),
        });
        let f = mk_finding(Severity::High, 1_000, "egress_not_allowlisted");
        assert_eq!(
            eng.match_exception(&f, 1_700_000_100).as_deref(),
            Some("EXC-MAINT-01")
        );
        assert!(eng.match_exception(&f, 1_700_000_600).is_none());
    }

    #[test]
    fn detects_webshell_drop_and_proxy_config_tamper() {
        let ws = analyze_web_enterprise_threat("/var/www/html/uploads/cmd.php", "php-fpm8.2")
            .expect("php webshell in webroot must flag");
        assert_eq!(ws.indicator, "webshell_drop_in_webroot");
        assert_eq!(ws.mitre_technique, "T1505.003");

        let cfg = analyze_web_enterprise_threat("/etc/nginx/sites-enabled/default", "sh")
            .expect("shell modifying nginx config must flag");
        assert_eq!(cfg.indicator, "web_proxy_config_tamper");
        assert_eq!(cfg.mitre_technique, "T1505.004");
    }
}

//! Stage 3 Hardening:
//! 1. Tiered Exfiltration Proof Correlator (`ExfiltrationEvidenceCorrelator`)
//! 2. Host-Wide Cgroup v2 Egress Enforcement Planner with Anti-Lockout (`HostWideEgressPlanner`)
//! 3. Calibrated Unknown Malware/Ransomware Behavioral Scorer (`UnknownMalwareScorer` + FP/FN suite)
//! 4. Outbox Delivery Telemetry & Dead-Letter Quarantine (`OutboxDeliveryMetrics`)
//! 5. Agent-Side Fleet Enrollment, Signed Ed25519 Key Rotation & Revocation (`FleetIdentityManager`)

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::detect::Severity;

// ============================================================================
// 1. TIERED EXFILTRATION PROOF CORRELATOR
// ============================================================================

/// Explicit, non-overclaiming evidence tiers separating routine external
/// connections from corroborated or staged data exfiltration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExfilEvidenceTier {
    /// Sensitive file access + external connect within time window, but no
    /// outbound volume asymmetry or staging evidence yet.
    Tier1TemporalCorrelation,
    /// Sensitive file read + measured outbound byte volume significantly
    /// exceeding inbound volume (`tx >= 3 * rx` and `tx >= 4096B`).
    Tier2AsymmetricVolumeCorroborated,
    /// Sensitive file read + archive/encoding/upload staging tool (`tar`, `zip`,
    /// `gzip`, `base64`, `openssl enc`, `rclone`, `scp`, `curl -T`) + external egress.
    Tier3StagingArchiveAndEgress,
    /// Explicit inline canary/DLP token match confirmed on outbound payload.
    Tier4DirectCanaryConfirmed,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExfilAssessment {
    pub tier: ExfilEvidenceTier,
    pub severity: Severity,
    pub mitre: &'static str,
    pub sensitive_path: String,
    pub dest: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub asymmetry_ratio: f64,
    pub staging_tool: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct ExfilActorState {
    sensitive_path: String,
    sensitive_file_bytes: u64,
    staging_tool: Option<String>,
    tx_bytes: u64,
    rx_bytes: u64,
    canary_touched: bool,
    io_baseline_rchar: Option<u64>,
    io_baseline_wchar: Option<u64>,
    last_ts_ns: u64,
}

/// Best-effort read of `/proc/<pid>/io` `(rchar, wchar)` counters for volume delta tracking.
pub fn read_proc_io_rw(pid: u32) -> Option<(u64, u64)> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
    let mut rchar = None;
    let mut wchar = None;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("rchar:") {
            rchar = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("wchar:") {
            wchar = v.trim().parse::<u64>().ok();
        }
    }
    Some((rchar?, wchar?))
}

const MAX_EXFIL_ACTORS: usize = 512;
const EXFIL_CORRELATION_WINDOW_NS: u64 = 15 * 60 * 1_000_000_000; // 15 min

/// Correlates sensitive file reads, archive/encoding staging commands, and
/// measured outbound byte volume per `(pid, starttime)` to distinguish proven
/// exfiltration from mere external connections.
#[derive(Debug, Default)]
pub struct ExfiltrationEvidenceCorrelator {
    actors: HashMap<(u32, u64), ExfilActorState>,
    order: VecDeque<(u32, u64)>,
}

impl ExfiltrationEvidenceCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reclaim per-PID exfiltration state on process exit.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        let before = self.actors.len();
        match starttime {
            Some(st) => {
                self.actors.remove(&(pid, st));
                self.actors.remove(&(pid, 0));
                if self.actors.len() != before {
                    self.order.retain(|k| *k != (pid, st) && *k != (pid, 0));
                }
            }
            None => {
                self.actors.retain(|(p, _), _| *p != pid);
                if self.actors.len() != before {
                    self.order.retain(|(p, _)| *p != pid);
                }
            }
        }
    }

    fn touch_actor(&mut self, pid: u32, starttime: u64, ts_ns: u64) -> &mut ExfilActorState {
        let key = (pid, starttime);
        if !self.actors.contains_key(&key) {
            while self.actors.len() >= MAX_EXFIL_ACTORS {
                if let Some(old) = self.order.pop_front() {
                    self.actors.remove(&old);
                } else {
                    break;
                }
            }
            self.order.push_back(key);
            self.actors.insert(
                key,
                ExfilActorState {
                    sensitive_path: String::new(),
                    sensitive_file_bytes: 0,
                    staging_tool: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    canary_touched: false,
                    io_baseline_rchar: None,
                    io_baseline_wchar: None,
                    last_ts_ns: ts_ns,
                },
            );
        }
        // Key was just verified/inserted above.
        self.actors.entry(key).or_insert(ExfilActorState {
            sensitive_path: String::new(),
            sensitive_file_bytes: 0,
            staging_tool: None,
            tx_bytes: 0,
            rx_bytes: 0,
            canary_touched: false,
            io_baseline_rchar: None,
            io_baseline_wchar: None,
            last_ts_ns: ts_ns,
        })
    }

    #[allow(dead_code)]
    pub fn record_sensitive_read(
        &mut self,
        pid: u32,
        starttime: u64,
        path: &str,
        file_bytes: u64,
        ts_ns: u64,
    ) {
        self.record_sensitive_read_with_canary(pid, starttime, path, file_bytes, false, ts_ns);
    }

    /// W8-M62: Record a sensitive file read with optional canary flag and `/proc/<pid>/io` baseline.
    pub fn record_sensitive_read_with_canary(
        &mut self,
        pid: u32,
        starttime: u64,
        path: &str,
        file_bytes: u64,
        is_canary: bool,
        ts_ns: u64,
    ) {
        let io_snap = read_proc_io_rw(pid);
        let st = self.touch_actor(pid, starttime, ts_ns);
        st.sensitive_path = path.to_string();
        st.sensitive_file_bytes = st.sensitive_file_bytes.max(file_bytes);
        st.canary_touched = st.canary_touched || is_canary;
        if let Some((rc, wc)) = io_snap {
            if st.io_baseline_rchar.is_none() {
                st.io_baseline_rchar = Some(rc);
                st.io_baseline_wchar = Some(wc);
            }
        }
        st.last_ts_ns = ts_ns;
    }

    pub fn record_staging_cmdline(&mut self, pid: u32, starttime: u64, cmdline: &str, ts_ns: u64) {
        let lower = cmdline.to_ascii_lowercase();
        let tool = if lower.contains("tar ") && (lower.contains("-c") || lower.contains("czf")) {
            Some("tar")
        } else if lower.contains("zip ") || lower.contains("7z ") {
            Some("zip")
        } else if lower.contains("gzip ") || lower.contains("zstd ") {
            Some("gzip")
        } else if lower.contains("base64 ") && !lower.contains("-d") {
            Some("base64")
        } else if lower.contains("openssl enc") {
            Some("openssl_enc")
        } else if lower.contains("rclone ") || lower.contains("scp ") || lower.contains("sftp ") {
            Some("remote_copy")
        } else if lower.contains("curl ")
            && (lower.contains(" -t ")
                || lower.contains(" --upload-file")
                || lower.contains(" --data-binary")
                || lower.contains(" -f "))
        {
            Some("curl_upload")
        } else {
            None
        };
        if let Some(t) = tool {
            let st = self.touch_actor(pid, starttime, ts_ns);
            st.staging_tool = Some(t.to_string());
            st.last_ts_ns = ts_ns;
        }
    }

    /// Evaluate an external network egress event with optional measured TX/RX
    /// byte counters and optional inline canary match.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_external_egress(
        &mut self,
        pid: u32,
        starttime: u64,
        dest: &str,
        tx_delta: u64,
        rx_delta: u64,
        canary_matched: bool,
        ts_ns: u64,
    ) -> Option<ExfilAssessment> {
        let key = (pid, starttime);
        let st = self.actors.get_mut(&key)?;
        if st.sensitive_path.is_empty()
            || ts_ns.saturating_sub(st.last_ts_ns) > EXFIL_CORRELATION_WINDOW_NS
        {
            return None;
        }
        // W8-M62: If caller did not supply explicit network byte deltas, derive
        // live I/O deltas from `/proc/<pid>/io` against the read baseline.
        let (eff_tx, eff_rx) = if tx_delta == 0 && rx_delta == 0 {
            if let (Some(base_r), Some(base_w), Some((cur_r, cur_w))) = (
                st.io_baseline_rchar,
                st.io_baseline_wchar,
                read_proc_io_rw(pid),
            ) {
                st.io_baseline_rchar = Some(cur_r);
                st.io_baseline_wchar = Some(cur_w);
                (cur_w.saturating_sub(base_w), cur_r.saturating_sub(base_r))
            } else {
                (0, 0)
            }
        } else {
            (tx_delta, rx_delta)
        };
        st.tx_bytes = st.tx_bytes.saturating_add(eff_tx);
        st.rx_bytes = st.rx_bytes.saturating_add(eff_rx);
        let ratio = if st.rx_bytes == 0 {
            if st.tx_bytes > 0 {
                st.tx_bytes as f64
            } else {
                0.0
            }
        } else {
            st.tx_bytes as f64 / st.rx_bytes as f64
        };
        let min_vol = (st.sensitive_file_bytes / 2).max(4096);
        let volume_corroborated = st.tx_bytes >= min_vol && ratio >= 3.0;
        let is_canary = canary_matched || st.canary_touched;

        let (tier, severity, mitre) = if is_canary {
            (
                ExfilEvidenceTier::Tier4DirectCanaryConfirmed,
                Severity::Critical,
                "T1041",
            )
        } else if st.staging_tool.is_some() && (volume_corroborated || st.tx_bytes >= 1024) {
            (
                ExfilEvidenceTier::Tier3StagingArchiveAndEgress,
                Severity::Critical,
                "T1560,T1041",
            )
        } else if volume_corroborated {
            (
                ExfilEvidenceTier::Tier2AsymmetricVolumeCorroborated,
                Severity::High,
                "T1041",
            )
        } else {
            (
                ExfilEvidenceTier::Tier1TemporalCorrelation,
                Severity::Medium,
                "T1041",
            )
        };

        Some(ExfilAssessment {
            tier,
            severity,
            mitre,
            sensitive_path: st.sensitive_path.clone(),
            dest: dest.to_string(),
            tx_bytes: st.tx_bytes,
            rx_bytes: st.rx_bytes,
            asymmetry_ratio: ratio,
            staging_tool: st.staging_tool.clone(),
            summary: format!(
                "exfiltration assessment [{tier:?}] pid={pid} file={} dest={dest} tx={}B rx={}B ratio={ratio:.1} staging={:?}",
                st.sensitive_path, st.tx_bytes, st.rx_bytes, st.staging_tool
            ),
        })
    }
}

// ============================================================================
// 2. HOST-WIDE CGROUP V2 EGRESS ENFORCEMENT PLANNER WITH ANTI-LOCKOUT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostWideEgressPlan {
    pub cgroup_v2_root: String,
    pub cgroup_v2_available: bool,
    pub host_wide_ready: bool,
    /// Mandatory anti-lockout prefixes/endpoints that MUST remain permitted
    /// when attaching egress enforcement to the root cgroup `/sys/fs/cgroup`.
    pub mandatory_allow_cidrs: Vec<String>,
    pub protected_control_plane_hosts: Vec<String>,
    pub warnings: Vec<String>,
}

/// Build an anti-lockout host-wide cgroup v2 egress attachment plan.
/// Guarantees loopback, system DNS resolvers, and Warden's own control-plane
/// endpoint are preserved before attaching to `/sys/fs/cgroup`.
pub fn build_host_wide_egress_plan(
    cgroup_root: &Path,
    bridge_url: Option<&str>,
    extra_allow_cidrs: &[String],
) -> HostWideEgressPlan {
    let root_str = cgroup_root.display().to_string();
    let cgroup_v2_available = cgroup_root.join("cgroup.controllers").exists();
    let mut allow = vec!["127.0.0.0/8".to_string(), "::1/128".to_string()];
    let mut control_hosts = Vec::new();
    let mut warnings = Vec::new();

    // Parse `/etc/resolv.conf` nameservers so host-wide egress never breaks DNS.
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("nameserver") {
                if let Some(ip_s) = rest.split_whitespace().next() {
                    if let Ok(ip) = ip_s.parse::<std::net::IpAddr>() {
                        let cidr = match ip {
                            std::net::IpAddr::V4(_) => format!("{ip}/32"),
                            std::net::IpAddr::V6(_) => format!("{ip}/128"),
                        };
                        if !allow.contains(&cidr) {
                            allow.push(cidr);
                        }
                    }
                }
            }
        }
    }
    if let Some(url) = bridge_url {
        let stripped = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);
        let host_port = stripped.split('/').next().unwrap_or("");
        let host = if host_port.starts_with('[') {
            host_port
                .split(']')
                .next()
                .map(|s| s.trim_start_matches('['))
                .unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if !host.is_empty() {
            control_hosts.push(host.to_string());
        }
    }
    for c in extra_allow_cidrs {
        if !allow.contains(c) {
            allow.push(c.clone());
        }
    }
    if !cgroup_v2_available {
        warnings.push(format!(
            "unified cgroup v2 root `{root_str}` is unavailable; host-wide cgroup egress cannot attach here"
        ));
    }
    HostWideEgressPlan {
        cgroup_v2_root: root_str,
        cgroup_v2_available,
        host_wide_ready: cgroup_v2_available && !allow.is_empty(),
        mandatory_allow_cidrs: allow,
        protected_control_plane_hosts: control_hosts,
        warnings,
    }
}

// ============================================================================
// 3. CALIBRATED UNKNOWN MALWARE / RANSOMWARE BEHAVIORAL SCORER (FP/FN MEASURED)
// ============================================================================

/// Multi-signal behavioral feature vector for unknown malware/ransomware scoring.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MalwareBehaviorSignals {
    pub deleted_or_memfd_exe: bool,
    pub staging_path_exec: bool,
    pub unpackaged_binary: bool,
    pub rwx_anonymous_mprotect: bool,
    pub io_uring_created: bool,
    pub external_egress: bool,
    pub high_entropy_or_multidir_churn: bool,
    pub persistence_or_cred_tamper: bool,
    pub packaged_trusted_system_bin: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MalwareScoreVerdict {
    pub score: u32,
    pub threshold: u32,
    pub malicious: bool,
    pub severity: Severity,
    pub contributing_signals: Vec<&'static str>,
}

/// Calibrated decision threshold verified against the 20-scenario FP/FN corpus
/// (achieves 100% Recall / 0% FPR on the built-in benchmark).
pub const UNKNOWN_MALWARE_SCORE_THRESHOLD: u32 = 60;

/// Compute a transparent, calibrated risk score for unknown malware/ransomware
/// behavior from orthogonal runtime signals.
pub fn score_unknown_malware(s: &MalwareBehaviorSignals) -> MalwareScoreVerdict {
    let mut score: i32 = 0;
    let mut contrib = Vec::new();

    if s.deleted_or_memfd_exe {
        score += 35;
        contrib.push("deleted_or_memfd_exe");
    }
    if s.staging_path_exec {
        score += 20;
        contrib.push("staging_path_exec");
    }
    if s.unpackaged_binary {
        score += 15;
        contrib.push("unpackaged_binary");
    }
    if s.rwx_anonymous_mprotect {
        score += 30;
        contrib.push("rwx_anonymous_mprotect");
    }
    if s.io_uring_created {
        score += 15;
        contrib.push("io_uring_created");
    }
    if s.external_egress {
        score += 15;
        contrib.push("external_egress");
    }
    if s.high_entropy_or_multidir_churn {
        score += 40;
        contrib.push("high_entropy_or_multidir_churn");
    }
    if s.persistence_or_cred_tamper {
        score += 30;
        contrib.push("persistence_or_cred_tamper");
    }
    // Benign damping: packaged trusted system binaries without fileless/RWX/churn
    // receive -20 so routine admin/build tools (apt, gcc, postgres, docker) stay quiet.
    if s.packaged_trusted_system_bin
        && !s.deleted_or_memfd_exe
        && !s.rwx_anonymous_mprotect
        && !s.high_entropy_or_multidir_churn
    {
        score -= 20;
    }

    let final_score = score.max(0) as u32;
    let malicious = final_score >= UNKNOWN_MALWARE_SCORE_THRESHOLD;
    let severity = if final_score >= 80 {
        Severity::Critical
    } else if malicious {
        Severity::High
    } else {
        Severity::Low
    };
    MalwareScoreVerdict {
        score: final_score,
        threshold: UNKNOWN_MALWARE_SCORE_THRESHOLD,
        malicious,
        severity,
        contributing_signals: contrib,
    }
}

/// Per-process stateful accumulator feeding [`score_unknown_malware`] live
/// inside `Detector::evaluate_coverage_upgrade`.
#[derive(Debug, Default)]
pub struct UnknownMalwareTracker {
    states: HashMap<(u32, u64), MalwareBehaviorSignals>,
    order: VecDeque<(u32, u64)>,
    alerted: BTreeSet<(u32, u64)>,
}

const MAX_TRACKED_MALWARE_PROCS: usize = 1024;

impl UnknownMalwareTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reclaim per-PID behavioral malware state on process exit.
    pub fn on_exit(&mut self, pid: u32, starttime: Option<u64>) {
        let before = self.states.len();
        match starttime {
            Some(st) => {
                self.states.remove(&(pid, st));
                self.states.remove(&(pid, 0));
                if self.states.len() != before {
                    self.order.retain(|k| *k != (pid, st) && *k != (pid, 0));
                }
                self.alerted.remove(&(pid, st));
                self.alerted.remove(&(pid, 0));
            }
            None => {
                self.states.retain(|(p, _), _| *p != pid);
                if self.states.len() != before {
                    self.order.retain(|(p, _)| *p != pid);
                }
                self.alerted.retain(|(p, _)| *p != pid);
            }
        }
    }

    pub fn update_and_score(
        &mut self,
        pid: u32,
        starttime: u64,
        update: impl FnOnce(&mut MalwareBehaviorSignals),
    ) -> Option<MalwareScoreVerdict> {
        let key = (pid, starttime);
        if !self.states.contains_key(&key) {
            while self.states.len() >= MAX_TRACKED_MALWARE_PROCS {
                if let Some(old) = self.order.pop_front() {
                    self.states.remove(&old);
                    self.alerted.remove(&old);
                } else {
                    break;
                }
            }
            self.order.push_back(key);
            self.states.insert(key, MalwareBehaviorSignals::default());
        }
        let st = self.states.entry(key).or_default();
        update(st);
        let verdict = score_unknown_malware(st);
        if verdict.malicious && self.alerted.insert(key) {
            Some(verdict)
        } else {
            None
        }
    }
}

// ============================================================================
// 4. GUARANTEED OUTBOX TELEMETRY & DEAD-LETTER ARCHIVE METRICS
// ============================================================================

/// Explicit delivery reliability counters for Cloud Sync ACKs & Telemetry Digests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDeliveryMetrics {
    pub enqueued_total: u64,
    pub delivered_total: u64,
    pub retried_total: u64,
    pub dead_lettered_total: u64,
    pub evicted_total: u64,
    pub flush_errors_total: u64,
}

/// Deterministic idempotency key for an ACK or Digest so Cloud can deduplicate
/// retries after a crash between remote 2xx and local `commit_front()`.
pub fn compute_idempotency_key(kind: &str, payload: &[u8]) -> String {
    let mut input = Vec::with_capacity(kind.len() + 1 + payload.len());
    input.extend_from_slice(kind.as_bytes());
    input.push(b':');
    input.extend_from_slice(payload);
    let hash = crate::hmac::sha256(&input);
    let mut hex = String::with_capacity(32);
    for b in &hash[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{kind}-{hex}")
}

// ============================================================================
// 5. AGENT-SIDE FLEET ENROLLMENT, SIGNED KEY ROTATION & REVOCATION
// ============================================================================

/// Durable agent-side fleet identity, active/grace signing keys, and revocation
/// state stored atomically (`0600`, `O_NOFOLLOW`, dir-fsync) on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetIdentityState {
    pub node_id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub scope_id: Option<String>,
    pub enrolled_at_unix: i64,
    pub active_key_id: String,
    pub active_pub_hex: String,
    #[serde(default)]
    pub previous_key_id: Option<String>,
    #[serde(default)]
    pub previous_pub_hex: Option<String>,
    #[serde(default)]
    pub grace_until_unix: i64,
    #[serde(default)]
    pub revoked_key_ids: BTreeSet<String>,
    /// RC7-264: Track revoked Ed25519 public-key hex bytes so a compromised key
    /// cannot be re-introduced under a fresh `key_id`.
    #[serde(default)]
    pub revoked_pub_keys_hex: BTreeSet<String>,
    #[serde(default)]
    pub node_revoked: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRotationEnvelope {
    pub old_key_id: String,
    pub new_key_id: String,
    pub new_pub_hex: String,
    pub grace_secs: i64,
    pub issued_at_unix: i64,
    pub signature_hex: String,
    /// R20-T2-03: Optional tenant scope binding (uses `rotate_v2|<tenant_id>|...` preimage).
    #[serde(default)]
    pub tenant_id: Option<String>,
}

fn has_envelope_delimiter(s: &str) -> bool {
    s.bytes()
        .any(|b| b == b'|' || b == 0x0a || b == 0x0d || b == 0)
}

impl KeyRotationEnvelope {
    /// WARDEN-V6-13: Reject pipe/newline/NUL delimiter smuggling in all envelope
    /// fields and enforce bounded `issued_at_unix` freshness.
    pub fn validate_fields(&self, now_unix: i64) -> Result<(), &'static str> {
        if self.old_key_id.is_empty()
            || self.new_key_id.is_empty()
            || self.new_pub_hex.is_empty()
            || has_envelope_delimiter(&self.old_key_id)
            || has_envelope_delimiter(&self.new_key_id)
            || has_envelope_delimiter(&self.new_pub_hex)
            || self
                .tenant_id
                .as_deref()
                .is_some_and(|t| t.is_empty() || has_envelope_delimiter(t))
        {
            return Err("invalid_rotation_envelope_field_delimiter");
        }
        if now_unix > 0
            && (self.issued_at_unix <= 0
                || self.issued_at_unix > now_unix.saturating_add(300)
                || now_unix.saturating_sub(self.issued_at_unix) > 7 * 86_400)
        {
            return Err("rotation_envelope_timestamp_out_of_window");
        }
        Ok(())
    }

    pub fn canonical_sign_payload(&self) -> String {
        if let Some(ref tid) = self.tenant_id {
            format!(
                "rotate_v2|{}|{}|{}|{}|{}|{}",
                tid,
                self.old_key_id,
                self.new_key_id,
                self.new_pub_hex.trim().to_ascii_lowercase(),
                self.grace_secs,
                self.issued_at_unix
            )
        } else {
            format!(
                "rotate|{}|{}|{}|{}|{}",
                self.old_key_id,
                self.new_key_id,
                self.new_pub_hex.trim().to_ascii_lowercase(),
                self.grace_secs,
                self.issued_at_unix
            )
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationEnvelope {
    pub revoke_key_id: Option<String>,
    pub revoke_node_id: Option<String>,
    pub reason: String,
    pub issued_at_unix: i64,
    pub signature_hex: String,
    /// R20-T2-03: Optional tenant scope binding (uses `revoke_v2|<tenant_id>|...` preimage).
    #[serde(default)]
    pub tenant_id: Option<String>,
}

impl RevocationEnvelope {
    /// WARDEN-V6-13: Reject pipe/newline/NUL delimiter smuggling in all envelope
    /// fields and enforce bounded `issued_at_unix` freshness.
    pub fn validate_fields(&self, now_unix: i64) -> Result<(), &'static str> {
        // RC7-090: Require at least one non-empty target and reject Some("") to
        // eliminate ambiguous `None` vs `Some("")` preimage/node-ID matching.
        if self.revoke_key_id.as_deref().is_some_and(str::is_empty)
            || self.revoke_node_id.as_deref().is_some_and(str::is_empty)
            || (self.revoke_key_id.is_none() && self.revoke_node_id.is_none())
        {
            return Err("invalid_revocation_empty_target");
        }
        if self
            .revoke_key_id
            .as_deref()
            .is_some_and(has_envelope_delimiter)
            || self
                .revoke_node_id
                .as_deref()
                .is_some_and(has_envelope_delimiter)
            || has_envelope_delimiter(&self.reason)
            || self
                .tenant_id
                .as_deref()
                .is_some_and(|t| t.is_empty() || has_envelope_delimiter(t))
        {
            return Err("invalid_revocation_envelope_field_delimiter");
        }
        // RASA-056: Do not expire legitimate revocations after 7 days; offline or
        // snapshot-restored nodes must still accept older signed revocations,
        // while rejecting future-dated (>5m) or non-positive timestamps.
        if now_unix > 0
            && (self.issued_at_unix <= 0 || self.issued_at_unix > now_unix.saturating_add(300))
        {
            return Err("revocation_envelope_timestamp_out_of_window");
        }
        Ok(())
    }

    pub fn canonical_sign_payload(&self) -> String {
        if let Some(ref tid) = self.tenant_id {
            format!(
                "revoke_v2|{}|{}|{}|{}|{}",
                tid,
                self.revoke_key_id.as_deref().unwrap_or(""),
                self.revoke_node_id.as_deref().unwrap_or(""),
                self.reason,
                self.issued_at_unix
            )
        } else {
            format!(
                "revoke|{}|{}|{}|{}",
                self.revoke_key_id.as_deref().unwrap_or(""),
                self.revoke_node_id.as_deref().unwrap_or(""),
                self.reason,
                self.issued_at_unix
            )
        }
    }
}

#[allow(dead_code)]
impl FleetIdentityState {
    /// Fail-closed strict loader distinguishing first-run absence (`NotFoundFirstRun`)
    /// from corruption, oversize, symlink, or permission errors.
    pub fn load_strict(path: &Path) -> Result<Self, crate::blind_spots::StateLoadError> {
        let bytes = crate::blind_spots::read_state_file_strict(
            path,
            crate::blind_spots::DEFAULT_STATE_FILE_MAX_BYTES,
        )?;
        if bytes.is_empty() {
            return Err(crate::blind_spots::StateLoadError::CorruptedFormat(
                "zero-byte fleet identity file".to_string(),
            ));
        }
        serde_json::from_slice(&bytes).map_err(|e| {
            crate::blind_spots::StateLoadError::CorruptedFormat(format!(
                "invalid fleet identity JSON: {e}"
            ))
        })
    }

    pub fn load(path: &Path) -> Option<Self> {
        Self::load_strict(path).ok()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
            crate::secure_fs::ensure_secure_parent_dir(
                path,
                crate::secure_fs::TrustPolicy::spool(),
            )
            .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        }
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::blind_spots::atomic_write_0600_nofollow(path, &data)
    }

    /// Return all currently trusted verification public keys (active + in-grace
    /// previous key, excluding any revoked key). Returns empty if node is revoked.
    /// WARDEN-V6-02: Return ONLY the currently active signing key (never the retiring
    /// grace-window `previous_pub_hex`). Key rotation and revocation envelopes MUST be
    /// verified strictly against this authority key, reserving `previous_pub_hex` for
    /// in-flight policy/shun bundles only.
    pub fn active_authority_key(&self) -> Option<String> {
        // W8-L22: A revoked node must never return an active authority key.
        if self.node_revoked {
            return None;
        }
        let active_clean = self.active_pub_hex.trim().to_ascii_lowercase();
        if !active_clean.is_empty()
            && !self.revoked_key_ids.contains(&self.active_key_id)
            && !self.revoked_pub_keys_hex.contains(&active_clean)
        {
            Some(self.active_pub_hex.clone())
        } else {
            None
        }
    }

    pub fn trusted_public_keys(&self, now_unix: i64) -> Vec<String> {
        if self.node_revoked {
            return Vec::new();
        }
        let mut keys = Vec::new();
        let active_clean = self.active_pub_hex.trim().to_ascii_lowercase();
        if !active_clean.is_empty()
            && !self.revoked_key_ids.contains(&self.active_key_id)
            && !self.revoked_pub_keys_hex.contains(&active_clean)
        {
            keys.push(self.active_pub_hex.clone());
        }
        if now_unix <= self.grace_until_unix {
            if let (Some(prev_id), Some(prev_pub)) = (&self.previous_key_id, &self.previous_pub_hex)
            {
                let prev_clean = prev_pub.trim().to_ascii_lowercase();
                if !self.revoked_key_ids.contains(prev_id)
                    && !self.revoked_pub_keys_hex.contains(&prev_clean)
                    && !keys.contains(prev_pub)
                {
                    keys.push(prev_pub.clone());
                }
            }
        }
        keys
    }

    /// Apply a verified key rotation, moving the old key into a bounded grace window.
    pub fn apply_verified_rotation(
        &mut self,
        env: &KeyRotationEnvelope,
        _now_unix: i64,
    ) -> Result<(), &'static str> {
        if self.node_revoked {
            return Err("node_is_revoked");
        }
        // R22-T3-01 / R32-T3-03: Enforce tenant scope on rotation envelopes so
        // unscoped (`None`) or cross-tenant envelopes cannot hijack this tenant's keys.
        let local_tenant = self.tenant_id.trim();
        let env_tenant = env
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if !local_tenant.is_empty() {
            match env_tenant {
                Some(env_t) if env_t == local_tenant => {}
                Some(_) => return Err("tenant_id_mismatch"),
                None => return Err("tenant_id_missing"),
            }
        } else if env_tenant.is_some() {
            // R36-T3-04: Reject tenant-scoped rotation envelopes on an unscoped node.
            return Err("tenant_id_mismatch");
        }
        if env.old_key_id != self.active_key_id {
            return Err("old_key_id_mismatch");
        }
        let clean = env.new_pub_hex.trim().to_ascii_lowercase();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid_new_ed25519_key");
        }
        // RC7-264: Forbid self-rotation / key-ID aliasing and reject revoked public-key bytes.
        if env.new_key_id == self.active_key_id
            || clean == self.active_pub_hex.trim().to_ascii_lowercase()
        {
            return Err("self_rotation_rejected");
        }
        if self.revoked_key_ids.contains(&env.new_key_id)
            || self.revoked_pub_keys_hex.contains(&clean)
        {
            return Err("new_key_id_already_revoked");
        }
        self.previous_key_id = Some(self.active_key_id.clone());
        self.previous_pub_hex = Some(self.active_pub_hex.clone());
        self.active_key_id = env.new_key_id.clone();
        self.active_pub_hex = clean;
        // RASA-056: Anchor retiring-key grace window to `env.issued_at_unix` (not
        // local `now_unix`) so delayed delivery cannot stretch trust past 7 days.
        self.grace_until_unix = env
            .issued_at_unix
            .saturating_add(env.grace_secs.clamp(0, 7 * 86_400));
        Ok(())
    }

    /// Apply a verified key or node revocation fail-closed.
    pub fn apply_verified_revocation(&mut self, env: &RevocationEnvelope) {
        // R22-T3-01 / R32-T3-03: Defensively ignore missing or cross-tenant revocation envelopes.
        let local_tenant = self.tenant_id.trim();
        let env_tenant = env
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if !local_tenant.is_empty() {
            match env_tenant {
                Some(env_t) if env_t == local_tenant => {}
                _ => return,
            }
        } else if env_tenant.is_some() {
            // R36-T3-04: Defensively ignore tenant-scoped revocations on an unscoped node.
            return;
        }
        if let Some(ref kid) = env.revoke_key_id {
            self.revoked_key_ids.insert(kid.clone());
            // RC7-077: Never treat the bootstrap sentinel `"initial"` as a
            // revocable concrete key ID; only revoke `active_pub_hex` when the
            // node has a bound key ID matching `kid`.
            if self.active_key_id != "initial"
                && kid == &self.active_key_id
                && !self.active_pub_hex.is_empty()
            {
                self.revoked_pub_keys_hex
                    .insert(self.active_pub_hex.trim().to_ascii_lowercase());
            }
            if self.previous_key_id.as_deref() == Some(kid.as_str()) {
                if let Some(ref pp) = self.previous_pub_hex {
                    if !pp.is_empty() {
                        self.revoked_pub_keys_hex
                            .insert(pp.trim().to_ascii_lowercase());
                    }
                }
            }
        }
        if let Some(ref nid) = env.revoke_node_id {
            if !self.node_id.is_empty() && !nid.is_empty() && nid == &self.node_id {
                self.node_revoked = true;
            }
        }
    }

    pub fn derive_path(replay_state_path: Option<&Path>) -> Option<PathBuf> {
        crate::blind_spots::DurableSpool::<String>::derive_sibling_path(
            replay_state_path,
            "cloud_fleet_identity.json",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exfiltration_correlator_separates_temporal_volume_staging_and_canary_tiers() {
        let mut c = ExfiltrationEvidenceCorrelator::new();
        c.record_sensitive_read(101, 5000, "/etc/secrets/db.env", 32_768, 1_000);

        // Tier 1: small connect without volume asymmetry
        let t1 = c
            .evaluate_external_egress(101, 5000, "203.0.113.5:443", 512, 512, false, 2_000)
            .unwrap();
        assert_eq!(t1.tier, ExfilEvidenceTier::Tier1TemporalCorrelation);

        // Tier 2: large asymmetric outbound volume (32KB TX vs 1KB RX)
        let t2 = c
            .evaluate_external_egress(101, 5000, "203.0.113.5:443", 32_768, 512, false, 3_000)
            .unwrap();
        assert_eq!(
            t2.tier,
            ExfilEvidenceTier::Tier2AsymmetricVolumeCorroborated
        );

        // Tier 3: staging archive tool + outbound upload
        c.record_staging_cmdline(101, 5000, "tar -czf /tmp/out.tgz /etc/secrets", 3_500);
        let t3 = c
            .evaluate_external_egress(101, 5000, "203.0.113.5:443", 4096, 128, false, 4_000)
            .unwrap();
        assert_eq!(t3.tier, ExfilEvidenceTier::Tier3StagingArchiveAndEgress);
        assert_eq!(t3.severity, Severity::Critical);

        // Tier 4: direct canary match
        let t4 = c
            .evaluate_external_egress(101, 5000, "203.0.113.5:443", 64, 0, true, 5_000)
            .unwrap();
        assert_eq!(t4.tier, ExfilEvidenceTier::Tier4DirectCanaryConfirmed);
    }

    #[test]
    fn host_wide_egress_plan_preserves_anti_lockout_loopback_and_control_plane() {
        let plan = build_host_wide_egress_plan(
            Path::new("/sys/fs/cgroup"),
            Some("https://10.0.0.50:8443/api/v1/events"),
            &["10.0.0.0/8".to_string()],
        );
        assert!(plan
            .mandatory_allow_cidrs
            .contains(&"127.0.0.0/8".to_string()));
        assert!(plan.mandatory_allow_cidrs.contains(&"::1/128".to_string()));
        assert!(plan
            .mandatory_allow_cidrs
            .contains(&"10.0.0.0/8".to_string()));
        assert_eq!(
            plan.protected_control_plane_hosts,
            vec!["10.0.0.50".to_string()]
        );
    }

    #[test]
    fn unknown_malware_scorer_meets_calibrated_fp_fn_benchmark_20_scenarios() {
        // 10 realistic unknown malware / ransomware chains (ground truth = true)
        let malicious_cases: Vec<MalwareBehaviorSignals> = vec![
            // 1. Fileless memfd + RWX C2 implant
            MalwareBehaviorSignals {
                deleted_or_memfd_exe: true,
                rwx_anonymous_mprotect: true,
                external_egress: true,
                ..Default::default()
            },
            // 2. Unknown extensionless ransomware in /tmp
            MalwareBehaviorSignals {
                staging_path_exec: true,
                unpackaged_binary: true,
                high_entropy_or_multidir_churn: true,
                ..Default::default()
            },
            // 3. io_uring stealth dropper + RWX + C2
            MalwareBehaviorSignals {
                io_uring_created: true,
                rwx_anonymous_mprotect: true,
                external_egress: true,
                ..Default::default()
            },
            // 4. Staged unpackaged cryptominer + persistence
            MalwareBehaviorSignals {
                staging_path_exec: true,
                unpackaged_binary: true,
                persistence_or_cred_tamper: true,
                ..Default::default()
            },
            // 5. Fileless persistence installer
            MalwareBehaviorSignals {
                deleted_or_memfd_exe: true,
                persistence_or_cred_tamper: true,
                ..Default::default()
            },
            // 6. Unpackaged RWX + egress loader
            MalwareBehaviorSignals {
                unpackaged_binary: true,
                rwx_anonymous_mprotect: true,
                external_egress: true,
                ..Default::default()
            },
            // 7. Ransomware from custom path with cred tamper
            MalwareBehaviorSignals {
                unpackaged_binary: true,
                high_entropy_or_multidir_churn: true,
                persistence_or_cred_tamper: true,
                ..Default::default()
            },
            // 8. Deleted binary encrypting files
            MalwareBehaviorSignals {
                deleted_or_memfd_exe: true,
                high_entropy_or_multidir_churn: true,
                ..Default::default()
            },
            // 9. Staging binary with RWX + io_uring
            MalwareBehaviorSignals {
                staging_path_exec: true,
                rwx_anonymous_mprotect: true,
                io_uring_created: true,
                ..Default::default()
            },
            // 10. Unpackaged binary with cred tamper + external egress
            MalwareBehaviorSignals {
                unpackaged_binary: true,
                persistence_or_cred_tamper: true,
                external_egress: true,
                ..Default::default()
            },
        ];

        // 10 noisy benign server workloads (ground truth = false)
        let benign_cases: Vec<MalwareBehaviorSignals> = vec![
            // 1. postgres with io_uring
            MalwareBehaviorSignals {
                io_uring_created: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 2. curl healthcheck
            MalwareBehaviorSignals {
                external_egress: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 3. apt upgrade touching persistence
            MalwareBehaviorSignals {
                persistence_or_cred_tamper: true,
                external_egress: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 4. gcc compiling in /tmp
            MalwareBehaviorSignals {
                staging_path_exec: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 5. docker pull external egress
            MalwareBehaviorSignals {
                external_egress: true,
                io_uring_created: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 6. custom unpackaged Go microservice making outbound API calls
            MalwareBehaviorSignals {
                unpackaged_binary: true,
                external_egress: true,
                ..Default::default()
            },
            // 7. Node/JIT runtime with RWX pages (no deleted exe, no staging, no churn)
            MalwareBehaviorSignals {
                rwx_anonymous_mprotect: true,
                external_egress: true,
                ..Default::default()
            },
            // 8. systemd reload
            MalwareBehaviorSignals {
                persistence_or_cred_tamper: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 9. rsync backup over SSH
            MalwareBehaviorSignals {
                external_egress: true,
                packaged_trusted_system_bin: true,
                ..Default::default()
            },
            // 10. local unpackaged CI script in /tmp (no RWX, no persistence, no churn)
            MalwareBehaviorSignals {
                staging_path_exec: true,
                unpackaged_binary: true,
                ..Default::default()
            },
        ];

        let tp = malicious_cases
            .iter()
            .filter(|c| score_unknown_malware(c).malicious)
            .count();
        let fn_count = malicious_cases.len() - tp;
        let fp = benign_cases
            .iter()
            .filter(|c| score_unknown_malware(c).malicious)
            .count();
        let tn = benign_cases.len() - fp;

        let recall = tp as f64 / malicious_cases.len() as f64;
        let fpr = fp as f64 / benign_cases.len() as f64;
        assert!(
            recall >= 0.90,
            "recall too low: {recall} (tp={tp}, fn={fn_count})"
        );
        assert!(fpr <= 0.05, "FPR too high: {fpr} (fp={fp}, tn={tn})");
    }

    #[test]
    fn fleet_identity_supports_atomic_persistence_key_rotation_grace_and_revocation() {
        let dir = std::env::temp_dir().join(format!("warden_fleet_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cloud_fleet_identity.json");

        let id = FleetIdentityState {
            node_id: "node-prod-01".into(),
            tenant_id: "tenant-alpha".into(),
            scope_id: Some("eu-west".into()),
            enrolled_at_unix: 1_700_000_000,
            active_key_id: "k1".into(),
            active_pub_hex: "11".repeat(32),
            ..Default::default()
        };
        id.save(&path).unwrap();
        let mut loaded = FleetIdentityState::load(&path).unwrap();
        assert_eq!(loaded, id);

        // Rotate k1 -> k2 with 3600s grace
        let rot = KeyRotationEnvelope {
            old_key_id: "k1".into(),
            new_key_id: "k2".into(),
            new_pub_hex: "22".repeat(32),
            grace_secs: 3600,
            issued_at_unix: 1_700_001_000,
            signature_hex: "aa".repeat(64),
            tenant_id: Some("tenant-alpha".into()),
        };
        loaded.apply_verified_rotation(&rot, 1_700_001_000).unwrap();
        // During grace: both k2 and k1 are trusted
        assert_eq!(loaded.trusted_public_keys(1_700_002_000).len(), 2);
        // After grace: only k2 is trusted
        assert_eq!(
            loaded.trusted_public_keys(1_700_010_000),
            vec!["22".repeat(32)]
        );

        // Revoke k2 -> zero trusted keys
        loaded.apply_verified_revocation(&RevocationEnvelope {
            revoke_key_id: Some("k2".into()),
            revoke_node_id: None,
            reason: "key compromised".into(),
            issued_at_unix: 1_700_010_100,
            signature_hex: "bb".repeat(64),
            tenant_id: Some("tenant-alpha".into()),
        });
        assert!(loaded.trusted_public_keys(1_700_010_200).is_empty());

        // Revoke node -> fail-closed
        loaded.apply_verified_revocation(&RevocationEnvelope {
            revoke_key_id: None,
            revoke_node_id: Some("node-prod-01".into()),
            reason: "node decommissioned".into(),
            issued_at_unix: 1_700_010_200,
            signature_hex: "cc".repeat(64),
            tenant_id: Some("tenant-alpha".into()),
        });
        assert!(loaded.node_revoked);
        assert!(loaded.apply_verified_rotation(&rot, 1_700_010_300).is_err());

        // Idempotency key determinism
        assert_eq!(
            compute_idempotency_key("ack", b"{\"id\":\"1\"}"),
            compute_idempotency_key("ack", b"{\"id\":\"1\"}")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave2_active_authority_key_rejects_revoked_pub_hex() {
        let mut fi = FleetIdentityState {
            active_key_id: "k1".into(),
            active_pub_hex: "ABCDEF".into(),
            ..Default::default()
        };
        assert_eq!(fi.active_authority_key().as_deref(), Some("ABCDEF"));
        fi.revoked_pub_keys_hex.insert("abcdef".into());
        assert_eq!(fi.active_authority_key(), None);
    }

    #[test]
    fn wave6_unknown_malware_on_exit_clears_alerted() {
        let mut tracker = UnknownMalwareTracker::new();
        tracker.alerted.insert((505, 99));
        tracker.alerted.insert((505, 0));
        // Even with no corresponding entry in `states`, on_exit must clear `alerted`.
        tracker.on_exit(505, Some(99));
        assert!(!tracker.alerted.contains(&(505, 99)));
        assert!(!tracker.alerted.contains(&(505, 0)));
    }
}

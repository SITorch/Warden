//! siem_export.rs — Enterprise SIEM & SRE observability formatters:
//! * **OCSF v1.1 (Open Cybersecurity Schema Framework)** Security Finding JSON
//!   (compatible with AWS Security Lake, Splunk, Datadog, Google SecOps).
//! * **CEF (Common Event Format)** with strict anti-log-injection escaping
//!   (ArcSight, QRadar, Microsoft Sentinel, syslog pipelines).
//! * **Prometheus OpenMetrics** text exposition for SRE fleet monitoring.
//!
//! Pure `std` + `serde_json` — zero new Cargo dependencies, zero `unsafe`.

use crate::detect::{Finding, Severity};
use std::sync::{Arc, Mutex};

/// Map Warden's [`Severity`] to OCSF v1.1 `severity_id` (1=Info .. 5=Critical).
#[allow(dead_code)]
pub fn ocsf_severity_id(sev: Severity) -> u8 {
    match sev {
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

/// Map Warden's [`Severity`] to CEF numeric severity (0..10).
#[allow(dead_code)]
pub fn cef_severity(sev: Severity) -> u8 {
    match sev {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 5,
        Severity::High => 8,
        Severity::Critical => 10,
    }
}

/// Convert a Warden [`Finding`] into an **OCSF v1.1 Security Finding**
/// (`class_uid: 2001`, `category_uid: 2`) JSON object enriched with host,
/// fleet/tenant, process, MITRE ATT&CK, and cryptographic audit metadata.
#[allow(dead_code)]
pub fn to_ocsf_finding(
    finding: &Finding,
    hostname: &str,
    environment: &str,
    cluster: Option<&str>,
) -> serde_json::Value {
    let mitre = finding
        .detail
        .get("mitre_techniques")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let attacks: Vec<serde_json::Value> = mitre
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|tid| {
            serde_json::json!({
                "technique": { "uid": tid },
                "tactic": { "name": "runtime_detection" },
            })
        })
        .collect();
    let risk_score = finding
        .detail
        .get("risk_score")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let chain_obj = finding
        .detail
        .get("audit_chain")
        .and_then(|v| v.as_object());
    let audit_seq = chain_obj
        .and_then(|c| c.get("seq"))
        .and_then(|v| v.as_u64())
        .or_else(|| finding.detail.get("audit_seq").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let audit_hash = chain_obj
        .and_then(|c| c.get("record_hash"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            finding
                .detail
                .get("audit_record_hash")
                .and_then(|v| v.as_str())
        })
        .unwrap_or("");
    let event_time_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut device = serde_json::json!({
        "hostname": hostname,
        "os": { "type": "Linux" },
        "groups": [
            { "name": environment },
        ],
    });
    if let Some(cl) = cluster {
        if let Some(obj) = device.as_object_mut() {
            obj.insert("cluster".to_string(), serde_json::json!(cl));
        }
    }

    let mut proc_obj = serde_json::json!({
        "pid": finding.process.pid,
        "parent_process": { "pid": finding.process.ppid },
        "name": crate::safe_log::redact_secrets(&finding.process.comm),
        "user": { "uid": finding.process.uid },
    });
    if let Some(p_map) = proc_obj.as_object_mut() {
        if let Some(ref exe) = finding.process.exe {
            p_map.insert(
                "file".to_string(),
                serde_json::json!({ "path": crate::safe_log::redact_secrets(exe) }),
            );
        }
        if let Some(ref cmd) = finding.process.cmdline {
            p_map.insert(
                "cmd_line".to_string(),
                serde_json::json!(crate::safe_log::redact_secrets(cmd)),
            );
        }
    }

    serde_json::json!({
        "class_uid": 2001,
        "class_name": "Security Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200101,
        "type_name": "Security Finding: Create",
        "time": event_time_ms,
        "severity_id": ocsf_severity_id(finding.severity),
        "severity": finding.severity.as_str(),
        "status_id": 1,
        "status": "New",
        "message": crate::safe_log::redact_secrets(&finding.summary),
        "metadata": {
            "version": "1.1.0",
            "product": {
                "name": "Warden",
                "vendor_name": "Warden Security",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "log_name": finding.event_type.as_str(),
            "sequence": audit_seq,
        },
        "device": device,
        "finding_info": {
            "title": finding.event_type.as_str(),
            "uid": audit_hash,
            "analytic": {
                "name": "warden_v2_engine",
                "type_id": 2,
            },
            "attacks": attacks,
        },
        "risk_score": risk_score,
        "actor": {
            "process": proc_obj
        },
        "unmapped": redact_json_value(&finding.detail),
    })
}

/// W8-M41: Recursively scrub secrets from every string leaf inside `finding.detail`
/// before exporting to SIEM JSONL files.
fn redact_json_value(v: &serde_json::Value) -> serde_json::Value {
    // R30-T2-03: Reuse safe_log::redact_json_value so secret JSON key names
    // (api_key, token, secret, authorization, etc.) are scrubbed in SIEM exports too.
    let mut cloned = v.clone();
    crate::safe_log::redact_json_value(&mut cloned);
    cloned
}

/// Escape CEF header fields (`|` and `\`) and strip CR/LF control bytes to
/// prevent attacker-controlled process names from injecting forged SIEM lines.
fn cef_escape_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape CEF extension values (`=`, `\`, CR, LF).
fn cef_escape_ext(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Format a Warden [`Finding`] as a single injection-safe **CEF:0** line.
#[allow(dead_code)]
pub fn to_cef_line(finding: &Finding, hostname: &str) -> String {
    let sig_id = cef_escape_header(finding.event_type.as_str());
    let redacted_summary = crate::safe_log::redact_secrets(&finding.summary);
    let name = cef_escape_header(&redacted_summary);
    let sev = cef_severity(finding.severity);
    let host = cef_escape_ext(hostname);
    let redacted_comm = crate::safe_log::redact_secrets(&finding.process.comm);
    let comm = cef_escape_ext(&redacted_comm);
    let redacted_exe =
        crate::safe_log::redact_secrets(finding.process.exe.as_deref().unwrap_or("unknown"));
    let exe = cef_escape_ext(&redacted_exe);
    let raw_reason = finding
        .detail
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let redacted_reason = crate::safe_log::redact_secrets(raw_reason);
    let reason = cef_escape_ext(&redacted_reason);

    format!(
        "CEF:0|Warden|WardenEDR|{}|{}|{}|{}|dvchost={} sproc={} filePath={} spid={} suid={} reason={}",
        env!("CARGO_PKG_VERSION"),
        sig_id,
        name,
        sev,
        host,
        comm,
        exe,
        finding.process.pid,
        finding.process.uid,
        reason,
    )
}

/// Snapshot of SRE/SOC operational metrics exported in Prometheus OpenMetrics format.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct FleetMetricsSnapshot {
    pub findings_emitted: u64,
    pub alerts_suppressed_budget: u64,
    pub alerts_suppressed_exception: u64,
    pub active_quarantines: usize,
    pub audit_chain_seq: u64,
    pub ring_loss_ratio: Option<f64>,
    pub xdp_rx_total: u64,
    pub xdp_dropped_total: u64,
    pub xdp_shadow_would_drop: u64,
    pub xdp_tx_synack: u64,
}

/// Render [`FleetMetricsSnapshot`] in standard Prometheus text exposition format.
#[allow(dead_code)]
pub fn render_prometheus_metrics(m: &FleetMetricsSnapshot) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("# HELP warden_findings_emitted_total Total findings emitted by Warden\n");
    out.push_str("# TYPE warden_findings_emitted_total counter\n");
    out.push_str(&format!(
        "warden_findings_emitted_total {}\n",
        m.findings_emitted
    ));
    out.push_str(
        "# HELP warden_alerts_suppressed_budget_total Findings collapsed by alert-storm budget\n",
    );
    out.push_str("# TYPE warden_alerts_suppressed_budget_total counter\n");
    out.push_str(&format!(
        "warden_alerts_suppressed_budget_total {}\n",
        m.alerts_suppressed_budget
    ));
    out.push_str(
        "# HELP warden_alerts_suppressed_exception_total Findings suppressed by policy exceptions\n",
    );
    out.push_str("# TYPE warden_alerts_suppressed_exception_total counter\n");
    out.push_str(&format!(
        "warden_alerts_suppressed_exception_total {}\n",
        m.alerts_suppressed_exception
    ));
    out.push_str("# HELP warden_quarantine_active Active TTL egress quarantine entries\n");
    out.push_str("# TYPE warden_quarantine_active gauge\n");
    out.push_str(&format!(
        "warden_quarantine_active {}\n",
        m.active_quarantines
    ));
    out.push_str("# HELP warden_audit_chain_seq Current monotonic cryptographic audit sequence\n");
    out.push_str("# TYPE warden_audit_chain_seq counter\n");
    out.push_str(&format!("warden_audit_chain_seq {}\n", m.audit_chain_seq));
    if let Some(loss) = m.ring_loss_ratio {
        out.push_str("# HELP warden_ring_loss_ratio Measured eBPF ring-buffer drop ratio\n");
        out.push_str("# TYPE warden_ring_loss_ratio gauge\n");
        out.push_str(&format!("warden_ring_loss_ratio {loss:.6}\n"));
    }
    out.push_str("# HELP warden_xdp_rx_total Total packets inspected by warden_xdp_shield\n");
    out.push_str("# TYPE warden_xdp_rx_total counter\n");
    out.push_str(&format!("warden_xdp_rx_total {}\n", m.xdp_rx_total));
    out.push_str("# HELP warden_xdp_dropped_total Packets dropped at XDP (shun/ratelimit/malformed/bad_cookie)\n");
    out.push_str("# TYPE warden_xdp_dropped_total counter\n");
    out.push_str(&format!(
        "warden_xdp_dropped_total {}\n",
        m.xdp_dropped_total
    ));
    out.push_str(
        "# HELP warden_xdp_shadow_would_drop Packets that would be dropped in XDP armed mode\n",
    );
    out.push_str("# TYPE warden_xdp_shadow_would_drop counter\n");
    out.push_str(&format!(
        "warden_xdp_shadow_would_drop {}\n",
        m.xdp_shadow_would_drop
    ));
    out.push_str(
        "# HELP warden_xdp_tx_synack_total Stateless SYN-ACK cookies transmitted via XDP_TX\n",
    );
    out.push_str("# TYPE warden_xdp_tx_synack_total counter\n");
    out.push_str(&format!("warden_xdp_tx_synack_total {}\n", m.xdp_tx_synack));
    out.push_str("# EOF\n");
    out
}

/// Default per-file SIEM rotation cap (64 MiB).
pub const DEFAULT_SIEM_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Production file-backed SIEM exporter writing OCSF v1.1 JSONL and/or CEF
/// lines through `secure_fs`-validated parents (`O_NOFOLLOW | O_APPEND | O_CREAT | O_CLOEXEC`,
/// mode 0600), with `max_bytes` rotation, rate-limited I/O error telemetry, and
/// atomic Prometheus OpenMetrics textfile snapshots.
#[derive(Debug)]
struct AsyncSiemInner {
    tx: Mutex<Option<std::sync::mpsc::SyncSender<AsyncSiemMsg>>>,
    latest_prom: Arc<Mutex<Option<FleetMetricsSnapshot>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for AsyncSiemInner {
    fn drop(&mut self) {
        // R30-T2-02: Close sender first so the worker loop exits cleanly, then
        // join the background thread so no orphaned writer outlives reload/drop.
        let _ = self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = self
            .join_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[derive(Debug, Clone)]
struct AsyncSiemHandle {
    inner: Arc<AsyncSiemInner>,
}

#[derive(Debug)]
enum AsyncSiemMsg {
    Finding(Box<(Finding, String)>),
    PromWake,
}

#[derive(Debug)]
pub struct SiemFileExporter {
    pub enabled: bool,
    pub format: String,
    pub output_path: Option<String>,
    pub prometheus_path: Option<String>,
    pub max_bytes: u64,
    write_errors: Arc<std::sync::atomic::AtomicU64>,
    async_worker: Option<AsyncSiemHandle>,
}

impl Clone for SiemFileExporter {
    fn clone(&self) -> Self {
        Self {
            enabled: self.enabled,
            format: self.format.clone(),
            output_path: self.output_path.clone(),
            prometheus_path: self.prometheus_path.clone(),
            max_bytes: self.max_bytes,
            write_errors: Arc::clone(&self.write_errors),
            async_worker: self.async_worker.clone(),
        }
    }
}

impl SiemFileExporter {
    #[allow(dead_code)]
    pub fn new(
        enabled: bool,
        format: String,
        output_path: Option<String>,
        prometheus_path: Option<String>,
    ) -> Self {
        Self::with_max_bytes(
            enabled,
            format,
            output_path,
            prometheus_path,
            DEFAULT_SIEM_MAX_BYTES,
        )
    }

    pub fn with_max_bytes(
        enabled: bool,
        format: String,
        output_path: Option<String>,
        prometheus_path: Option<String>,
        max_bytes: u64,
    ) -> Self {
        Self {
            enabled,
            format,
            output_path,
            prometheus_path,
            max_bytes: max_bytes.max(4096),
            write_errors: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            async_worker: None,
        }
    }

    /// Spawn a bounded non-blocking background writer (`warden-siem`, queue 512)
    /// so slow SIEM disk rotation or Prometheus atomic writes never stall the
    /// daemon's single-threaded ring-buffer drain loop.
    pub fn enable_async_worker(&mut self) {
        if !self.enabled || self.async_worker.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<AsyncSiemMsg>(512);
        let latest_prom: Arc<Mutex<Option<FleetMetricsSnapshot>>> = Arc::new(Mutex::new(None));
        let mut sync_self = self.clone();
        sync_self.async_worker = None;
        let prom_slot = Arc::clone(&latest_prom);
        let handle = match std::thread::Builder::new()
            .name("warden-siem".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AsyncSiemMsg::Finding(boxed) => {
                            let (f, host) = *boxed;
                            sync_self.emit_finding_sync(&f, &host);
                        }
                        AsyncSiemMsg::PromWake => {
                            if let Some(snap) =
                                prom_slot.lock().unwrap_or_else(|e| e.into_inner()).take()
                            {
                                sync_self.write_prometheus_snapshot_sync(&snap);
                            }
                        }
                    }
                    // Coalesce any pending Prometheus update between bursts.
                    if let Some(snap) = prom_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        sync_self.write_prometheus_snapshot_sync(&snap);
                    }
                }
            }) {
            Ok(h) => h,
            Err(e) => {
                log::warn!(
                    "siem_export: failed to spawn background worker ({e}); staying synchronous"
                );
                return;
            }
        };
        self.async_worker = Some(AsyncSiemHandle {
            inner: Arc::new(AsyncSiemInner {
                tx: Mutex::new(Some(tx)),
                latest_prom,
                join_handle: Mutex::new(Some(handle)),
            }),
        });
    }

    /// Total SIEM/Prometheus write or validation errors observed so far (W8-M42).
    #[allow(dead_code)]
    pub fn write_error_count(&self) -> u64 {
        self.write_errors.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record_error(&self, ctx: &str, path: &str, detail: &str) {
        let count = self
            .write_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        if count <= 5 || count == 10 || count == 100 || count.is_multiple_of(1000) {
            log::warn!("siem_export: {ctx} failed for {path:?} (error #{count}): {detail}");
        }
    }

    /// Append a Finding in OCSF v1.1 JSONL and/or CEF format to `output_path`.
    /// Validates parent via `secure_fs`, enforces `max_bytes` rotation, and
    /// surfaces write/flush errors via rate-limited logging and `write_error_count()`.
    pub fn emit_finding(&self, finding: &Finding, hostname: &str) {
        if !self.enabled || self.output_path.is_none() {
            return;
        }
        if let Some(ref worker) = self.async_worker {
            let send_res = {
                let guard = worker.inner.tx.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|tx| {
                    tx.try_send(AsyncSiemMsg::Finding(Box::new((
                        finding.clone(),
                        hostname.to_string(),
                    ))))
                })
            };
            match send_res {
                Some(Ok(())) => return,
                Some(Err(std::sync::mpsc::TrySendError::Full(_))) => {
                    let path = self.output_path.as_deref().unwrap_or("");
                    self.record_error(
                        "async_queue_full",
                        path,
                        "dropped finding due to SIEM disk backpressure",
                    );
                    return;
                }
                Some(Err(std::sync::mpsc::TrySendError::Disconnected(_))) | None => {
                    // R30-T2-02: Never silently drop findings if the worker exited;
                    // log/count the disconnect and fall back to synchronous write.
                    let path = self.output_path.as_deref().unwrap_or("");
                    self.record_error(
                        "async_worker_disconnected",
                        path,
                        "background SIEM worker terminated; falling back to synchronous write",
                    );
                }
            }
        }
        self.emit_finding_sync(finding, hostname);
    }

    fn emit_finding_sync(&self, finding: &Finding, hostname: &str) {
        use std::io::Write;

        if !self.enabled {
            return;
        }
        let Some(ref path) = self.output_path else {
            return;
        };
        let p = std::path::Path::new(path);
        // V9-L06: Hold the validated parent directory fd across open, rotation (`renameat`),
        // and reopen so no path-rebind TOCTOU window exists in SiemFileExporter.
        let dir = match crate::secure_fs::open_secure_parent(
            p,
            crate::secure_fs::TrustPolicy::config(),
        ) {
            Ok(d) => d,
            Err(e) => {
                self.record_error("parent_validation", path, &e.to_string());
                return;
            }
        };
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            self.record_error(
                "parent_validation",
                path,
                "SIEM output path has no valid filename",
            );
            return;
        };

        let mut f = match crate::secure_fs::open_trusted_append_in(
            &dir,
            p,
            crate::secure_fs::TrustPolicy::config(),
        ) {
            Ok(file) => file,
            Err(e) => {
                self.record_error("open", path, &e.to_string());
                return;
            }
        };
        match f.metadata() {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    self.record_error("fstat", path, "refusing non-regular SIEM output file");
                    return;
                }
                if meta.len() >= self.max_bytes {
                    let rotated_name = format!("{fname}.1");
                    drop(f);
                    if let Err(e) = crate::secure_fs::rename_in_dir(&dir, fname, &rotated_name) {
                        self.record_error("rotate", path, &e.to_string());
                        return;
                    }
                    f = match crate::secure_fs::open_trusted_append_in(
                        &dir,
                        p,
                        crate::secure_fs::TrustPolicy::config(),
                    ) {
                        Ok(file) => file,
                        Err(e) => {
                            self.record_error("reopen_after_rotate", path, &e.to_string());
                            return;
                        }
                    };
                }
            }
            Err(e) => {
                self.record_error("fstat", path, &e.to_string());
                return;
            }
        }
        let safe_host: String = hostname
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let fmt = self.format.to_ascii_lowercase();
        let mut payload = String::new();
        if fmt == "ocsf" || fmt == "both" {
            let ocsf = to_ocsf_finding(finding, &safe_host, "production", None);
            match serde_json::to_string(&ocsf) {
                Ok(line) => {
                    payload.push_str(&line);
                    payload.push('\n');
                }
                Err(e) => {
                    self.record_error("serialize_ocsf", path, &e.to_string());
                }
            }
        }
        if fmt == "cef" || fmt == "both" {
            let cef = to_cef_line(finding, &safe_host);
            payload.push_str(&cef);
            payload.push('\n');
        }
        if !payload.is_empty() {
            if let Err(e) = f.write_all(payload.as_bytes()).and_then(|()| f.flush()) {
                self.record_error("write_flush", path, &e.to_string());
            }
        }
    }

    /// Atomically publish Prometheus OpenMetrics snapshot to `prometheus_path`.
    pub fn write_prometheus_snapshot(&self, snap: &FleetMetricsSnapshot) {
        if !self.enabled || self.prometheus_path.is_none() {
            return;
        }
        if let Some(ref worker) = self.async_worker {
            *worker
                .inner
                .latest_prom
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(snap.clone());
            let send_res = {
                let guard = worker.inner.tx.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|tx| tx.try_send(AsyncSiemMsg::PromWake))
            };
            match send_res {
                Some(Ok(())) | Some(Err(std::sync::mpsc::TrySendError::Full(_))) => return,
                Some(Err(std::sync::mpsc::TrySendError::Disconnected(_))) | None => {
                    let path = self.prometheus_path.as_deref().unwrap_or("");
                    self.record_error(
                        "async_worker_disconnected",
                        path,
                        "background SIEM worker terminated; falling back to synchronous Prometheus write",
                    );
                }
            }
        }
        self.write_prometheus_snapshot_sync(snap);
    }

    fn write_prometheus_snapshot_sync(&self, snap: &FleetMetricsSnapshot) {
        if !self.enabled {
            return;
        }
        let Some(ref path) = self.prometheus_path else {
            return;
        };
        let p = std::path::Path::new(path);
        let body = render_prometheus_metrics(snap);
        if let Err(e) = crate::secure_fs::atomic_write_nosync(
            p,
            body.as_bytes(),
            0o644,
            crate::secure_fs::TrustPolicy::config(),
        ) {
            self.record_error("prometheus_write", path, &format!("{e:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{FindingType, ProcessInfo};

    fn sample_finding() -> Finding {
        Finding {
            event_type: FindingType::ProcessCreation,
            severity: Severity::Critical,
            summary: "shell|injected\nline".to_string(),
            source_ts_ns: 42_000,
            process: ProcessInfo {
                pid: 404,
                ppid: 1,
                uid: 33,
                comm: "sh=bad".to_string(),
                exe: Some("/bin/sh".to_string()),
                cmdline: Some("sh -i".to_string()),
                cgroup: None,
                starttime: Some(10),
            },
            target_pid: None,
            wants_kill: false,
            detail: serde_json::json!({
                "reason": "reverse_shell_cmdline",
                "mitre_techniques": "T1059.004",
                "risk_score": 95,
                "audit_seq": 7,
                "audit_record_hash": "abc123",
            }),
        }
    }

    #[test]
    fn formats_ocsf_v1_1_and_injection_safe_cef() {
        let f = sample_finding();
        let ocsf = to_ocsf_finding(&f, "web-prod-01", "production", Some("eks-us-east-1"));
        assert_eq!(ocsf["class_uid"], 2001);
        assert_eq!(ocsf["severity_id"], 5);
        assert_eq!(ocsf["device"]["hostname"], "web-prod-01");
        assert_eq!(ocsf["metadata"]["sequence"], 7);

        let cef = to_cef_line(&f, "web-prod-01");
        assert!(cef.starts_with("CEF:0|Warden|WardenEDR|"));
        assert!(!cef.contains('\n'));
        // L4-01: redact_secrets now escapes CR/LF/control bytes before CEF
        // escaping; the pipe remains escaped and no raw newline survives.
        assert!(cef.contains("shell\\|injected\\\\nline"));
        assert!(cef.contains("sproc=sh\\=bad"));
    }

    #[test]
    fn renders_valid_prometheus_openmetrics() {
        let txt = render_prometheus_metrics(&FleetMetricsSnapshot {
            findings_emitted: 120,
            alerts_suppressed_budget: 45,
            alerts_suppressed_exception: 12,
            active_quarantines: 2,
            audit_chain_seq: 120,
            ring_loss_ratio: Some(0.0012),
            xdp_rx_total: 1000,
            xdp_dropped_total: 42,
            xdp_shadow_would_drop: 0,
            xdp_tx_synack: 7,
        });
        assert!(txt.contains("warden_findings_emitted_total 120\n"));
        assert!(txt.contains("warden_quarantine_active 2\n"));
        assert!(txt.contains("warden_ring_loss_ratio 0.001200\n"));
        assert!(txt.contains("warden_xdp_rx_total 1000\n"));
        assert!(txt.contains("warden_xdp_dropped_total 42\n"));
    }
}

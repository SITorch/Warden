//! anomaly.rs — Streaming behavioral baseline & statistical anomaly engine
//! (Welford online mean/variance Z-score + novel-executable baseline per service).
//!
//! Design invariants:
//! * O(1) memory per metric using Welford's numerically stable online algorithm.
//! * Strictly bounded to `MAX_PROFILES` (512) service cgroups/executables and
//!   `MAX_KNOWN_EXES` (64) learned binaries per service.
//! * Zero false positives during startup/warmup (`MIN_WARMUP_BUCKETS = 12` for
//!   rate Z-scores; `MIN_WARMUP_EXECS = 20` for novel-binary detection).

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::detect::{ProcessInfo, Severity};

/// Maximum distinct service profiles retained in memory.
const MAX_PROFILES: usize = 512;
/// Maximum known binaries learned per service profile.
const MAX_KNOWN_EXES: usize = 64;
/// Rate-bucket width in nanoseconds (60 seconds).
const BUCKET_WIDTH_NS: u64 = 60_000_000_000;
/// Minimum completed 60-second buckets before Z-score anomaly alerts activate.
const MIN_WARMUP_BUCKETS: u64 = 12;
/// Minimum exec observations in a service cgroup before flagging novel binaries.
const MIN_WARMUP_EXECS: u64 = 20;
/// Z-score thresholds for Medium and High rate anomalies.
const ZSCORE_MEDIUM: f64 = 3.5;
const ZSCORE_HIGH: f64 = 5.0;

/// Numerically stable Welford online mean & variance estimator (O(1) memory).
#[derive(Debug, Clone, Default)]
pub struct OnlineStats {
    count: u64,
    mean: f64,
    m2: f64,
}

impl OnlineStats {
    pub fn update(&mut self, value: f64) {
        self.count = self.count.saturating_add(1);
        let delta = value - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn stddev(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            (self.m2 / (self.count - 1) as f64).max(0.0).sqrt()
        }
    }

    /// Compute Z-score of `value` relative to the learned baseline.
    /// Uses a minimum stddev floor (`1.0`) so constant-zero services don't
    /// produce infinite Z-scores on a single benign event.
    pub fn z_score(&self, value: f64) -> f64 {
        let sd = self.stddev().max(1.0);
        (value - self.mean) / sd
    }
}

/// Structured behavioral anomaly finding metadata.
#[derive(Debug, Clone, Serialize)]
pub struct AnomalySignal {
    pub kind: &'static str,
    pub mitre_technique: &'static str,
    pub severity: Severity,
    pub service_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub z_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_mean: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub novel_exe: Option<String>,
    pub summary: &'static str,
}

#[derive(Debug, Default)]
struct ServiceProfile {
    last_seen_ns: u64,
    current_bucket_id: Option<u64>,
    current_bucket_events: u64,
    last_alerted_bucket_id: u64,
    /// W8-M72: Count of completed active (non-idle, non-alerted) buckets so idle
    /// gaps cannot shortcut warmup and anomalous bursts never poison the baseline.
    active_buckets: u64,
    event_rate_stats: OnlineStats,
    total_execs: u64,
    known_exes: HashSet<String>,
    overflow_alerted_exes: HashSet<String>,
    overflow_order: VecDeque<String>,
    // R31-T1-01: Frozen post-warmup reference baseline breaks the sub-threshold
    // Welford feedback loop that otherwise lets sustained elevated traffic poison mean/stddev.
    frozen_baseline_mean: Option<f64>,
    frozen_baseline_stddev: Option<f64>,
    // R31-T1-02: Distinguish true cgroup service profiles from exe-fallback keys.
    is_cgroup_profile: bool,
}

/// Bounded streaming behavioral baseline engine across service cgroups.
#[derive(Debug, Default)]
pub struct BehavioralAnomalyEngine {
    profiles: HashMap<String, ServiceProfile>,
}

impl BehavioralAnomalyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe an event for a service profile (keyed by cgroup path when
    /// available, or executable basename otherwise). Returns an [`AnomalySignal`]
    /// when either:
    /// 1. A warmed-up service executes a never-before-seen binary (`novel_binary_in_service`), or
    /// 2. A warmed-up service's 60-second event rate exceeds Z-score >= 3.5.
    pub fn observe_event(
        &mut self,
        proc: &ProcessInfo,
        is_exec: bool,
        ts_ns: u64,
    ) -> Option<AnomalySignal> {
        let is_cg = proc
            .cgroup
            .as_deref()
            .is_some_and(|cg| !cg.is_empty() && cg != "/");
        let profile_key = profile_key_for(proc)?;
        if !self.profiles.contains_key(&profile_key) && self.profiles.len() >= MAX_PROFILES {
            self.evict_oldest(ts_ns);
        }

        let prof = self.profiles.entry(profile_key.clone()).or_default();
        prof.is_cgroup_profile = is_cg;
        prof.last_seen_ns = prof.last_seen_ns.max(ts_ns);

        // 1. Novel binary baseline inside a warmed-up service cgroup.
        let mut novel_exe_alert: Option<AnomalySignal> = None;
        if is_exec {
            prof.total_execs = prof.total_execs.saturating_add(1);
            if let Some(exe) = proc.exe.as_deref() {
                if !exe.is_empty() && !prof.known_exes.contains(exe) {
                    let warmed_up = prof.total_execs > MIN_WARMUP_EXECS;
                    // Record into `known_exes` ONLY during warmup; post-warmup
                    // novel binaries are tracked in bounded `overflow_alerted_exes`
                    // so alerting once never whitelists a rogue binary into baseline.
                    let recorded = if !warmed_up && prof.known_exes.len() < MAX_KNOWN_EXES {
                        prof.known_exes.insert(exe.to_string());
                        true
                    } else if !prof.overflow_alerted_exes.contains(exe) {
                        if prof.overflow_alerted_exes.len() >= 128 {
                            if let Some(evicted) = prof.overflow_order.pop_front() {
                                prof.overflow_alerted_exes.remove(&evicted);
                            }
                        }
                        prof.overflow_order.push_back(exe.to_string());
                        prof.overflow_alerted_exes.insert(exe.to_string())
                    } else {
                        false
                    };
                    if warmed_up && recorded {
                        novel_exe_alert = Some(AnomalySignal {
                            kind: "novel_binary_in_service_profile",
                            mitre_technique: "T1204",
                            severity: Severity::Medium,
                            service_profile: profile_key.clone(),
                            z_score: None,
                            baseline_mean: None,
                            observed_value: None,
                            novel_exe: Some(exe.to_string()),
                            summary: "warmed-up service profile executed a binary never seen during baseline learning",
                        });
                    }
                }
            }
        }

        // 2. Streaming Welford Z-score on 60-second event bursts.
        if ts_ns == 0 {
            return novel_exe_alert;
        }
        let bucket_id = ts_ns / BUCKET_WIDTH_NS;
        let current_bucket_id = match prof.current_bucket_id {
            Some(id) => id,
            None => {
                prof.current_bucket_id = Some(bucket_id);
                prof.current_bucket_events = 1;
                return novel_exe_alert;
            }
        };
        if bucket_id < current_bucket_id {
            // Out-of-order per-CPU timestamp: do not roll backwards or fold prematurely.
            return novel_exe_alert;
        }
        if bucket_id == current_bucket_id {
            prof.current_bucket_events = prof.current_bucket_events.saturating_add(1);
            if novel_exe_alert.is_some() {
                return novel_exe_alert;
            }
            // W8-M72: Require MIN_WARMUP_BUCKETS genuinely active buckets (not idle-gap
            // synthetic zeros) before firing rate-burst Z-score anomalies.
            if prof.active_buckets >= MIN_WARMUP_BUCKETS
                && prof.event_rate_stats.count() >= MIN_WARMUP_BUCKETS
                && prof.last_alerted_bucket_id != bucket_id
            {
                let obs = prof.current_bucket_events as f64;
                let z = prof.event_rate_stats.z_score(obs);
                if z >= ZSCORE_MEDIUM && obs >= prof.event_rate_stats.mean() + 8.0 {
                    prof.last_alerted_bucket_id = bucket_id;
                    let severity = if z >= ZSCORE_HIGH {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    return Some(AnomalySignal {
                        kind: "behavioral_rate_burst_anomaly",
                        mitre_technique: "T1059",
                        severity,
                        service_profile: profile_key,
                        z_score: Some((z * 100.0).round() / 100.0),
                        baseline_mean: Some((prof.event_rate_stats.mean() * 100.0).round() / 100.0),
                        observed_value: Some(obs),
                        novel_exe: None,
                        summary: "service activity rate deviated sharply above its learned Welford baseline",
                    });
                }
            }
            return None;
        }

        // Bucket rolled over: W8-M72 — skip folding alerted anomalous burst buckets
        // into the Welford baseline so attacks cannot poison future Z-scores.
        if prof.last_alerted_bucket_id != current_bucket_id {
            let completed = prof.current_bucket_events as f64;
            // R31-T1-01: Freeze reference baseline upon completing warmup and
            // skip/cap updates against the frozen reference (never the drifting
            // live stddev) so sustained sub-threshold floods cannot poison Welford stats.
            if prof.active_buckets >= MIN_WARMUP_BUCKETS {
                let ref_mean = *prof
                    .frozen_baseline_mean
                    .get_or_insert_with(|| prof.event_rate_stats.mean());
                let ref_std = *prof
                    .frozen_baseline_stddev
                    .get_or_insert_with(|| prof.event_rate_stats.stddev().max(1.0));
                let reject_thresh = (ref_mean + 2.5 * ref_std).max(ref_mean + 6.0);
                if completed <= reject_thresh {
                    let cap = (ref_mean + 2.0 * ref_std).min(ref_mean + 4.0);
                    prof.event_rate_stats.update(completed.min(cap));
                }
            } else {
                prof.event_rate_stats.update(completed);
                if prof.current_bucket_events > 0 {
                    prof.active_buckets = prof.active_buckets.saturating_add(1);
                    if prof.active_buckets == MIN_WARMUP_BUCKETS {
                        prof.frozen_baseline_mean = Some(prof.event_rate_stats.mean());
                        prof.frozen_baseline_stddev =
                            Some(prof.event_rate_stats.stddev().max(1.0));
                    }
                }
            }
        }
        prof.current_bucket_id = Some(bucket_id);
        prof.current_bucket_events = 1;
        novel_exe_alert
    }

    fn evict_oldest(&mut self, now_ns: u64) {
        // R31-T1-02: Prevent warmed-up or exe-fallback profiles from permanently
        // pinning the table and starving newly started services.
        // 1. Evict any profile idle past 1 hour first.
        const WARMED_IDLE_TTL_NS: u64 = 3_600 * 1_000_000_000;
        if now_ns > 0 {
            if let Some(stale) = self
                .profiles
                .iter()
                .filter(|(_, p)| {
                    p.last_seen_ns > 0 && now_ns.saturating_sub(p.last_seen_ns) > WARMED_IDLE_TTL_NS
                })
                .min_by_key(|(_, p)| p.last_seen_ns)
                .map(|(k, _)| k.clone())
            {
                self.profiles.remove(&stale);
                return;
            }
        }
        // 2. Keep exe-fallback keys bounded to MAX_PROFILES / 4 so non-cgroup churn
        //    cannot starve real cgroup service profiles.
        let exe_fallback_count = self
            .profiles
            .values()
            .filter(|p| !p.is_cgroup_profile)
            .count();
        if exe_fallback_count >= MAX_PROFILES / 4 {
            if let Some(victim) = self
                .profiles
                .iter()
                .filter(|(_, p)| !p.is_cgroup_profile)
                .min_by_key(|(_, p)| (p.active_buckets >= MIN_WARMUP_BUCKETS, p.last_seen_ns))
                .map(|(k, _)| k.clone())
            {
                self.profiles.remove(&victim);
                return;
            }
        }
        // 3. Only prefer evicting un-warmed profiles when they exceed 25% of table
        //    capacity; otherwise evict the globally oldest profile so new services
        //    can always warm up even when 512 profiles are already warmed.
        let unwarmed_count = self
            .profiles
            .values()
            .filter(|p| p.active_buckets < MIN_WARMUP_BUCKETS)
            .count();
        let candidate = if unwarmed_count > MAX_PROFILES / 4 {
            self.profiles
                .iter()
                .filter(|(_, p)| p.active_buckets < MIN_WARMUP_BUCKETS)
                .min_by_key(|(_, p)| p.last_seen_ns)
                .map(|(k, _)| k.clone())
        } else {
            self.profiles
                .iter()
                .min_by_key(|(_, p)| p.last_seen_ns)
                .map(|(k, _)| k.clone())
        };
        if let Some(oldest) = candidate {
            self.profiles.remove(&oldest);
        }
    }
}

fn profile_key_for(proc: &ProcessInfo) -> Option<String> {
    if let Some(cg) = proc.cgroup.as_deref() {
        if !cg.is_empty() && cg != "/" {
            return Some(cg.to_string());
        }
    }
    proc.exe
        .as_deref()
        .filter(|e| !e.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc_proc(exe: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 500,
            ppid: 1,
            uid: 33,
            comm: "worker".to_string(),
            exe: Some(exe.to_string()),
            cmdline: None,
            cgroup: Some("/system.slice/api.service".to_string()),
            starttime: Some(10),
        }
    }

    #[test]
    fn detects_novel_binary_only_after_service_warmup() {
        let mut eng = BehavioralAnomalyEngine::new();
        let normal = svc_proc("/usr/bin/node");
        for i in 1..=25u64 {
            assert!(eng
                .observe_event(&normal, true, i * 1_000_000_000)
                .is_none());
        }
        let intruder = svc_proc("/usr/bin/curl");
        let sig = eng
            .observe_event(&intruder, true, 30_000_000_000)
            .expect("first-ever binary after warmup must trigger novel_binary_in_service_profile");
        assert_eq!(sig.kind, "novel_binary_in_service_profile");
        assert_eq!(sig.novel_exe.as_deref(), Some("/usr/bin/curl"));
    }

    #[test]
    fn detects_statistical_rate_burst_via_welford_zscore() {
        let mut eng = BehavioralAnomalyEngine::new();
        let p = svc_proc("/usr/bin/node");
        // Warm up 15 one-minute buckets with steady ~3 events/min
        for min in 1..=15u64 {
            let base = min * BUCKET_WIDTH_NS;
            for j in 0..3u64 {
                assert!(eng.observe_event(&p, false, base + j * 1_000).is_none());
            }
        }
        // Minute 16: sudden burst of 20 events -> Z-score >> 5.0
        let burst_base = 16 * BUCKET_WIDTH_NS;
        let mut triggered = None;
        for j in 0..20u64 {
            if let Some(sig) = eng.observe_event(&p, false, burst_base + j * 1_000) {
                triggered = Some(sig);
            }
        }
        let sig = triggered.expect("sudden 20-event burst over 3-event baseline must alert");
        assert_eq!(sig.kind, "behavioral_rate_burst_anomaly");
        assert_eq!(sig.severity, Severity::High);
        assert!(sig.z_score.unwrap() >= 5.0);
    }
}

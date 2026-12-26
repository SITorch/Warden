//! c2.rs — bounded local beaconing detection over CONNECT telemetry (Phase 4).
//!
//! This is a *behavioural signal*, not a verdict. It watches one process's
//! repeated dials to one destination and asks a narrow question: are they
//! regular enough, over a long enough window, from a destination new to this
//! process, to be worth an analyst's attention? Everything it cannot know —
//! DNS query names, TLS/SNI, payloads, flow byte counts — is declared
//! **UNSUPPORTED** rather than inferred from a port number.
//!
//! Design rules that keep this safe to run by default:
//!
//! - **Bounded memory.** At most `max_actors` processes, `max_history`
//!   observations each, `max_destinations` known destinations each. The oldest
//!   actor is evicted at capacity; no unbounded `HashMap` growth.
//! - **Minimum evidence.** No finding until `min_dials` dials to the same
//!   destination inside the window. Bursts (interval below the floor) and
//!   long gaps (above the ceiling) are rejected rather than averaged away.
//! - **Confidence, not certainty.** The finding carries a numeric confidence,
//!   a label, the interval statistics and the ATT&CK technique. It never asks
//!   for a kill and is never more severe than High on its own.
//! - **Quality-aware.** A ring-loss ratio from Phase 1 lowers confidence; no
//!   reading caps it. A sensor that lost events has a weaker claim, not a
//!   stronger one.
//! - **Cooldown.** One finding per actor+destination per cooldown window, so a
//!   beacon cannot flood the bridge with one record per dial.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use serde::Serialize;

use crate::config::C2Rules;

/// The only input this detector can honestly consume. The other three are
/// named so that documentation and findings can say what is missing instead
/// of leaving an implicit gap that a port number might appear to fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C2Input {
    /// A kernel-stamped CONNECT record: destination, port, actor, timestamp.
    Connect,
    /// A DNS query event (name, type, rcode). No such source exists locally.
    DnsQuery,
    /// TLS metadata (SNI, ALPN, certificate). Not collected by any hook.
    TlsMetadata,
    /// Per-flow byte counts. Only per-cgroup cumulative counters exist.
    FlowBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InputSupport {
    Supported,
    Unsupported,
}

impl C2Input {
    pub fn support(self) -> InputSupport {
        match self {
            C2Input::Connect => InputSupport::Supported,
            C2Input::DnsQuery | C2Input::TlsMetadata | C2Input::FlowBytes => {
                InputSupport::Unsupported
            }
        }
    }

    pub fn unsupported_reason(self) -> Option<&'static str> {
        match self {
            C2Input::Connect => None,
            C2Input::DnsQuery => {
                Some("no DNS event source: a port-53 dial is not a DNS query; query names, types and rcodes are unavailable")
            }
            C2Input::TlsMetadata => {
                Some("no TLS metadata source: SNI/ALPN/certificate cannot be read from the shipped hooks")
            }
            C2Input::FlowBytes => {
                Some("no per-flow byte counts: only cumulative per-cgroup volume counters ship")
            }
        }
    }
}

/// Declare, in one place, every input this local detector explicitly does
/// NOT have. Embedded in each finding so a consumer cannot mistake silence
/// for coverage.
pub fn unsupported_inputs() -> Vec<(&'static str, &'static str)> {
    [C2Input::DnsQuery, C2Input::TlsMetadata, C2Input::FlowBytes]
        .into_iter()
        .filter_map(|i| i.unsupported_reason().map(|r| (i.name(), r)))
        .collect()
}

/// All four inputs, with their honest support status, embedded in the finding
/// so a consumer can see both the one source used and the three missing ones.
pub fn input_support_matrix() -> Vec<(&'static str, InputSupport)> {
    [
        C2Input::Connect,
        C2Input::DnsQuery,
        C2Input::TlsMetadata,
        C2Input::FlowBytes,
    ]
    .into_iter()
    .map(|i| (i.name(), i.support()))
    .collect()
}

impl C2Input {
    fn name(self) -> &'static str {
        match self {
            C2Input::Connect => "connect",
            C2Input::DnsQuery => "dns_query",
            C2Input::TlsMetadata => "tls_metadata",
            C2Input::FlowBytes => "flow_bytes",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectSample {
    pub ts_ns: u64,
    pub pid: u32,
    /// Clock ticks at process start, when /proc could read it. Part of the key
    /// so a recycled pid does not inherit the previous occupant's history.
    pub starttime: Option<u64>,
    /// Bare IP (no port) from the decoded CONNECT record.
    pub destination: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfidenceLabel {
    Low,
    Medium,
    High,
}

impl ConfidenceLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfidenceLabel::Low => "low",
            ConfidenceLabel::Medium => "medium",
            ConfidenceLabel::High => "high",
        }
    }
}

/// The assessment embedded verbatim in the finding's `detail` block. Every
/// number an analyst needs to judge the signal is present; nothing is hidden
/// behind a bare "malicious" flag.
#[derive(Debug, Clone, Serialize)]
pub struct C2Assessment {
    pub detector: &'static str,
    /// Stable rule-schema version. A consumer can tell a jitter-tolerant
    /// assessment from the older fixed-cadence-only one without guessing from
    /// the presence of a key.
    pub detector_version: &'static str,
    /// Which regularity model produced the finding. A jittered sequence is
    /// weaker evidence than a fixed cadence and is capped accordingly.
    pub pattern: &'static str,
    pub confidence: f64,
    pub confidence_label: ConfidenceLabel,
    pub reason: &'static str,
    /// What the telemetry actually supports. A port number is never upgraded
    /// to a protocol observation here.
    pub evidence: &'static str,
    pub technique: &'static str,
    pub technique_name: &'static str,
    pub tactic: &'static str,
    /// Structured destination for the backend's cross-layer join. The summary
    /// is prose and capped; this is the field WardenCloud anchors on so a local
    /// beacon and an NDR beacon to the same IP become one story.
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub dial_count: usize,
    pub interval_count: usize,
    pub mean_interval_secs: f64,
    /// Median and median absolute deviation of the intervals, in seconds.
    /// Robust to a single outlier; only the jittered path relies on them, but
    /// both paths ship them so the numbers are comparable across findings.
    pub median_interval_secs: f64,
    pub mad_interval_secs: f64,
    /// The decision statistic, ALWAYS computed from the same interval
    /// population as `median_interval_secs` and `mad_interval_secs`.
    pub jitter_coefficient: f64,
    /// Coefficient of variation over the full evidence window. Shipped beside
    /// the decision statistic so a reader can see when the finding depends on
    /// a recent in-band run rather than on the whole window.
    pub window_jitter_coefficient: f64,
    /// MAD/median over the current in-band run. Shipped even for fixed-cadence
    /// findings so the two populations remain comparable across findings.
    pub run_jitter_coefficient: f64,
    /// Which population produced `jitter_coefficient`, median and MAD:
    /// `full_window` or `current_in_band_run`.
    pub interval_statistics_population: &'static str,
    pub destination_novelty: bool,
    pub data_quality: &'static str,
    pub ring_loss_ratio: Option<f64>,
    pub unsupported_inputs: Vec<(&'static str, &'static str)>,
    pub input_support_matrix: Vec<(&'static str, InputSupport)>,
    /// Reiterated at the finding level: this signal must never request a kill.
    pub enforcement_requested: bool,
    /// RITA / Active Countermeasures composite beacon score in [0.0, 1.0]
    /// combining Bowley quartile skewness, MADM dispersion, IQR tightness,
    /// and normalized Shannon entropy of inter-arrival times.
    pub rita_score: f64,
    /// Bowley quartile skewness `(Q3 + Q1 - 2*Q2) / (Q3 - Q1)` in [-1.0, 1.0].
    /// Algorithmic C2 jitter clusters near 0; organic human traffic is right-skewed.
    pub bowley_skewness: f64,
    /// Interquartile range `(Q3 - Q1)` of the evaluated intervals, in seconds.
    pub iqr_interval_secs: f64,
    /// Normalized Shannon entropy of binned inter-arrival times in [0.0, 1.0].
    /// Lower entropy indicates stronger algorithmic periodicity.
    pub interval_entropy: f64,
    /// Fraction of intervals matching integer multiples (1x, 2x, 3x) of the
    /// fundamental period within ±15% tolerance (detects sleep-masked / skipped-beat C2).
    pub harmonic_ratio: f64,
    /// Number of distinct anchored processes on this host dialing the same
    /// destination within the active window (host-wide C2 convergence).
    pub convergent_actors: usize,
    /// Number of distinct destination ports used by this actor toward this IP
    /// (flags port-hopping C2 when >= 3).
    pub distinct_ports: usize,
    /// Number of distinct external destinations rotated by this actor inside
    /// the window (flags fast-flux / multi-redirector C2 when >= 3).
    pub rotating_destinations: usize,
}

#[derive(Debug, Clone)]
struct ActorState {
    /// Timestamp, destination, and whether that destination was new to this
    /// actor at the moment of the dial. Novelty must be remembered per sample:
    /// evaluating it only on the latest dial would always say "seen before"
    /// by the time enough evidence accumulates.
    observations: VecDeque<(u64, String, bool, Option<u16>)>,
    /// WARDEN-V6-22: Destination-stratified timestamp rings so rapid dials to
    /// 1-2 decoy IPs cannot flush slow C2 timestamps out of the 32-entry shared deque.
    dest_rings: HashMap<String, VecDeque<(u64, bool, Option<u16>)>>,
    known_destinations: VecDeque<String>,
    last_seen_ns: u64,
    reported: HashMap<String, u64>,
}

impl ActorState {
    fn new(now: u64) -> Self {
        Self {
            observations: VecDeque::new(),
            dest_rings: HashMap::new(),
            known_destinations: VecDeque::new(),
            last_seen_ns: now,
            reported: HashMap::new(),
        }
    }

    fn remember_destination(&mut self, dest: &str, cap: usize) -> bool {
        let novel = !self.known_destinations.iter().any(|d| d == dest);
        if novel {
            if self.known_destinations.len() == cap {
                self.known_destinations.pop_front();
            }
            self.known_destinations.push_back(dest.to_string());
        }
        novel
    }
}

/// Median of a sample, with the input left untouched. The copy is bounded by
/// the caller's `max_history`, so sorting cannot grow without limit.
fn median(values: &[u64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0
    } else {
        sorted[mid] as f64
    }
}

/// Median absolute deviation: a dispersion estimate one extreme interval
/// cannot inflate the way mean/variance can. That is precisely what a jittered
/// implant does — it varies its cadence to escape a standard-deviation rule.
fn median_absolute_deviation(values: &[u64], center: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut deviations: Vec<f64> = values.iter().map(|&v| (v as f64 - center).abs()).collect();
    deviations.sort_unstable_by(|a, b| a.total_cmp(b));
    let mid = deviations.len() / 2;
    if deviations.len().is_multiple_of(2) {
        (deviations[mid - 1] + deviations[mid]) / 2.0
    } else {
        deviations[mid]
    }
}

/// Exact quartile tuple `(Q1, Q2, Q3)` over a slice of nanosecond intervals.
fn quartiles(values: &[u64]) -> (f64, f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut s = values.to_vec();
    s.sort_unstable();
    let n = s.len();
    let q2 = median(&s);
    let lower = &s[..n / 2];
    let upper = &s[n.div_ceil(2)..];
    let q1 = if lower.is_empty() { q2 } else { median(lower) };
    let q3 = if upper.is_empty() { q2 } else { median(upper) };
    (q1, q2, q3)
}

/// RITA / Active Countermeasures Bowley quartile skewness:
/// `S_B = (Q3 + Q1 - 2*Q2) / (Q3 - Q1)`. Returns `0.0` when `Q3 == Q1`
/// (zero-dispersion robotic cadence).
fn bowley_skewness(q1: f64, q2: f64, q3: f64) -> f64 {
    let iqr = q3 - q1;
    if iqr <= f64::EPSILON {
        0.0
    } else {
        ((q3 + q1 - 2.0 * q2) / iqr).clamp(-1.0, 1.0)
    }
}

/// Normalized Shannon entropy in `[0.0, 1.0]` over histogrammed inter-arrival
/// intervals (up to 8 equal-width bins). Zero means identical intervals;
/// values near 1.0 mean uniformly chaotic spacing.
fn normalized_interval_entropy(values: &[u64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let min_v = *values.iter().min().unwrap_or(&0);
    let max_v = *values.iter().max().unwrap_or(&0);
    if max_v == min_v {
        return 0.0;
    }
    const BINS: usize = 8;
    let mut counts = [0usize; BINS];
    let span = (max_v - min_v) as f64;
    for &v in values {
        let idx = ((((v - min_v) as f64) / span) * (BINS - 1) as f64).floor() as usize;
        counts[idx.min(BINS - 1)] += 1;
    }
    let n = values.len() as f64;
    let mut h = 0.0_f64;
    for c in counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    let max_h = (BINS as f64).log2();
    (h / max_h).clamp(0.0, 1.0)
}

/// Fraction of intervals that land within ±15% of an integer multiple `k * T`
/// (`k in 1..=3`) of the estimated fundamental period `T` (first quartile).
/// Catches sleep-masked beacons that occasionally skip a beat.
fn harmonic_periodicity_ratio(values: &[u64], min_ns: u64, max_ns: u64) -> (f64, f64, usize) {
    // RC7-248: Analyze the trailing in-band run (`min_ns <= v <= max_ns`) so one
    // earlier dormant gap does not permanently blind harmonic detection.
    let in_band = values
        .iter()
        .rev()
        .take_while(|&&v| v >= min_ns && v <= max_ns)
        .count();
    if in_band == 0 {
        return (0.0, 0.0, 0);
    }
    let slice = &values[values.len() - in_band..];
    let (q1, _, _) = quartiles(slice);
    let base = q1.max(1.0);
    if base < min_ns as f64 || base > max_ns as f64 {
        return (0.0, base, 0);
    }
    let mut matched = 0usize;
    let mut base_hits = 0usize;
    let mut skipped_beats = 0usize;
    for &v in slice {
        let ratio = v as f64 / base;
        let k = ratio.round();
        if (1.0..=3.0).contains(&k) && ((ratio - k).abs() / k) <= 0.15 {
            matched += 1;
            if k < 1.5 {
                base_hits += 1;
            } else {
                skipped_beats += 1;
            }
        }
    }
    // R25-T2-06: Require at least one observed interval near 1 * base so an
    // interpolated Q1 hinge (e.g. [10, 60, 60, 60] -> Q1=35) cannot register
    // steady intervals as spurious 2x skipped beats.
    if base_hits == 0 {
        return (0.0, base, 0);
    }
    (matched as f64 / slice.len() as f64, base, skipped_beats)
}

/// RITA-inspired composite beacon score in `[0.0, 1.0]` combining:
/// 1. Bowley skewness symmetry (`1 - |S_B|`),
/// 2. MADM dispersion tightness (`1 - min(1, MAD / median)`),
/// 3. IQR compactness (`1 - min(1, IQR / (2 * median))`),
/// 4. Low normalized Shannon entropy (`1 - H_norm`).
fn compute_rita_score(q1: f64, q2: f64, q3: f64, mad: f64, entropy: f64) -> (f64, f64, f64) {
    let skew = bowley_skewness(q1, q2, q3);
    let iqr = (q3 - q1).max(0.0);
    let center = q2.max(1.0);
    let skew_score = 1.0 - skew.abs();
    let mad_score = 1.0 - (mad / center).min(1.0);
    let iqr_score = 1.0 - (iqr / (2.0 * center)).min(1.0);
    let entropy_score = 1.0 - entropy;
    let composite =
        (0.30 * skew_score + 0.30 * mad_score + 0.20 * iqr_score + 0.20 * entropy_score)
            .clamp(0.0, 1.0);
    (composite, skew, iqr)
}

const MAX_COMM_DEST_RINGS: usize = 2048;
const C2_PRUNE_INTERVAL_NS: u64 = 5_000_000_000;

/// Per-process, destination-scoped beacon tracker. All mutation happens behind
/// `Detector`'s `RefCell` on the single-threaded event loop.
pub struct C2Tracker {
    enabled: bool,
    min_dials: usize,
    window: Duration,
    min_interval: Duration,
    max_interval: Duration,
    max_jitter: f64,
    cooldown: Duration,
    max_actors: usize,
    max_history: usize,
    max_destinations: usize,
    actors: HashMap<(u32, Option<u64>), ActorState>,
    /// Bounded host-wide index (`dest_ip -> actor_key -> last_ts_ns`) for
    /// cross-process C2 convergence detection (capped at 1024 destinations).
    dest_actors: HashMap<String, HashMap<(u32, Option<u64>), u64>>,
    dest_last_activity_ns: HashMap<String, u64>,
    /// W8-M20: Secondary `(normalized_dest, port)` beacon ring to catch fork-per-beacon
    /// implants that spawn a fresh `(pid, starttime)` on every dial, with independent
    /// pruning and cooldown tracking.
    comm_dest_rings: HashMap<(String, Option<u16>), VecDeque<u64>>,
    comm_reported: HashMap<(String, Option<u16>), u64>,
    last_prune_ns: u64,
}

impl C2Tracker {
    pub fn new(rules: C2Rules) -> Self {
        Self {
            enabled: rules.enabled,
            min_dials: rules.min_dials.max(3),
            window: Duration::from_secs(rules.window_secs.max(60)),
            min_interval: Duration::from_secs(rules.min_interval_secs),
            max_interval: Duration::from_secs(rules.max_interval_secs.max(1)),
            max_jitter: rules.max_jitter.clamp(0.05, 2.0),
            cooldown: Duration::from_secs(rules.cooldown_secs.max(60)),
            max_actors: rules.max_actors.max(1),
            max_history: rules.max_history.max(2),
            max_destinations: rules.max_destinations.max(1),
            actors: HashMap::new(),
            dest_actors: HashMap::new(),
            dest_last_activity_ns: HashMap::new(),
            comm_dest_rings: HashMap::new(),
            comm_reported: HashMap::new(),
            last_prune_ns: 0,
        }
    }

    /// Drop actors whose last observation is older than twice the window, and
    /// enforce the hard actor cap by evicting the least recently seen one.
    fn prune(&mut self, now: u64) {
        self.last_prune_ns = now;
        let cutoff = now.saturating_sub(2 * self.window.as_nanos().min(u64::MAX as u128) as u64);
        self.actors.retain(|_, s| s.last_seen_ns >= cutoff);
        let dest_activity = &mut self.dest_last_activity_ns;
        self.dest_actors.retain(|k, m| {
            m.retain(|_, ts| *ts >= cutoff);
            if m.is_empty() {
                dest_activity.remove(k);
                false
            } else {
                true
            }
        });
        // R26-T1-03: Single O(N log N) sort eviction instead of repeated O(N^2) min_by_key scans.
        if self.dest_actors.len() > 1024 {
            let excess = self.dest_actors.len() - 1024;
            let mut by_age: Vec<(String, u64)> = self
                .dest_last_activity_ns
                .iter()
                .map(|(k, &ts)| (k.clone(), ts))
                .collect();
            by_age.sort_unstable_by_key(|(_, ts)| *ts);
            for (k, _) in by_age.into_iter().take(excess) {
                self.dest_actors.remove(&k);
                self.dest_last_activity_ns.remove(&k);
            }
        }
        // W8-M20 / R15-M-04: Prune stale fork-per-beacon rings and cooldown entries.
        self.comm_dest_rings.retain(|_, q| {
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
        let cd_cutoff = now.saturating_sub(self.cooldown.as_nanos().min(u64::MAX as u128) as u64);
        self.comm_reported.retain(|_, ts| *ts >= cd_cutoff);
        self.evict_comm_dest_rings_to(MAX_COMM_DEST_RINGS, now);
        self.evict_comm_reported_to(MAX_COMM_DEST_RINGS, now);
        self.enforce_actor_cap();
    }

    /// R37-T2-01: Amortized O(N) batch eviction for `comm_dest_rings` using
    /// `select_nth_unstable_by_key` to avoid O(N^2) scans under destination-churn floods.
    fn evict_comm_dest_rings_map(
        rings: &mut HashMap<(String, Option<u16>), VecDeque<u64>>,
        cap: usize,
        now: u64,
        window: Duration,
        min_interval: Duration,
    ) {
        if rings.len() <= cap {
            return;
        }
        let window_cutoff = now.saturating_sub(window.as_nanos().min(u64::MAX as u128) as u64);
        let min_gap_ns = min_interval.as_nanos().min(u64::MAX as u128) as u64;
        let excess = rings.len() - cap;
        let batch = excess.max(cap / 16).max(1).min(rings.len());
        let mut ranked: Vec<((bool, usize, u64), (String, Option<u16>))> = rings
            .iter()
            .map(|(k, q)| {
                let last = q.back().copied().unwrap_or(0);
                let is_live = last >= window_cutoff;
                let mut count = 0usize;
                let mut prev = 0u64;
                for &ts in q {
                    if count == 0 || ts.saturating_sub(prev) >= min_gap_ns {
                        count += 1;
                        prev = ts;
                    }
                }
                ((is_live, count, last), k.clone())
            })
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by_key(batch - 1, |(score, _)| *score);
        }
        for (_, k) in ranked.into_iter().take(batch) {
            rings.remove(&k);
        }
    }

    fn evict_comm_dest_rings_to(&mut self, cap: usize, now: u64) {
        Self::evict_comm_dest_rings_map(
            &mut self.comm_dest_rings,
            cap,
            now,
            self.window,
            self.min_interval,
        );
    }

    fn evict_comm_reported_map(
        reported: &mut HashMap<(String, Option<u16>), u64>,
        cap: usize,
        now: u64,
        cooldown: Duration,
    ) {
        if reported.len() <= cap {
            return;
        }
        let cd_cutoff = now.saturating_sub(cooldown.as_nanos().min(u64::MAX as u128) as u64);
        reported.retain(|_, ts| *ts >= cd_cutoff);
        if reported.len() <= cap {
            return;
        }
        let excess = reported.len() - cap;
        let batch = excess.max(cap / 16).max(1).min(reported.len());
        let mut ranked: Vec<(u64, (String, Option<u16>))> = reported
            .iter()
            .map(|(k, &ts)| (ts, k.clone()))
            .collect();
        if batch < ranked.len() {
            ranked.select_nth_unstable_by_key(batch - 1, |(ts, _)| *ts);
        }
        for (_, k) in ranked.into_iter().take(batch) {
            reported.remove(&k);
        }
    }

    /// R37-T2-01: Amortized O(N) cooldown expiration + batch eviction for `comm_reported`.
    fn evict_comm_reported_to(&mut self, cap: usize, now: u64) {
        Self::evict_comm_reported_map(&mut self.comm_reported, cap, now, self.cooldown);
    }

    fn enforce_actor_cap(&mut self) {
        while self.actors.len() > self.max_actors {
            let oldest = self
                .actors
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ns)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    self.actors.remove(&k);
                    let dest_activity = &mut self.dest_last_activity_ns;
                    self.dest_actors.retain(|dk, m| {
                        m.remove(&k);
                        if m.is_empty() {
                            dest_activity.remove(dk);
                            false
                        } else {
                            true
                        }
                    });
                }
                None => break,
            }
        }
    }

    /// Record one CONNECT and, if the evidence is sufficient, return an
    /// assessment. `ring_loss_ratio` is the Phase 1 measurement for the
    /// current sensor window; `None` means it could not be read.
    pub fn observe(
        &mut self,
        sample: &ConnectSample,
        ring_loss_ratio: Option<f64>,
    ) -> Option<C2Assessment> {
        if !self.enabled || sample.destination.is_empty() || sample.ts_ns == 0 {
            return None;
        }
        let canon_dest = crate::net_canon::canonicalize_ip_str(&sample.destination)
            .unwrap_or_else(|| sample.destination.to_ascii_lowercase());
        let key = (sample.pid, sample.starttime);
        // The ring is per-CPU, so record order is not a timestamp order. A
        // re-delivered or cross-CPU-late CONNECT must not be appended behind a
        // newer one: `w[1] - w[0]` below would underflow, and even where it did
        // not panic it would turn a clock anomaly into a "negative" interval
        // that no honest beacon assessment may rest on. Reject the sample before
        // pruning, so a late record cannot evict a live actor either.
        if self
            .actors
            .get(&key)
            .is_some_and(|state| sample.ts_ns < state.last_seen_ns)
        {
            return None;
        }
        if self.last_prune_ns == 0
            || sample.ts_ns.saturating_sub(self.last_prune_ns) >= C2_PRUNE_INTERVAL_NS
        {
            self.prune(sample.ts_ns);
        }
        // Labeled block: every "not enough evidence" path breaks out with None,
        // so the actor-cap enforcement below runs on EVERY event — including
        // the one that created the actor. A plain `return None` here would let
        // the newest actor leave the map one over its hard bound.
        let result = 'evaluate: {
            let state = self
                .actors
                .entry(key)
                .or_insert_with(|| ActorState::new(sample.ts_ns));
            state.last_seen_ns = sample.ts_ns;
            let novelty = state.remember_destination(&canon_dest, self.max_destinations);
            state.observations.push_back((
                sample.ts_ns,
                canon_dest.clone(),
                novelty,
                sample.port,
            ));
            while state.observations.len() > self.max_history {
                state.observations.pop_front();
            }
            // WARDEN-V6-22 + R26-T1-01: Mirror into destination-stratified ring
            // (bounded to max_destinations). Evict entries stale past `window`
            // first, then rank by distinct min_interval cycles (never raw q.len())
            // so high-rate sub-floor decoy floods cannot pin all 32 slots.
            if !state.dest_rings.contains_key(&canon_dest)
                && state.dest_rings.len() >= self.max_destinations
            {
                let win_cutoff = sample.ts_ns.saturating_sub(self.window.as_nanos().min(u64::MAX as u128) as u64);
                let min_gap = self.min_interval.as_nanos().min(u64::MAX as u128) as u64;
                let distinct_dest_cycles = |q: &VecDeque<(u64, bool, Option<u16>)>| -> usize {
                    let mut count = 0usize;
                    let mut prev = 0u64;
                    for &(t, _, _) in q {
                        if count == 0 || t.saturating_sub(prev) >= min_gap {
                            count += 1;
                            prev = t;
                        }
                    }
                    count
                };
                if let Some(victim_d) = state
                    .dest_rings
                    .iter()
                    .min_by_key(|(_, q)| {
                        let last = q.back().map_or(0, |(t, _, _)| *t);
                        let is_live = last >= win_cutoff;
                        (is_live, distinct_dest_cycles(q), last)
                    })
                    .map(|(d, _)| d.clone())
                {
                    state.dest_rings.remove(&victim_d);
                }
            }
            let dring = state
                .dest_rings
                .entry(canon_dest.clone())
                .or_default();
            dring.push_back((sample.ts_ns, novelty, sample.port));
            // RASA-054: Retain enough raw samples so sub-floor multi-tap bursts
            // (e.g. double/triple retry per wake cycle) do not evict prior cycles
            // before burst coalescing runs.
            let dest_ring_cap = self.max_history.saturating_mul(4).max(self.max_history);
            while dring.len() > dest_ring_cap {
                dring.pop_front();
            }

            // Record host-wide convergence for this destination (bounded inner map).
            let cutoff = sample.ts_ns.saturating_sub(self.window.as_nanos().min(u64::MAX as u128) as u64);
            // R26-T1-03 / R32-T2-04: Enforce 1024-entry dest_actors cap on insert using
            // amortized 10% batch eviction (after reaping expired entries) to avoid
            // O(1024) per-insert linear scans when pinned at capacity.
            if !self.dest_actors.contains_key(&canon_dest) && self.dest_actors.len() >= 1024 {
                self.dest_last_activity_ns.retain(|_, ts| *ts >= cutoff);
                self.dest_actors
                    .retain(|k, _| self.dest_last_activity_ns.contains_key(k));
                if self.dest_actors.len() >= 1024 {
                    let target_evict = (1024usize / 10).max(1);
                    let mut by_age: Vec<(String, u64)> = self
                        .dest_last_activity_ns
                        .iter()
                        .map(|(k, &ts)| (k.clone(), ts))
                        .collect();
                    by_age.sort_unstable_by_key(|(_, ts)| *ts);
                    for (oldest_k, _) in by_age.into_iter().take(target_evict) {
                        self.dest_actors.remove(&oldest_k);
                        self.dest_last_activity_ns.remove(&oldest_k);
                    }
                }
            }
            let convergent_actors = {
                let entry = self
                    .dest_actors
                    .entry(canon_dest.clone())
                    .or_default();
                entry.insert(key, sample.ts_ns);
                self.dest_last_activity_ns
                    .entry(canon_dest.clone())
                    .and_modify(|ts| *ts = (*ts).max(sample.ts_ns))
                    .or_insert(sample.ts_ns);
                if entry.len() > 256 {
                    entry.retain(|_, ts| *ts >= cutoff);
                    while entry.len() > 256 {
                        if let Some(oldest_k) =
                            entry.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| *k)
                        {
                            entry.remove(&oldest_k);
                        } else {
                            break;
                        }
                    }
                }
                entry.values().filter(|&&ts| ts >= cutoff).count()
            };

            // WARDEN-V6-22: Read per-destination samples from the stratified ring so
            // decoy IPs cannot flush slow C2 cadence out of `observations`.
            let samples: Vec<(u64, bool, Option<u16>)> = state
                .dest_rings
                .get(&canon_dest)
                .map(|q| {
                    q.iter()
                        .filter(|(ts, _, _)| *ts >= cutoff)
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            let distinct_ports = samples
                .iter()
                .filter_map(|(_, _, p)| *p)
                .collect::<HashSet<u16>>()
                .len();

            // Actor-wide observations across all destinations (for fast-flux /
            // rotating-redirector C2 detection when no single IP hits min_dials).
            let actor_window: Vec<(u64, &str, bool)> = state
                .observations
                .iter()
                .filter(|(ts, _, _, _)| *ts >= cutoff)
                .map(|(ts, d, new, _)| (*ts, d.as_str(), *new))
                .collect();
            let rotating_destinations = actor_window
                .iter()
                .map(|(_, d, _)| *d)
                .collect::<HashSet<&str>>()
                .len();

            let mut times: Vec<u64> = samples.iter().map(|(ts, _, _)| *ts).collect();
            let mut sequence_novelty = samples.first().is_some_and(|(_, new, _)| *new);
            let mut rotating_mode = false;
            let mut fork_per_beacon_mode = false;

            // If single-destination dials haven't crossed min_dials, check if the
            // actor is rotating across >= 3 distinct external destinations on a
            // rhythmic actor-wide cadence (MITRE T1568 / T1008).
            // WARDEN-V6-22: Record in bounded `(comm, dest)` secondary ring for
            // fork-per-beacon detection across short-lived child PIDs.
            let comm_times: Vec<u64> = {
                // R41-T2-01: Key fork-per-beacon ring port-agnostically on canon_dest
                // so rotating destination ports across short-lived children still
                // accumulates in one ring, and use distinct-cycle batch eviction.
                let ckey = (canon_dest.clone(), None);
                if !self.comm_dest_rings.contains_key(&ckey)
                    && self.comm_dest_rings.len() >= MAX_COMM_DEST_RINGS
                {
                    Self::evict_comm_dest_rings_map(
                        &mut self.comm_dest_rings,
                        MAX_COMM_DEST_RINGS.saturating_sub(1),
                        sample.ts_ns,
                        self.window,
                        self.min_interval,
                    );
                }
                let q = self.comm_dest_rings.entry(ckey).or_default();
                if q.back().is_none_or(|&last| sample.ts_ns >= last) {
                    q.push_back(sample.ts_ns);
                    while q.len() > self.max_history {
                        q.pop_front();
                    }
                }
                q.iter().copied().filter(|&ts| ts >= cutoff).collect()
            };

            if times.len() <= self.min_dials {
                if rotating_destinations >= 3 && actor_window.len() > self.min_dials {
                    times = actor_window.iter().map(|(ts, _, _)| *ts).collect();
                    sequence_novelty = actor_window.first().is_some_and(|(_, _, new)| *new);
                    rotating_mode = true;
                } else if convergent_actors >= self.min_dials && comm_times.len() > self.min_dials {
                    times = comm_times;
                    sequence_novelty = true;
                    fork_per_beacon_mode = true;
                } else {
                    break 'evaluate None;
                }
            }

            let min_ns = self.min_interval.as_nanos().min(u64::MAX as u128) as u64;
            let max_ns = self.max_interval.as_nanos().min(u64::MAX as u128) as u64;
            // RASA-054: Coalesce sub-floor (< min_interval) burst dials within a single
            // wake cycle while ensuring continuous < min_interval floods collapse into a
            // single cluster (preserving rejection of steady retry floods).
            let times = coalesce_subfloor_bursts(times, min_ns);
            let intervals_ns: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
            if intervals_ns.len() < self.min_dials {
                break 'evaluate None;
            }
            let n = intervals_ns.len() as f64;
            let mean_ns = intervals_ns.iter().sum::<u64>() as f64 / n;
            let variance = intervals_ns
                .iter()
                .map(|&d| (d as f64 - mean_ns).powi(2))
                .sum::<f64>()
                / n;
            let window_jitter = variance.sqrt() / mean_ns.max(1.0);
            let mut median_ns = median(&intervals_ns);
            let mut mad_ns = median_absolute_deviation(&intervals_ns, median_ns);
            let mut decision_jitter = window_jitter;
            let mut statistics_population = if rotating_mode {
                "actor_multi_dest_window"
            } else {
                "full_window"
            };

            let fixed_ok = !rotating_mode
                && intervals_ns.iter().all(|&d| d >= min_ns && d <= max_ns)
                && window_jitter <= self.max_jitter;

            let in_band = intervals_ns
                .iter()
                .rev()
                .take_while(|&&d| d >= min_ns && d <= max_ns)
                .count();
            let run = &intervals_ns[intervals_ns.len() - in_band..];
            let run_median = median(run);
            let run_mad = median_absolute_deviation(run, run_median);
            let run_jitter = run_mad / run_median.max(1.0);
            let jittered_ok = !rotating_mode
                && !fixed_ok
                && in_band > self.min_dials
                && run_median >= min_ns as f64
                && run_median <= max_ns as f64
                && run_jitter <= self.max_jitter;

            // Compute RITA / Active Countermeasures metrics & harmonic periodicity.
            // R26-T1-04: Evaluate trailing in-band `run` whenever `in_band >= self.min_dials`
            // and `!fixed_ok`, so pre-gap outliers do not dilute RITA scores on genuine
            // sleep-masked beacons while requiring symmetric `in_band >= self.min_dials` gating.
            let use_run = jittered_ok || (!fixed_ok && in_band >= self.min_dials && in_band < intervals_ns.len());
            let eval_pop: &[u64] = if use_run { run } else { &intervals_ns };
            let (q1, q2, q3) = quartiles(eval_pop);
            let entropy = normalized_interval_entropy(eval_pop);
            let (rita_score, bowley_skew, iqr_ns) = compute_rita_score(
                q1,
                q2,
                q3,
                if use_run { run_mad } else { mad_ns },
                entropy,
            );
            let (harmonic_ratio, harmonic_base, skipped_beats) =
                harmonic_periodicity_ratio(&intervals_ns, min_ns, max_ns);

            // Harmonic / sleep-masked C2: trailing in-band run has >= min_dials intervals,
            // CV exceeds max_jitter because of >= 2 skipped beats (2x/3x),
            // and >= 85% of intervals align tightly to integer multiples of base period.
            let harmonic_ok = !rotating_mode
                && !fixed_ok
                && in_band >= self.min_dials
                && skipped_beats >= 2
                && harmonic_ratio >= 0.85
                && rita_score >= 0.45;

            // RC7-248: Extend rotating multi-destination C2 to catch jittered trailing
            // runs (MAD-based) and harmonic sleep-masked cadences alongside strict fixed cadence.
            let rotating_fixed = rotating_mode
                && intervals_ns.iter().all(|&d| d >= min_ns && d <= max_ns)
                && window_jitter <= self.max_jitter
                && rita_score >= 0.65;
            let rotating_jittered = rotating_mode
                && !rotating_fixed
                && in_band > self.min_dials
                && run_median >= min_ns as f64
                && run_median <= max_ns as f64
                && run_jitter <= self.max_jitter
                && rita_score >= 0.55;
            let rotating_harmonic = rotating_mode
                && !rotating_fixed
                && in_band >= self.min_dials
                && skipped_beats >= 2
                && harmonic_ratio >= 0.85
                && rita_score >= 0.45;
            let rotating_ok = rotating_fixed || rotating_jittered || rotating_harmonic;

            if harmonic_ok || rotating_harmonic {
                median_ns = harmonic_base;
                statistics_population = "harmonic_multiples";
            } else if jittered_ok || rotating_jittered {
                median_ns = run_median;
                mad_ns = run_mad;
                decision_jitter = run_jitter;
                statistics_population = "current_in_band_run";
            }

            if !fixed_ok && !jittered_ok && !harmonic_ok && !rotating_ok {
                break 'evaluate None;
            }

            let port_hopping = !rotating_mode && distinct_ports >= 3;
            let (pattern, reason, regularity, cap) = if fixed_ok && port_hopping {
                (
                    "port_hopping_cadence",
                    "port_hopping_c2_beaconing",
                    1.0 - window_jitter / self.max_jitter,
                    1.0,
                )
            } else if fixed_ok {
                (
                    "fixed_cadence",
                    "periodic_connect_beaconing",
                    1.0 - window_jitter / self.max_jitter,
                    1.0,
                )
            } else if harmonic_ok {
                (
                    "harmonic_cadence",
                    "harmonic_connect_beaconing",
                    harmonic_ratio,
                    0.78,
                )
            } else if jittered_ok {
                (
                    "jittered_cadence",
                    "jittered_connect_beaconing",
                    1.0 - run_jitter / self.max_jitter,
                    0.72,
                )
            } else {
                (
                    "rotating_multi_dest",
                    "rotating_c2_beaconing",
                    (1.0 - decision_jitter / self.max_jitter)
                        .max(harmonic_ratio)
                        .max(rita_score),
                    0.82,
                )
            };

            // RC7-259: Key rotating C2 cooldown on the sorted set of rotating
            // destinations so rotating onto a brand-new set of IPs alerts immediately.
            let cooldown_key = if rotating_ok {
                let mut dests: Vec<&str> = actor_window
                    .iter()
                    .map(|(_, d, _)| *d)
                    .collect::<HashSet<&str>>()
                    .into_iter()
                    .collect();
                dests.sort_unstable();
                let mut h: u64 = 0xcbf29ce484222325;
                for d in dests {
                    for b in d.as_bytes() {
                        h ^= *b as u64;
                        h = h.wrapping_mul(0x100000001b3);
                    }
                    h ^= b'|' as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                format!("__rotating_c2__:{h:016x}")
            } else {
                canon_dest.clone()
            };
            let evidence = (intervals_ns.len() as f64 / self.min_dials as f64).min(1.0);
            let mut confidence = (0.30 + 0.25 * evidence + 0.20 * regularity).min(cap);
            if sequence_novelty {
                confidence += 0.10;
            }
            if convergent_actors >= 2 && !rotating_ok {
                confidence += 0.08;
            }
            let (data_quality, ring_loss_ratio) = match ring_loss_ratio {
                Some(r) if r <= 0.01 => ("VERIFIED_CLEAN", Some(r)),
                Some(r) => {
                    confidence -= r.min(0.30);
                    ("DEGRADED", Some(r))
                }
                None => {
                    confidence = confidence.min(0.65);
                    ("UNKNOWN", None)
                }
            };
            let (technique, technique_name, evidence, port_53_only) = if rotating_ok {
                (
                    "T1568",
                    "Dynamic Resolution / Multi-Redirector Fallback C2",
                    "rhythmic actor-wide CONNECT cadence rotating across multiple external destinations",
                    false,
                )
            } else if port_hopping {
                (
                    "T1571",
                    "Non-Standard Port / Port-Hopping C2",
                    "periodic CONNECT to one destination rotating across multiple destination ports",
                    false,
                )
            } else if harmonic_ok {
                (
                    "T1029",
                    "Scheduled Transfer / Harmonic Sleep-Masked Beaconing",
                    "CONNECT intervals align to integer multiples (1x-3x) of a fundamental period",
                    false,
                )
            } else {
                match sample.port {
                    Some(53) => (
                        "T1095",
                        "Non-Layer Protocol / Application Layer Protocol",
                        "DNS-like port-53 CONNECT activity only; no DNS query metadata was observed",
                        true,
                    ),
                    Some(80 | 443 | 8080 | 8443) => (
                        "T1071.001",
                        "Application Layer Protocol: Web Protocols",
                        "periodic CONNECT to a common web-protocol port; no payload or SNI observed",
                        false,
                    ),
                    _ => (
                        "T1095",
                        "Non-Layer Protocol / Application Layer Protocol",
                        "periodic CONNECT to a destination and port; no application metadata observed",
                        false,
                    ),
                }
            };
            let confidence = if port_53_only {
                // Port 53 without a DNS query is weaker evidence than a web
                // port is for T1071.001; keep the beacon signal, but do not
                // present it with web-protocol-level certainty.
                confidence.min(0.65)
            } else {
                confidence
            };
            let confidence = confidence.clamp(0.0, cap);
            if confidence < 0.45 {
                break 'evaluate None;
            }
            // W8-M20: Enforce host-wide cooldown for fork-per-beacon detections so
            // fresh PIDs cannot bypass cooldown on every dial.
            if fork_per_beacon_mode {
                let fkey = (canon_dest.clone(), None);
                if let Some(&last) = self.comm_reported.get(&fkey) {
                    if sample.ts_ns.saturating_sub(last) < self.cooldown.as_nanos().min(u64::MAX as u128) as u64 {
                        break 'evaluate None;
                    }
                }
                if self.comm_reported.len() >= MAX_COMM_DEST_RINGS
                    && !self.comm_reported.contains_key(&fkey)
                {
                    Self::evict_comm_reported_map(
                        &mut self.comm_reported,
                        MAX_COMM_DEST_RINGS.saturating_sub(1),
                        sample.ts_ns,
                        self.cooldown,
                    );
                }
                self.comm_reported.insert(fkey, sample.ts_ns);
            }
            if let Some(&last) = state.reported.get(&cooldown_key) {
                if sample.ts_ns.saturating_sub(last) < self.cooldown.as_nanos().min(u64::MAX as u128) as u64 {
                    break 'evaluate None;
                }
            }
            // WRD-30: Bound per-actor `reported` map to 256 entries to prevent memory growth.
            if state.reported.len() >= 256 && !state.reported.contains_key(&cooldown_key) {
                if let Some(oldest_k) = state
                    .reported
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    state.reported.remove(&oldest_k);
                }
            }
            state.reported.insert(cooldown_key, sample.ts_ns);
            let confidence_label = if confidence >= 0.75 {
                ConfidenceLabel::High
            } else if confidence >= 0.55 {
                ConfidenceLabel::Medium
            } else {
                ConfidenceLabel::Low
            };

            break 'evaluate Some(C2Assessment {
                detector: "local_beaconing_v1",
                detector_version: "2",
                pattern,
                confidence,
                confidence_label,
                reason,
                evidence,
                technique,
                technique_name,
                tactic: "Command and Control",
                dest_ip: canon_dest.clone(),
                dest_port: sample.port,
                dial_count: times.len(),
                interval_count: intervals_ns.len(),
                mean_interval_secs: mean_ns / 1_000_000_000.0,
                median_interval_secs: median_ns / 1_000_000_000.0,
                mad_interval_secs: mad_ns / 1_000_000_000.0,
                jitter_coefficient: decision_jitter,
                window_jitter_coefficient: window_jitter,
                run_jitter_coefficient: run_jitter,
                interval_statistics_population: statistics_population,
                destination_novelty: sequence_novelty,
                data_quality,
                ring_loss_ratio,
                unsupported_inputs: unsupported_inputs(),
                input_support_matrix: input_support_matrix(),
                enforcement_requested: false,
                rita_score,
                bowley_skewness: bowley_skew,
                iqr_interval_secs: iqr_ns / 1_000_000_000.0,
                interval_entropy: entropy,
                harmonic_ratio,
                convergent_actors,
                distinct_ports,
                rotating_destinations,
            });
        };
        self.enforce_actor_cap();
        result
    }
}

/// RASA-054: Coalesce sub-floor (`< min_ns`) burst dials within a single wake
/// cycle so double/triple retry bursts preserve cadence, while continuous
/// sub-floor floods merge into a single cluster and remain rejected.
fn coalesce_subfloor_bursts(times: Vec<u64>, min_ns: u64) -> Vec<u64> {
    if times.len() <= 1 || min_ns == 0 {
        return times;
    }
    // R37-T2-02: Rapid sub-floor bursts (< min_ns / 2) still advance `prev_raw`
    // (preserving RASA-054 flood rejection), while near-floor decoy dials
    // (`min_ns / 2 <= gap_raw < min_ns`) do not advance `prev_raw` and cannot
    // chain together to swallow periodic beacons.
    let burst_gap_ns = (min_ns / 2).max(1);
    let mut collapsed = Vec::with_capacity(times.len());
    let mut prev_raw = times[0];
    let mut prev_kept = times[0];
    collapsed.push(prev_kept);
    for &t in &times[1..] {
        let gap_raw = t.saturating_sub(prev_raw);
        let gap_kept = t.saturating_sub(prev_kept);
        if gap_raw >= min_ns && gap_kept >= min_ns {
            collapsed.push(t);
            prev_kept = t;
            prev_raw = t;
        } else if gap_raw < burst_gap_ns {
            prev_raw = t;
        }
    }
    collapsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> C2Rules {
        C2Rules {
            enabled: true,
            min_dials: 6,
            window_secs: 3600,
            min_interval_secs: 10,
            max_interval_secs: 600,
            max_jitter: 0.5,
            cooldown_secs: 900,
            max_actors: 4,
            max_history: 16,
            max_destinations: 8,
        }
    }

    fn dial(sec: u64) -> ConnectSample {
        // +1 keeps the synthetic epoch off zero: a real ring record with
        // ts_ns == 0 carries no kernel timestamp and is rejected by the
        // detector, so tests that need a valid clock must not use it.
        ConnectSample {
            ts_ns: (sec + 1) * 1_000_000_000,
            pid: 42,
            starttime: Some(7),
            destination: "203.0.113.9".to_string(),
            port: Some(443),
        }
    }

    /// A beacon with ±20% jitter on a 60-second cadence.
    fn jittery_beacon() -> Vec<ConnectSample> {
        [0, 49, 121, 179, 240, 310, 358]
            .into_iter()
            .map(dial)
            .collect()
    }

    #[test]
    fn unsupported_inputs_are_declared_not_guessed() {
        assert_eq!(C2Input::Connect.support(), InputSupport::Supported);
        for input in [C2Input::DnsQuery, C2Input::TlsMetadata, C2Input::FlowBytes] {
            assert_eq!(input.support(), InputSupport::Unsupported);
            assert!(input.unsupported_reason().unwrap().len() > 20);
        }
        let matrix = input_support_matrix();
        assert_eq!(matrix.len(), 4);
        assert_eq!(matrix[0], ("connect", InputSupport::Supported));
        assert_eq!(matrix[1].1, InputSupport::Unsupported);
        let declared = unsupported_inputs();
        assert_eq!(declared.len(), 3);
        assert!(declared.iter().any(|(n, _)| *n == "dns_query"));
        assert!(declared.iter().any(|(n, _)| *n == "tls_metadata"));
        assert!(declared.iter().any(|(n, _)| *n == "flow_bytes"));
    }

    #[test]
    fn a_regular_beacon_reaches_a_confidence_bearing_finding() {
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for d in jittery_beacon() {
            if found.is_none() {
                found = tracker.observe(&d, Some(0.0));
            }
        }
        let a = found.expect("seven jittered dials are enough evidence");
        assert_eq!(a.reason, "periodic_connect_beaconing");
        assert_eq!(a.technique, "T1071.001");
        assert_eq!(a.tactic, "Command and Control");
        assert_eq!(a.dial_count, 7);
        assert!(a.jitter_coefficient <= 0.5);
        assert!(a.confidence >= 0.45);
        assert!(!a.enforcement_requested);
        assert_eq!(a.data_quality, "VERIFIED_CLEAN");
        assert_eq!(a.unsupported_inputs.len(), 3);
    }

    #[test]
    fn a_benign_burst_never_fires() {
        let mut tracker = C2Tracker::new(rules());
        // Twenty dials in ten seconds: a retry loop, not a beacon.
        let mut found = None;
        for i in 0..20u64 {
            if found.is_none() {
                found = tracker.observe(&dial(i), Some(0.0));
            }
        }
        assert!(found.is_none(), "a sub-floor burst must be rejected");
    }

    #[test]
    fn zero_and_rewound_kernel_timestamps_are_never_counted() {
        let mut tracker = C2Tracker::new(rules());
        let mut unsigned = dial(60);
        unsigned.ts_ns = 0;
        assert!(tracker.observe(&unsigned, Some(0.0)).is_none());
        assert!(
            tracker.actors.is_empty(),
            "a clockless sample is not an actor"
        );

        let mut found = None;
        for d in jittery_beacon() {
            if found.is_none() {
                found = tracker.observe(&d, Some(0.0));
            }
        }
        assert!(found.is_some(), "the valid run must still be judged");

        // The per-CPU ring can hand userspace an older record after a newer
        // one. Before the monotonic guard this subtracted the timestamps in
        // the wrong order and panicked in debug builds; here it is ignored
        // without poisoning the sequence or emptying the actor's history.
        let late = dial(1);
        assert!(tracker.observe(&late, Some(0.0)).is_none());
        let state = &tracker.actors[&(42, Some(7))];
        assert_eq!(state.observations.len(), 7);
        assert_eq!(state.last_seen_ns, 359 * 1_000_000_000);
    }

    #[test]
    fn random_intervals_do_not_fire() {
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for sec in [0, 12, 400, 430, 900, 2500, 3200] {
            if found.is_none() {
                found = tracker.observe(&dial(sec), Some(0.0));
            }
        }
        assert!(found.is_none(), "wildly varying intervals are not a beacon");
    }

    #[test]
    fn a_destination_behind_a_long_gap_is_a_new_sequence() {
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        // Three cadenced dials, a 13x gap beyond the 600 s ceiling, then more.
        // The ceiling rejects the whole series rather than smoothing the outlier.
        for sec in [0, 60, 120, 900, 960, 1020, 1080, 1140] {
            if found.is_none() {
                found = tracker.observe(&dial(sec), Some(0.0));
            }
        }
        assert!(found.is_none());
    }

    #[test]
    fn ring_loss_lowers_confidence_and_no_reading_caps_it() {
        let clean = {
            let mut t = C2Tracker::new(rules());
            let mut out = None;
            for d in jittery_beacon() {
                if out.is_none() {
                    out = t.observe(&d, Some(0.0));
                }
            }
            out.unwrap()
        };
        let lossy = {
            let mut t = C2Tracker::new(rules());
            let mut out = None;
            for d in jittery_beacon() {
                if out.is_none() {
                    out = t.observe(&d, Some(0.30));
                }
            }
            out.unwrap()
        };
        let unknown = {
            let mut t = C2Tracker::new(rules());
            let mut out = None;
            for d in jittery_beacon() {
                if out.is_none() {
                    out = t.observe(&d, None);
                }
            }
            out.unwrap()
        };
        assert!(lossy.confidence < clean.confidence);
        assert_eq!(lossy.data_quality, "DEGRADED");
        assert_eq!(unknown.data_quality, "UNKNOWN");
        assert!(
            unknown.confidence <= 0.65,
            "an unread loss counter caps confidence"
        );
    }

    #[test]
    fn a_jittered_cadence_is_detected_with_robust_statistics_and_capped_confidence() {
        // Intervals alternate short/long: the mean-based rule sees a CV above
        // max_jitter and used to discard the whole series. Median/MAD see a
        // stable centre (≈74 s) with bounded dispersion, which is the shape of
        // an implant adding jitter to a heartbeat.
        let intervals = [30u64, 140, 25, 150, 35, 145, 40, 135, 45];
        let mut at = 0u64;
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for step in intervals {
            at += step;
            if found.is_none() {
                found = tracker.observe(&dial(at), Some(0.0));
            }
        }
        let a = found.expect("a sustained jittered cadence must be assessed");
        assert_eq!(a.pattern, "jittered_cadence");
        assert_eq!(a.reason, "jittered_connect_beaconing");
        assert_eq!(a.detector_version, "2");
        assert!(
            a.confidence <= 0.72,
            "jitter is weaker evidence: {}",
            a.confidence
        );
        assert!(a.median_interval_secs > 20.0 && a.median_interval_secs < 200.0);
        assert!(a.mad_interval_secs > 0.0);
        assert_eq!(a.interval_statistics_population, "current_in_band_run");
        assert!(a.window_jitter_coefficient > a.jitter_coefficient);
        assert_eq!(a.jitter_coefficient, a.run_jitter_coefficient);
        assert!(!a.enforcement_requested);
    }

    #[test]
    fn a_long_gap_does_not_borrow_the_statistics_of_the_run_after_it() {
        // The old rule could decide from the final in-band run while shipping a
        // median/MAD/jitter triplet that mixed the 30-minute gap into the same
        // numbers. The finding may still be raised from the run, but it must
        // name that population and keep the full-window jitter visible.
        // The first step places a dial at the synthetic epoch; the second is
        // the 30-minute gap, so the intervals really are [1800, 60, ...].
        let intervals = [0u64, 1800, 60, 60, 60, 60, 60, 60, 60];
        let mut at = 0u64;
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for step in intervals {
            at += step;
            if found.is_none() {
                found = tracker.observe(&dial(at), Some(0.0));
            }
        }
        let a = found.expect("the seven-dial run after the gap is valid evidence");
        assert_eq!(a.pattern, "jittered_cadence");
        assert_eq!(a.interval_statistics_population, "current_in_band_run");
        assert_eq!(a.median_interval_secs, 60.0);
        assert_eq!(a.mad_interval_secs, 0.0);
        assert_eq!(a.jitter_coefficient, 0.0);
        assert!(
            a.window_jitter_coefficient > 0.5,
            "the gap must still be visible as full-window dispersion: {}",
            a.window_jitter_coefficient
        );
    }

    #[test]
    fn short_jittered_runs_stay_below_the_evidence_bar() {
        // Seven dials is enough for a FIXED cadence; a jittered pattern needs
        // two more so a handful of coincidentally spaced retries is not called
        // a beacon.
        let mut at = 0u64;
        let mut tracker = C2Tracker::new(rules());
        for step in [30u64, 120, 40, 110, 35, 125] {
            at += step;
            assert!(tracker.observe(&dial(at), Some(0.0)).is_none());
        }
    }

    #[test]
    fn jitter_does_not_excuse_bursts_or_day_long_gaps() {
        let mut tracker = C2Tracker::new(rules());
        let mut at = 0u64;
        for step in [5u64, 120, 5, 110, 5, 125, 5, 115, 5] {
            at += step;
            assert!(
                tracker.observe(&dial(at), Some(0.0)).is_none(),
                "a sub-floor retry burst is not a beacon"
            );
        }
        let mut slow = C2Tracker::new(rules());
        let mut at = 0u64;
        for step in [1600u64, 120, 1800, 110, 1700, 125, 1900, 115, 1650] {
            at += step;
            assert!(
                slow.observe(&dial(at), Some(0.0)).is_none(),
                "a once-every-30-minute poll is not a beacon inside this window"
            );
        }
    }

    #[test]
    fn cooldown_prevents_one_finding_per_dial() {
        let mut tracker = C2Tracker::new(rules());
        let mut count = 0;
        // 60 dials at one-minute spacing is one hour. A 900 s cooldown allows
        // at most five findings (t=0, 15, 30, 45, 60 min), not one per dial.
        for step in 0..60u64 {
            if tracker.observe(&dial(step * 60), Some(0.0)).is_some() {
                count += 1;
            }
        }
        assert!(count <= 5, "a one-hour beacon produced {count} findings");
    }

    #[test]
    fn a_recycled_pid_does_not_inherit_history() {
        let mut tracker = C2Tracker::new(rules());
        for d in jittery_beacon() {
            let _ = tracker.observe(&d, Some(0.0));
        }
        let key_old = (42, Some(7));
        let key_new = (42, Some(9));
        assert!(tracker.actors.contains_key(&key_old));
        assert!(!tracker.actors.contains_key(&key_new));
        let mut reused = dial(1000);
        reused.starttime = Some(9);
        let mut fired = false;
        for _ in 0..3 {
            if tracker.observe(&reused, Some(0.0)).is_some() {
                fired = true;
            }
        }
        assert!(
            !fired,
            "a new process under the same pid starts with no history"
        );
    }

    #[test]
    fn memory_is_bounded_by_actor_and_history_caps() {
        let mut r = rules();
        r.min_dials = 20; // prevent findings from distracting the bound check
        r.max_actors = 3;
        r.max_history = 5;
        r.max_destinations = 2;
        let mut tracker = C2Tracker::new(r);
        for pid in 1..100u32 {
            for sec in 1..20u64 {
                let mut s = dial(sec * 60);
                s.pid = pid;
                s.starttime = Some(pid as u64);
                s.destination = format!("203.0.113.{}", sec % 4);
                let _ = tracker.observe(&s, Some(0.0));
            }
        }
        assert!(tracker.actors.len() <= 3);
        for state in tracker.actors.values() {
            assert!(state.observations.len() <= 5);
            assert!(state.known_destinations.len() <= 2);
        }
    }

    #[test]
    fn a_disabled_detector_records_nothing() {
        let mut r = rules();
        r.enabled = false;
        let mut tracker = C2Tracker::new(r);
        for d in jittery_beacon() {
            assert!(tracker.observe(&d, Some(0.0)).is_none());
        }
        assert!(tracker.actors.is_empty());
    }

    fn dial_on(sec: u64, port: Option<u16>) -> ConnectSample {
        ConnectSample { port, ..dial(sec) }
    }

    fn beacon_on(port: Option<u16>) -> Vec<ConnectSample> {
        [0, 49, 121, 179, 240, 310, 358]
            .into_iter()
            .map(|sec| dial_on(sec, port))
            .collect()
    }

    #[test]
    fn port_53_connects_are_dns_like_never_definitive_dns() {
        // The CONNECT sample has no transport discriminator in the shipped
        // detector, so a TCP/53 dial and a connected-UDP/53 dial are represented
        // identically here. That is itself the honesty boundary being tested:
        // neither becomes a DNS transaction.
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for sample in beacon_on(Some(53)) {
            if found.is_none() {
                found = tracker.observe(&sample, Some(0.0));
            }
        }
        let a = found.expect("a cadenced port-53 dial sequence is still beaconing evidence");
        assert_ne!(
            a.technique, "T1071.004",
            "port 53 alone is not DNS evidence"
        );
        assert_eq!(a.technique, "T1095");
        assert!(
            a.evidence
                .contains("DNS-like port-53 CONNECT activity only"),
            "{}",
            a.evidence
        );
        assert!(a.confidence <= 0.65, "port-53 certainty must be capped");
        assert!(a.unsupported_inputs.iter().any(|(n, _)| *n == "dns_query"));

        // The same cadence with no port at all is still beaconing evidence, but
        // it must not borrow DNS-like wording from the port-53 case.
        let mut unknown_port = C2Tracker::new(rules());
        let mut found = None;
        for sample in beacon_on(None) {
            if found.is_none() {
                found = unknown_port.observe(&sample, Some(0.0));
            }
        }
        let a = found.expect("an unknown-port dial sequence is still beaconing evidence");
        assert_eq!(a.technique, "T1095");
        assert!(
            !a.evidence.contains("DNS-like"),
            "no port means no DNS-like claim: {}",
            a.evidence
        );
    }

    #[test]
    fn a_connect_event_without_dns_metadata_cannot_claim_a_dns_query() {
        let mut tracker = C2Tracker::new(rules());
        let mut found = None;
        for sample in beacon_on(Some(53)) {
            if found.is_none() {
                found = tracker.observe(&sample, None);
            }
        }
        let a = found.unwrap();
        assert_eq!(a.data_quality, "UNKNOWN");
        assert!(a.evidence.contains("no DNS query metadata"));
        assert_eq!(a.input_support_matrix[1].1, InputSupport::Unsupported);
        assert!(!a.enforcement_requested);
    }

    #[test]
    fn detects_rotating_multi_destination_fast_flux_c2() {
        let mut tracker = C2Tracker::new(rules());
        let ips = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"];
        let mut found = None;
        for i in 0..8u64 {
            let s = ConnectSample {
                ts_ns: (i * 60 + 1) * 1_000_000_000,
                pid: 77,
                starttime: Some(900),
                destination: ips[(i as usize) % ips.len()].to_string(),
                port: Some(443),
            };
            if found.is_none() {
                found = tracker.observe(&s, Some(0.0));
            }
        }
        let a = found.expect("rhythmic rotation across 4 IPs must be caught");
        assert_eq!(a.pattern, "rotating_multi_dest");
        assert_eq!(a.reason, "rotating_c2_beaconing");
        assert_eq!(a.technique, "T1568");
        assert!(a.rotating_destinations >= 3);
        assert!(a.rita_score >= 0.65);
    }

    #[test]
    fn detects_harmonic_sleep_masked_beacon_with_skipped_beats() {
        // 60s cadence with two skipped beats (120s gaps) that break a simple CV/run rule
        // when max_jitter is tight.
        let mut r = rules();
        r.max_jitter = 0.20;
        let mut tracker = C2Tracker::new(r);
        let schedule = [0, 60, 120, 240, 300, 420, 480, 540];
        let mut found = None;
        for sec in schedule {
            let s = dial(sec);
            if found.is_none() {
                found = tracker.observe(&s, Some(0.0));
            }
        }
        let _ = tracker;
        let a = found.expect("harmonic 1x/2x cadence must be detected");
        assert_eq!(a.pattern, "harmonic_cadence");
        assert_eq!(a.technique, "T1029");
        assert!(a.harmonic_ratio >= 0.80);
    }

    #[test]
    fn detects_port_hopping_c2_and_host_wide_convergence() {
        let mut tracker = C2Tracker::new(rules());
        // A second distinct process also dials the same C2 IP first -> convergence = 2.
        let peer = ConnectSample {
            ts_ns: 1_000_000_000,
            pid: 999,
            starttime: Some(555),
            destination: "203.0.113.9".to_string(),
            port: Some(443),
        };
        assert!(tracker.observe(&peer, Some(0.0)).is_none());

        let ports = [443, 8443, 8080, 9443, 443, 8443, 8080];
        let mut found = None;
        for (idx, p) in ports.iter().enumerate() {
            let s = ConnectSample {
                ts_ns: ((idx as u64) * 60 + 2) * 1_000_000_000,
                pid: 42,
                starttime: Some(7),
                destination: "203.0.113.9".to_string(),
                port: Some(*p),
            };
            if found.is_none() {
                found = tracker.observe(&s, Some(0.0));
            }
        }
        let a = found.expect("port-hopping rhythmic beacon must be detected");
        assert_eq!(a.pattern, "port_hopping_cadence");
        assert_eq!(a.technique, "T1571");
        assert!(a.distinct_ports >= 3);
        assert_eq!(a.convergent_actors, 2);
        assert!(a.rita_score >= 0.80);
        assert_eq!(a.bowley_skewness, 0.0);
    }

    #[test]
    fn wave6_comm_dest_ring_survives_decoy_dials() {
        let mut tracker = C2Tracker::new(C2Rules {
            enabled: true,
            ..C2Rules::default()
        });
        let beacon_key = ("198.51.100.42".to_string(), Some(443));
        // Seed active fork-per-beacon ring with 5 hits.
        let mut q = VecDeque::new();
        for i in 0..5u64 {
            q.push_back((100 + i * 60) * 1_000_000_000);
        }
        tracker.comm_dest_rings.insert(beacon_key.clone(), q);
        // Flood 500 distinct decoy destinations with 1 hit each.
        for i in 0..500u32 {
            let s = ConnectSample {
                ts_ns: (400 + i as u64) * 1_000_000_000,
                pid: 20_000 + i,
                starttime: Some(i as u64 + 1),
                destination: format!("203.0.{}.{}", i / 250, i % 250 + 1),
                port: Some(80),
            };
            let _ = tracker.observe(&s, Some(0.0));
        }
        assert!(
            tracker.comm_dest_rings.contains_key(&beacon_key),
            "active fork-per-beacon ring must survive 500 decoy dials"
        );
        assert_eq!(tracker.comm_dest_rings[&beacon_key].len(), 5);
    }
}

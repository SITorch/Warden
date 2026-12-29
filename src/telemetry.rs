//! telemetry.rs — structured, fail-safe telemetry health (Phase 1).
//!
//! The journal already prints ring drops, queue depth and delivery failures,
//! and `health.rs` already prints a per-claim evidence word for what a
//! *cap-less* command can see from `/proc`. What was missing was a single
//! structured answer to "can I trust this sensor's view right now?" — one that
//! a central platform can consume without parsing prose, and that never turns
//! an unreadable counter into the reassuring number zero.
//!
//! Two rules are enforced here rather than left to callers:
//!
//! 1. **Unknown is not zero.** A measurement whose source could not be read has
//!    `status = UNKNOWN` and `value = null`. Summing it must never produce a
//!    green state. [`TelemetryState::from_claims`] therefore ranks `Unknown`
//!    above `Healthy`.
//! 2. **A known blind spot is not full coverage.** A capability that is
//!    genuinely unsupported (DNS payload, egress enforcement, another
//!    namespace's sockets) yields `PARTIALLY_BLIND`, not `HEALTHY`, even when
//!    every readable counter is clean.
//!
//! This module is deliberately free of `bpf()` calls, `/proc` reads, secrets
//! and I/O. It transforms measurements handed to it. That keeps the state
//! machine unit-testable with no privileges and makes it usable both from the
//! live event loop (which *can* read the kernel maps) and from `--health --json`
//! (which cannot, and says so).

use serde::Serialize;

use crate::detect::{Finding, FindingType, ProcessInfo, Severity};

// Stable identifiers for the credential-coverage gaps. They are kept as
// constants so the unit tests can pin the claim names that the aggregate state
// machine actually reduces, not just the prose shown to an operator.
const NO_NEW_PRIVS_CLAIM: &str = "no_new_privs_observation";
const SETID_PROBE_CLAIM: &str = "setid_probe_coverage";
const STANDALONE_MODE_CHANGE_CLAIM: &str = "standalone_mode_change_observation";
const CREDENTIAL_COVERAGE_CLAIMS: [&str; 3] = [
    NO_NEW_PRIVS_CLAIM,
    SETID_PROBE_CLAIM,
    STANDALONE_MODE_CHANGE_CLAIM,
];

// Stable identifiers for the network-intelligence limits. The focused tracker
// publishes the same unsupported inputs in every `endpoint:network_intel`
// finding; these names make the aggregate health view pin them too, so a quiet
// ring cannot be read as DNS/TLS/payload or full-socket coverage.
const NETWORK_INTEL_DNS_CLAIM: &str = "network_intel_dns_query_names";
const NETWORK_INTEL_TLS_CLAIM: &str = "network_intel_tls_sni_and_certificates";
const NETWORK_INTEL_PAYLOAD_CLAIM: &str = "network_intel_application_payloads";
const NETWORK_INTEL_ENCRYPTED_CLAIM: &str = "network_intel_encrypted_content";
const NETWORK_INTEL_FLOW_BYTES_CLAIM: &str = "network_intel_per_flow_byte_counts";
const NETWORK_INTEL_SOCKET_COVERAGE_CLAIM: &str = "network_intel_full_linux_socket_coverage";
const NETWORK_INTEL_COVERAGE_CLAIMS: [&str; 6] = [
    NETWORK_INTEL_DNS_CLAIM,
    NETWORK_INTEL_TLS_CLAIM,
    NETWORK_INTEL_PAYLOAD_CLAIM,
    NETWORK_INTEL_ENCRYPTED_CLAIM,
    NETWORK_INTEL_FLOW_BYTES_CLAIM,
    NETWORK_INTEL_SOCKET_COVERAGE_CLAIM,
];

// Operator-facing wording of the same gaps. Both the live and cap-less
// telemetry views publish these, because a healthy ring or a quiet host does
// not make an unobservable field, an absent static symbol, or a missing chmod
// sensor observable.
const CREDENTIAL_BLIND_SPOTS: [&str; 3] = [
    "no_new_privs: no field in the available BTF/vmlinux.h; no finding claims it",
    "set*id probes: six optional static-symbol kprobe/kretprobe pairs; absence is \
     DEGRADED, never a clean bill of attempt coverage",
    "mode changes: no standalone chmod/setattr sensor; SUID/SGID and file-capability \
     xattr presence are context on a committed credential transition only",
];

// The same honest boundary is published by `network_intel.rs` on every finding
// and by both telemetry views here. A listener finding is a bind observation,
// not a reachability probe; a relay finding is co-occurrence, not forwarding
// proof; a missing verdict is unknown, never an established connection.
const NETWORK_INTEL_BLIND_SPOTS: [&str; 4] = [
    "network intel (base socket path): no DNS query names, TLS SNI/certificates, \
     application payloads, encrypted content, or per-flow byte counts (optional cgroup_skb \
     wire tap [dpi].enabled provides bounded DNS/TLS/QUIC header metadata only when armed)",
    "network intel: connect attempts, verdicts, accepted flows and listeners are \
     distinct observations; a missing verdict is unconfirmed, not established",
    "network intel: proxy/bridge and preparation-to-egress findings are temporal \
     co-occurrence, not proof of forwarded packets or transmitted file content",
    "network intel: full Linux socket coverage is unsupported; cross-event joins \
     require pid + kernel starttime and shared-socket ambiguity is reported",
];

/// The aggregate trust state of a sensor's telemetry. Ordered by severity in
/// [`TelemetryState::from_claims`], not derived by `Ord` — the ranking is a
/// security decision and is pinned by tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TelemetryState {
    /// Every claim was read and nothing is degraded or unsupported.
    Healthy,
    /// A readable signal says loss or pressure is happening (recoverable).
    Degraded,
    /// At least one known capability is unsupported: the sensor is deaf to a
    /// defined slice of the host even while its other counters are clean.
    PartiallyBlind,
    /// A critical signal (loss of the only path that reports loss, or a dead
    /// enforcement primitive that is claimed active) is degraded.
    Critical,
    /// At least one claim could not be read. Never collapsed into `Healthy`.
    Unknown,
}

impl TelemetryState {
    pub fn word(self) -> &'static str {
        match self {
            TelemetryState::Healthy => "HEALTHY",
            TelemetryState::Degraded => "DEGRADED",
            TelemetryState::PartiallyBlind => "PARTIALLY_BLIND",
            TelemetryState::Critical => "CRITICAL",
            TelemetryState::Unknown => "UNKNOWN",
        }
    }
}

/// Evidence status of one measurement. Mirrors the vocabulary already used by
/// `--doctor` / `--health`; the point of a separate enum is that the state
/// machine can match on it without parsing rendered lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeasurementStatus {
    /// The source was consulted and the value is what it said.
    Verified,
    /// The source exists but this process cannot consult it. Not a pass.
    Unknown,
    /// There is no source for this on the current path (a declared gap).
    Unsupported,
}

impl MeasurementStatus {
    pub fn word(self) -> &'static str {
        match self {
            MeasurementStatus::Verified => "VERIFIED",
            MeasurementStatus::Unknown => "UNKNOWN",
            MeasurementStatus::Unsupported => "UNSUPPORTED",
        }
    }
}

/// Operational health: is the runtime that IS available working correctly?
/// This is deliberately independent of what the environment lets WARDEN see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationalHealth {
    Healthy,
    Degraded,
    Critical,
    Unknown,
    Recovering,
}

/// Coverage completeness: what can this deployment observe at all? An optional
/// unsupported capability cannot repair an operational degradation, and a
/// degraded sensor cannot be hidden behind a declared blind spot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverageCompleteness {
    Complete,
    PartiallyUnsupported,
    PartiallyDisabled,
    Blind,
    Unknown,
}

/// Evidence quality behind the reported state. `Unverified` is used when no
/// claim was actually measured; it is never a synonym for `Verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeasurementConfidence {
    Verified,
    Unknown,
    Unsupported,
    Unverified,
}

/// Authorized maintenance is a separate dimension: it never implies healthy
/// sensors, and an expired window must be reported as expired, not active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MaintenanceState {
    Inactive,
    // The two non-default states are part of the wire vocabulary and are
    // exercised by the TTL tests; no production caller currenty grants a
    // maintenance window, so they are intentionally not constructed in the
    // production binary.
    #[allow(dead_code)]
    Active,
    #[allow(dead_code)]
    Expired,
}

/// A bounded maintenance authorization. `None` expiry means no authorization
/// was granted; a past expiry is reported as `Expired` rather than silently
/// remaining active for the life of the process.
// A complete TTL vocabulary is kept even though the shipped binary never opens
// a maintenance window: the state is on the wire, and the expiry rule must be
// testable rather than re-derived by a future caller.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub started_at_ns: u64,
    pub expires_at_ns: Option<u64>,
}

impl MaintenanceWindow {
    #[allow(dead_code)]
    pub fn state_at(&self, now_ns: u64) -> MaintenanceState {
        match self.expires_at_ns {
            None => MaintenanceState::Inactive,
            Some(expires) if now_ns < expires => MaintenanceState::Active,
            Some(_) => MaintenanceState::Expired,
        }
    }
}

/// The three independent trust dimensions plus maintenance. Reported together
/// so two simultaneous limitations are both visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VisibilityDimensions {
    pub operational_health: OperationalHealth,
    pub coverage_completeness: CoverageCompleteness,
    pub measurement_confidence: MeasurementConfidence,
    pub maintenance_state: MaintenanceState,
}

impl OperationalHealth {
    pub fn word(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Degraded => "DEGRADED",
            Self::Critical => "CRITICAL",
            Self::Unknown => "UNKNOWN",
            Self::Recovering => "RECOVERING",
        }
    }
}

impl CoverageCompleteness {
    pub fn word(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::PartiallyUnsupported => "PARTIALLY_UNSUPPORTED",
            Self::PartiallyDisabled => "PARTIALLY_DISABLED",
            Self::Blind => "BLIND",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl MeasurementConfidence {
    pub fn word(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Unknown => "UNKNOWN",
            Self::Unsupported => "UNSUPPORTED",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

impl MaintenanceState {
    pub fn word(self) -> &'static str {
        match self {
            Self::Inactive => "INACTIVE",
            Self::Active => "ACTIVE",
            Self::Expired => "EXPIRED",
        }
    }
}

/// One input to [`TelemetryState::from_claims`].
#[derive(Debug, Clone, Copy)]
pub struct CoverageClaim {
    pub name: &'static str,
    pub status: MeasurementStatus,
    /// Only meaningful when `status == Verified`: did the reading say that
    /// something is wrong (loss, pressure, failed hook)?
    pub degraded: bool,
    /// A degraded *critical* claim escalates all the way to `Critical`.
    pub critical: bool,
    /// This sensor is mandatory for its domain. Its absence reduces coverage
    /// for every domain that depends on it; an optional gap does not.
    pub required: bool,
    /// Coverage was intentionally switched off by configuration, not lost.
    pub disabled: bool,
    /// There is no observation source at all for this domain.
    pub blind: bool,
    /// A previously degraded stage is verified to be recovering.
    pub recovering: bool,
}

impl CoverageClaim {
    fn base(name: &'static str, status: MeasurementStatus) -> Self {
        Self {
            name,
            status,
            degraded: false,
            critical: false,
            required: false,
            disabled: false,
            blind: false,
            recovering: false,
        }
    }

    pub fn verified(name: &'static str, degraded: bool) -> Self {
        Self {
            degraded,
            ..Self::base(name, MeasurementStatus::Verified)
        }
    }

    /// A required sensor that was measured. A degraded reading here reduces
    /// both operational health and coverage of every dependent domain.
    pub fn required_verified(name: &'static str, degraded: bool) -> Self {
        Self {
            required: true,
            ..Self::verified(name, degraded)
        }
    }

    pub fn critical(name: &'static str, degraded: bool) -> Self {
        Self {
            critical: true,
            required: true,
            ..Self::verified(name, degraded)
        }
    }

    pub fn unknown(name: &'static str) -> Self {
        Self::base(name, MeasurementStatus::Unknown)
    }

    pub fn required_unknown(name: &'static str) -> Self {
        Self {
            required: true,
            ..Self::unknown(name)
        }
    }

    pub fn unsupported(name: &'static str) -> Self {
        Self::base(name, MeasurementStatus::Unsupported)
    }

    #[allow(dead_code)]
    pub fn required_unsupported(name: &'static str) -> Self {
        Self {
            required: true,
            ..Self::unsupported(name)
        }
    }

    #[allow(dead_code)]
    pub fn disabled(name: &'static str) -> Self {
        Self {
            disabled: true,
            ..Self::base(name, MeasurementStatus::Verified)
        }
    }

    #[allow(dead_code)]
    pub fn blind(name: &'static str) -> Self {
        Self {
            blind: true,
            required: true,
            ..Self::base(name, MeasurementStatus::Unsupported)
        }
    }

    #[allow(dead_code)]
    pub fn recovering(name: &'static str) -> Self {
        Self {
            recovering: true,
            ..Self::base(name, MeasurementStatus::Verified)
        }
    }
}

/// Reduce claims to all independent trust dimensions at once. A single
/// ordered enum cannot represent "degraded operation AND optional unsupported
/// capability" without hiding one of the two facts, so each dimension is
/// computed from the same claims separately.
pub fn visibility_dimensions(
    claims: &[CoverageClaim],
    maintenance: MaintenanceState,
) -> VisibilityDimensions {
    let mut critical = false;
    let mut degraded = false;
    let mut recovering = false;
    let mut unknown = false;
    let mut unsupported = false;
    let mut required_unsupported = false;
    let mut disabled = false;
    let mut blind = false;

    for c in claims {
        match c.status {
            MeasurementStatus::Verified if c.degraded && c.critical => {
                log::debug!("critical telemetry claim is degraded: {}", c.name);
                critical = true;
                // R34-T1-02: A degraded required/critical sensor reduces coverage completeness.
                if c.required {
                    blind = true;
                }
            }
            MeasurementStatus::Verified if c.degraded => {
                log::debug!("telemetry claim is degraded: {}", c.name);
                degraded = true;
                if c.required {
                    blind = true;
                }
            }
            MeasurementStatus::Verified if c.recovering => {
                log::debug!("telemetry claim is recovering: {}", c.name);
                recovering = true;
            }
            MeasurementStatus::Verified => {}
            MeasurementStatus::Unknown => {
                log::debug!("telemetry claim is unreadable: {}", c.name);
                unknown = true;
                if c.required {
                    blind = true;
                }
            }
            MeasurementStatus::Unsupported => {
                log::debug!("telemetry claim is unsupported: {}", c.name);
                unsupported = true;
                if c.required || c.blind {
                    required_unsupported = true;
                }
                if c.blind {
                    blind = true;
                }
            }
        }
        if c.disabled {
            disabled = true;
        }
    }

    let operational_health = if critical {
        OperationalHealth::Critical
    } else if degraded {
        OperationalHealth::Degraded
    } else if recovering {
        OperationalHealth::Recovering
    } else if unknown || claims.is_empty() {
        // "No claims" is not a clean bill of health either.
        OperationalHealth::Unknown
    } else {
        OperationalHealth::Healthy
    };

    let coverage_completeness = if blind || required_unsupported {
        CoverageCompleteness::Blind
    } else if disabled {
        CoverageCompleteness::PartiallyDisabled
    } else if unsupported {
        CoverageCompleteness::PartiallyUnsupported
    } else if claims.is_empty() || unknown {
        CoverageCompleteness::Unknown
    } else {
        // Every claim was actually measured and none declared a gap. Coverage
        // here means "of the declared claim set", never of the whole host.
        CoverageCompleteness::Complete
    };

    let measurement_confidence = if unknown {
        MeasurementConfidence::Unknown
    } else if unsupported {
        MeasurementConfidence::Unsupported
    } else if claims.is_empty() {
        MeasurementConfidence::Unverified
    } else {
        MeasurementConfidence::Verified
    };

    VisibilityDimensions {
        operational_health,
        coverage_completeness,
        measurement_confidence,
        maintenance_state: maintenance,
    }
}

/// Legacy aggregate state kept for wire compatibility. Priority:
/// `critical` → measured `degraded` → declared gap → `unknown` → `healthy`.
///
/// The one deliberate change from the historical order is that a MEASURED
/// degradation now outranks a declared blind spot. Previously an optional
/// unsupported capability masked a failing sensor, which is the exact
/// conflation this campaign closes. A declared gap still outranks `Unknown`, so
/// a cap-less view remains `PARTIALLY_BLIND` rather than silently becoming
/// `UNKNOWN`; `Unknown` still never becomes `HEALTHY`.
pub fn state_from_claims(claims: &[CoverageClaim]) -> TelemetryState {
    if claims.is_empty() {
        return TelemetryState::Unknown;
    }
    let dims = visibility_dimensions(claims, MaintenanceState::Inactive);
    if dims.operational_health == OperationalHealth::Critical {
        return TelemetryState::Critical;
    }
    if matches!(
        dims.operational_health,
        OperationalHealth::Degraded | OperationalHealth::Recovering
    ) {
        return TelemetryState::Degraded;
    }
    if matches!(
        dims.coverage_completeness,
        CoverageCompleteness::Blind
            | CoverageCompleteness::PartiallyUnsupported
            | CoverageCompleteness::PartiallyDisabled
    ) {
        return TelemetryState::PartiallyBlind;
    }
    if dims.operational_health == OperationalHealth::Unknown
        || dims.measurement_confidence == MeasurementConfidence::Unknown
    {
        return TelemetryState::Unknown;
    }
    TelemetryState::Healthy
}

/// The ring-buffer loss measurement, as seen by whoever can read the kernel
/// maps. `unknown()` is the honest answer for a cap-less diagnostic process.
#[derive(Debug, Clone, Serialize)]
pub struct RingLoss {
    pub status: MeasurementStatus,
    pub drops: Option<u64>,
    pub submitted: Option<u64>,
    /// `drops / (drops + submitted)`; `None` when either side is unreadable.
    pub loss_rate: Option<f64>,
    pub note: String,
}

impl RingLoss {
    /// A diagnostic process that cannot issue `bpf()`: no numbers, no rate,
    /// and an explicit reason. This is what `--health --json` reports.
    pub fn unknown() -> Self {
        Self {
            status: MeasurementStatus::Unknown,
            drops: None,
            submitted: None,
            loss_rate: None,
            note: "live ring-buffer counters need bpf()/CAP_BPF; this process does not take them"
                .to_string(),
        }
    }

    /// Measurements read from the live per-CPU maps. Two counters are read
    /// together by the caller in one `sensor_counters()` call, so a `Some`
    /// here means both sides were available.
    pub fn observed(drops: u64, submitted: u64) -> Self {
        let attempted = drops.saturating_add(submitted);
        let loss_rate = if attempted == 0 {
            // No events were produced at all in the window. That is a rate of
            // zero *loss*, but it is also a sensor that may be dead — the note
            // says so rather than letting `0.0` read as "host was quiet".
            None
        } else {
            Some(drops as f64 / attempted as f64)
        };
        let note = if attempted == 0 {
            "neither drops nor submits were counted; no loss can be inferred".to_string()
        } else {
            format!("{drops} dropped of {attempted} counted submissions since start")
        };
        Self {
            status: MeasurementStatus::Verified,
            drops: Some(drops),
            submitted: Some(submitted),
            loss_rate,
            note,
        }
    }

    pub fn is_degraded(&self, warn_rate: f64) -> bool {
        self.status == MeasurementStatus::Verified && self.loss_rate.is_some_and(|r| r > warn_rate)
    }

    pub fn claim(&self) -> CoverageClaim {
        CoverageClaim {
            degraded: self.is_degraded(0.0),
            ..CoverageClaim::base("ring_loss", self.status)
        }
    }
}

/// Pipeline counters with explicitly defined semantics. Every field is
/// optional; a missing field means "not measured", which is never summed as
/// zero. The live event loop may fill the ones it can; a standalone diagnostic
/// fills none and reports `UNKNOWN`.
#[derive(Debug, Clone, Serialize)]
pub struct PipelineCounters {
    pub status: MeasurementStatus,
    pub decode_rejected: Option<u64>,
    pub enrichment_failed: Option<u64>,
    pub queue_full: Option<u64>,
    pub spool_failed: Option<u64>,
    pub quarantined: Option<u64>,
    pub replay_failed: Option<u64>,
}

impl PipelineCounters {
    pub fn unknown() -> Self {
        Self {
            status: MeasurementStatus::Unknown,
            decode_rejected: None,
            enrichment_failed: None,
            queue_full: None,
            spool_failed: None,
            quarantined: None,
            replay_failed: None,
        }
    }

    /// Live measurements. Only the stages that actually have a counter are
    /// filled; every other field stays `None`/UNKNOWN rather than becoming a
    /// reassuring zero. A partially measured pipeline is still Verified for
    /// the stages that spoke, and the missing stages remain explicitly
    /// unmeasured to the reader of this struct.
    pub fn measured(
        decode_rejected: Option<u64>,
        enrichment_failed: Option<u64>,
        queue_full: Option<u64>,
        spool_failed: Option<u64>,
        quarantined: Option<u64>,
        replay_failed: Option<u64>,
    ) -> Self {
        // A stage that has no counter stays `None`. Only stages that actually
        // spoke make this a Verified measurement; `any` is about availability,
        // never about a zero value implying health.
        let any = [
            decode_rejected,
            enrichment_failed,
            queue_full,
            spool_failed,
            quarantined,
            replay_failed,
        ]
        .into_iter()
        .flatten()
        .next()
        .is_some();
        Self {
            status: if any {
                MeasurementStatus::Verified
            } else {
                MeasurementStatus::Unknown
            },
            decode_rejected,
            enrichment_failed,
            queue_full,
            spool_failed,
            quarantined,
            replay_failed,
        }
    }

    pub fn claim(&self) -> CoverageClaim {
        // A counter that reported loss is a degraded measurement, not a clean
        // one. Fields that were never measured stay `None` and are NEVER summed
        // as zero: `status` records whether any stage spoke at all.
        let degraded = self.status == MeasurementStatus::Verified
            && [
                self.decode_rejected,
                self.enrichment_failed,
                self.queue_full,
                self.spool_failed,
                self.quarantined,
                self.replay_failed,
            ]
            .into_iter()
            .flatten()
            .any(|n| n > 0);
        CoverageClaim {
            degraded,
            ..CoverageClaim::base("pipeline_counters", self.status)
        }
    }
}

/// The structured block embedded in `--health --json`. Kept as one object so
/// the JSON schema is stable while individual measurements evolve.
#[derive(Debug, Clone, Serialize)]
pub struct TelemetryReport {
    /// Conserved legacy aggregate for existing WardenCloud consumers.
    pub state: TelemetryState,
    /// Independent dimensions. Present alongside `state`, never instead of it.
    pub dimensions: VisibilityDimensions,
    pub ring_loss: RingLoss,
    pub pipeline: PipelineCounters,
    /// What the sensor knows it cannot see, even when its counters are clean.
    pub declared_blind_spots: Vec<&'static str>,
}

impl TelemetryReport {
    /// The cap-less view used by `warden --health --json`. Live kernel signals
    /// are UNKNOWN; the declared blind spots come from the shipped capability
    /// matrix, not from a guess.
    pub fn cap_less() -> Self {
        let ring_loss = RingLoss::unknown();
        let pipeline = PipelineCounters::unknown();
        let mut blind_spots = vec![
            "egress enforcement: optional cgroup2 gate only; no full-host deny \
             and no claim without verified hooks and an armed map",
            "DNS payload metadata: no DNS event source in the local pipeline",
            "unconnected UDP flow: inet_accept is stream-only",
            "other network namespaces: /proc/net snapshot is host-namespace only",
        ];
        blind_spots.extend(CREDENTIAL_BLIND_SPOTS);
        blind_spots.extend(NETWORK_INTEL_BLIND_SPOTS);
        let mut claims = vec![
            ring_loss.claim(),
            pipeline.claim(),
            CoverageClaim::unknown("live_hook_attachment"),
            CoverageClaim::unknown("protected_pid_map"),
            CoverageClaim::unknown("ipv6_datagram_volume_live_bump"),
        ];
        claims.extend(blind_spots.iter().map(|n| CoverageClaim::unsupported(n)));
        claims.extend(
            CREDENTIAL_COVERAGE_CLAIMS
                .iter()
                .map(|n| CoverageClaim::unsupported(n)),
        );
        claims.extend(
            NETWORK_INTEL_COVERAGE_CLAIMS
                .iter()
                .map(|n| CoverageClaim::unsupported(n)),
        );
        let state = state_from_claims(&claims);
        let dimensions = visibility_dimensions(&claims, MaintenanceState::Inactive);
        Self {
            state,
            dimensions,
            ring_loss,
            pipeline,
            declared_blind_spots: blind_spots,
        }
    }

    /// The live view, assembled in the event loop from real map readings and
    /// the delivery counters. `critical_ring` marks the case where the loss
    /// counter itself is unreadable (the sensor that reports blindness is
    /// blind), which is a `Critical` claim rather than a clean one.
    /// Recompute the state after a cap-less diagnostic has parsed its own
    /// rendered claims. The live kernel measurements stay UNKNOWN (this process
    /// still cannot read them), but a claim that explicitly says `DEGRADED` or
    /// `UNAVAILABLE` must move the aggregate off `Unknown` rather than be
    /// hidden by the cap-less baseline.
    pub fn with_claim_overrides(mut self, extra: &[CoverageClaim]) -> Self {
        let mut claims = vec![
            self.ring_loss.claim(),
            self.pipeline.claim(),
            CoverageClaim::unknown("live_hook_attachment"),
            CoverageClaim::unknown("protected_pid_map"),
            CoverageClaim::unknown("ipv6_datagram_volume_live_bump"),
        ];
        claims.extend(
            self.declared_blind_spots
                .iter()
                .map(|n| CoverageClaim::unsupported(n)),
        );
        claims.extend(extra.iter().copied());
        // Maintenance authorization is orthogonal to sensor readings; keep the
        // window the caller set rather than silently resetting it to Inactive.
        let maintenance = self.dimensions.maintenance_state;
        self.state = state_from_claims(&claims);
        self.dimensions = visibility_dimensions(&claims, maintenance);
        self
    }

    pub fn live(
        ring_loss: RingLoss,
        pipeline: PipelineCounters,
        delivery_degraded: bool,
        ring_counter_unreadable: bool,
        extra_claims: &[CoverageClaim],
    ) -> Self {
        let mut claims = vec![
            ring_loss.claim(),
            pipeline.claim(),
            CoverageClaim::verified("delivery", delivery_degraded),
            CoverageClaim::critical("ring_loss_counter", ring_counter_unreadable),
        ];
        // The same declared blind spots apply live: a healthy ring does not
        // prove the optional cgroup gate is attached and armed, and it does not
        // make DNS payload observation exist.
        claims.push(CoverageClaim::unsupported("full_host_egress_enforcement"));
        claims.push(CoverageClaim::unsupported("dns_payload"));
        // Persistence lifecycle correlation is bounded and path-shape based:
        // it does not parse file contents, see symlink enablement, or observe
        // every Linux boot/login mechanism. A quiet tracker is not full coverage.
        claims.push(CoverageClaim::unsupported(
            "full_linux_persistence_coverage",
        ));
        // Credential telemetry is append-only and honest about what it cannot
        // see: `no_new_privs` has no field in the available BTF, the six set*id
        // static symbols may be absent, and file mode changes have no standalone
        // sensor (SUID/SGID bits are context on a committed transition only).
        claims.extend(
            CREDENTIAL_COVERAGE_CLAIMS
                .iter()
                .map(|n| CoverageClaim::unsupported(n)),
        );
        // Bounded network intelligence reuses the decoded connect/verdict/flow/
        // listen events. It is metadata-only and must not imply DNS, TLS,
        // payload, per-flow bytes, or complete socket visibility.
        claims.extend(
            NETWORK_INTEL_COVERAGE_CLAIMS
                .iter()
                .map(|n| CoverageClaim::unsupported(n)),
        );
        // Real sensor attachment facts, supplied by the caller that owns the
        // loader handle. They join the SAME reduction as the counters, so an
        // incomplete LSM attachment cannot be averaged away by a clean ring.
        claims.extend(extra_claims.iter().copied());
        let state = state_from_claims(&claims);
        let dimensions = visibility_dimensions(&claims, MaintenanceState::Inactive);
        let mut declared_blind_spots = vec![
            "egress enforcement: optional cgroup2 gate only; no full-host deny \
             and no claim without verified hooks and an armed map",
            "DNS payload metadata: no DNS event source in the local pipeline",
            "full Linux persistence: bounded path-shape lifecycle only; no content parsing, \
             symlink enablement, rename-into-path installs, or exhaustive boot/login coverage",
        ];
        declared_blind_spots.extend(CREDENTIAL_BLIND_SPOTS);
        declared_blind_spots.extend(NETWORK_INTEL_BLIND_SPOTS);
        Self {
            state,
            dimensions,
            ring_loss,
            pipeline,
            declared_blind_spots,
        }
    }
}

/// The small, secret-free summary of sensor trust that rides on EVERY host
/// finding (Phase 5). WardenCloud must be able to tell "this box was deaf while it
/// reported nothing" from "this box was quiet": an absent or unmeasured health
/// block is `UNKNOWN`, never `HEALTHY`. Only words and optional counters cross
/// the wire — never a config path, an API key, a command line or a pid.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SensorHealth {
    pub state: &'static str,
    /// Independent trust dimensions travel with the legacy word. A consumer
    /// can therefore see "degraded operation" and "declared blind spot" at the
    /// same time instead of one hiding the other.
    pub dimensions: VisibilityDimensions,
    pub ring_loss: &'static str,
    /// `None` means "not measured", which must not be read as zero loss.
    pub loss_rate: Option<f64>,
    pub source: &'static str,
}

impl SensorHealth {
    /// The honest value before the first live measurement (and for any old
    /// spooled record replayed after an upgrade). No claim was checked, so
    /// measurement confidence is `UNVERIFIED`, not `VERIFIED` or a zero.
    pub fn unknown() -> Self {
        Self {
            state: TelemetryState::Unknown.word(),
            dimensions: VisibilityDimensions {
                operational_health: OperationalHealth::Unknown,
                coverage_completeness: CoverageCompleteness::Unknown,
                measurement_confidence: MeasurementConfidence::Unverified,
                maintenance_state: MaintenanceState::Inactive,
            },
            ring_loss: MeasurementStatus::Unknown.word(),
            loss_rate: None,
            source: "no live measurement in this process",
        }
    }

    /// Fold one live report into the wire shape. Both halves come from the
    /// same reading: a report whose ring source was unreadable cannot produce a
    /// clean `HEALTHY` state here, because [`TelemetryReport::live`] ranks the
    /// unreadable critical claim above a clean ring.
    pub fn from_report(report: &TelemetryReport) -> Self {
        Self {
            state: report.state.word(),
            dimensions: report.dimensions,
            ring_loss: report.ring_loss.status.word(),
            loss_rate: report.ring_loss.loss_rate,
            source: "live ring counters and declared blind spots",
        }
    }
}

/// Build the off-box `endpoint:self_degraded` finding for a tick in which the
/// kernel reported ring loss. A journal warning alone is invisible to the
/// platform: a sensor that went deaf would look like a quiet host. This takes
/// the ordinary delivery path, so if the bridge itself is broken the record
/// spools and waits like any other finding.
///
/// No credential, config path or command line is included — the detail block
/// contains only counters and coverage facts.
pub fn ring_loss_finding(
    dropped: u64,
    received: u64,
    total: u64,
    worst: &str,
    ring_note: &str,
) -> Finding {
    let attempted = dropped.saturating_add(received);
    let pct = if attempted == 0 {
        0.0
    } else {
        dropped as f64 / attempted as f64 * 100.0
    };
    let detail = serde_json::json!({
        "kind": "self_observability",
        "signal": "ring_loss",
        "dropped_since_last_report": dropped,
        "received_since_last_report": received,
        "loss_percent_in_window": (pct * 10.0).round() / 10.0,
        "total_dropped_since_start": total,
        "worst_kind": worst,
        "ring_capacity": ring_note,
        "coverage": TelemetryState::PartiallyBlind.word(),
        // This is the sensor reporting on itself: no attacker, no kill intent.
        "enforcement_requested": false,
    });
    Finding {
        source_ts_ns: 0,
        event_type: FindingType::SelfDegraded,
        severity: if pct >= 25.0 {
            Severity::High
        } else {
            Severity::Medium
        },
        summary: format!(
            "warden telemetry degraded: {dropped} event(s) DROPPED in the last report window \
             ({received} reached userspace, {pct:.1}% loss); host coverage is incomplete"
        ),
        process: ProcessInfo {
            pid: std::process::id(),
            ppid: 0,
            uid: unsafe { libc::geteuid() },
            comm: "warden".to_string(),
            exe: std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned()),
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
        detail,
    }
}

/// Build the self-degraded record emitted once when the privileged broker
/// connection that owns the attached programs and links is found dead or out of
/// protocol. The kernel sensors are gone at that point, so every protection
/// claim from this process is void until an operator restarts warden and the
/// broker. This is telemetry, not a kill request.
pub fn broker_loss_finding() -> Finding {
    let detail = serde_json::json!({
        "kind": "self_observability",
        "signal": "broker_link_lost",
        "protection_claim": "void",
        "enforcement_requested": false,
        // The broker owns the loaded object and links; once its connection is
        // gone the core cannot read or repair attach state.
        "coverage": TelemetryState::PartiallyBlind.word(),
    });
    Finding {
        source_ts_ns: 0,
        event_type: FindingType::SelfDegraded,
        severity: Severity::High,
        summary: "warden protection claim VOID: privileged broker connection is closed or \
                  out of protocol; attached kernel sensors and program links are gone"
            .to_string(),
        process: ProcessInfo {
            pid: std::process::id(),
            ppid: 0,
            uid: unsafe { libc::geteuid() },
            comm: "warden".to_string(),
            exe: std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned()),
            cmdline: None,
            cgroup: None,
            starttime: None,
        },
        target_pid: None,
        wants_kill: false,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_check_is_unknown_not_healthy() {
        assert_eq!(state_from_claims(&[]), TelemetryState::Unknown);
    }

    #[test]
    fn all_clean_readable_claims_are_healthy() {
        let claims = [
            CoverageClaim::verified("ring", false),
            CoverageClaim::verified("delivery", false),
            CoverageClaim::verified("enrichment", false),
        ];
        assert_eq!(state_from_claims(&claims), TelemetryState::Healthy);
    }

    #[test]
    fn an_unreadable_counter_never_becomes_healthy() {
        let claims = [
            CoverageClaim::verified("delivery", false),
            CoverageClaim::unknown("ring_loss_counter"),
        ];
        assert_eq!(state_from_claims(&claims), TelemetryState::Unknown);
    }

    #[test]
    fn a_declared_blind_spot_is_partially_blind_even_with_clean_counters() {
        let claims = [
            CoverageClaim::verified("delivery", false),
            CoverageClaim::unsupported("egress_enforcement"),
        ];
        assert_eq!(state_from_claims(&claims), TelemetryState::PartiallyBlind);
    }

    #[test]
    fn degraded_and_critical_claims_escalate() {
        let degraded = [CoverageClaim::verified("queue", true)];
        assert_eq!(state_from_claims(&degraded), TelemetryState::Degraded);
        let critical = [
            CoverageClaim::verified("queue", true),
            CoverageClaim::critical("ring_loss_counter", true),
        ];
        assert_eq!(state_from_claims(&critical), TelemetryState::Critical);
        // A critical claim does not escalate unless it is actually degraded.
        let critical_clean = [CoverageClaim::critical("ring_loss_counter", false)];
        assert_eq!(state_from_claims(&critical_clean), TelemetryState::Healthy);
    }

    #[test]
    fn unknown_ring_loss_has_no_numbers_and_no_rate() {
        let r = RingLoss::unknown();
        assert_eq!(r.status, MeasurementStatus::Unknown);
        assert!(r.drops.is_none() && r.submitted.is_none() && r.loss_rate.is_none());
        assert!(!r.is_degraded(0.0));
        assert_eq!(r.claim().status, MeasurementStatus::Unknown);
    }

    #[test]
    fn observed_ring_loss_computes_a_rate_and_flags_degradation() {
        let clean = RingLoss::observed(0, 100);
        assert_eq!(clean.loss_rate, Some(0.0));
        assert!(!clean.is_degraded(0.01));
        let lossy = RingLoss::observed(26, 74);
        assert!((lossy.loss_rate.unwrap() - 0.26).abs() < 1e-9);
        assert!(lossy.is_degraded(0.05));
        // No events produced is not a measured zero-loss success.
        let idle = RingLoss::observed(0, 0);
        assert!(idle.loss_rate.is_none());
    }

    #[test]
    fn cap_less_report_is_never_healthy() {
        let report = TelemetryReport::cap_less();
        // Declared blind spots make this PARTIALLY_BLIND rather than UNKNOWN:
        // the gaps are known even though the live counters are not readable.
        // Both are strictly below HEALTHY in the ranking.
        assert_eq!(report.state, TelemetryState::PartiallyBlind);
        assert_eq!(report.ring_loss.status, MeasurementStatus::Unknown);
        assert_eq!(report.pipeline.status, MeasurementStatus::Unknown);
        assert!(!report.declared_blind_spots.is_empty());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["state"], "PARTIALLY_BLIND");
        assert!(json["ring_loss"]["drops"].is_null());
    }

    #[test]
    fn credential_coverage_gaps_are_named_and_published_in_both_views() {
        // The aggregate names are pinned: these are the reduction inputs, not
        // just friendly prose that can drift away from the state machine.
        assert_eq!(
            state_from_claims(&[CoverageClaim::unsupported(NO_NEW_PRIVS_CLAIM)]),
            TelemetryState::PartiallyBlind
        );
        assert_eq!(
            state_from_claims(&[CoverageClaim::unsupported(SETID_PROBE_CLAIM)]),
            TelemetryState::PartiallyBlind
        );
        assert_eq!(
            state_from_claims(&[CoverageClaim::unsupported(STANDALONE_MODE_CHANGE_CLAIM)]),
            TelemetryState::PartiallyBlind
        );

        let cap_less = TelemetryReport::cap_less();
        let live = TelemetryReport::live(
            RingLoss::observed(0, 100),
            PipelineCounters::unknown(),
            false,
            false,
            &[],
        );
        assert_eq!(cap_less.state, TelemetryState::PartiallyBlind);
        assert_eq!(live.state, TelemetryState::PartiallyBlind);

        for text in CREDENTIAL_BLIND_SPOTS {
            assert!(cap_less.declared_blind_spots.contains(&text));
            assert!(live.declared_blind_spots.contains(&text));
        }

        // Wire text must carry the limits, not merely the aggregate word: a
        // consumer reading `--health --json` cannot otherwise tell which
        // credential claim is missing.
        let cap_json = serde_json::to_string(&cap_less).unwrap();
        let live_json = serde_json::to_string(&live).unwrap();
        for needle in [
            "no_new_privs",
            "set*id probes",
            "standalone chmod/setattr",
            "SUID/SGID",
        ] {
            assert!(cap_json.contains(needle), "cap-less view omitted {needle}");
            assert!(live_json.contains(needle), "live view omitted {needle}");
        }
    }

    #[test]
    fn network_intelligence_limits_are_named_and_published_in_both_views() {
        // Each stable claim is a real reduction input: one declared gap is
        // enough to keep the aggregate out of HEALTHY.
        for name in NETWORK_INTEL_COVERAGE_CLAIMS {
            assert_eq!(
                state_from_claims(&[CoverageClaim::unsupported(name)]),
                TelemetryState::PartiallyBlind,
                "{name} did not reduce to a partial-blind state"
            );
        }

        let cap_less = TelemetryReport::cap_less();
        let live = TelemetryReport::live(
            RingLoss::observed(0, 100),
            PipelineCounters::unknown(),
            false,
            false,
            &[],
        );
        assert_eq!(cap_less.state, TelemetryState::PartiallyBlind);
        assert_eq!(live.state, TelemetryState::PartiallyBlind);

        for text in NETWORK_INTEL_BLIND_SPOTS {
            assert!(cap_less.declared_blind_spots.contains(&text));
            assert!(live.declared_blind_spots.contains(&text));
        }

        // The wire text must carry the limits, not merely a PARTIALLY_BLIND
        // aggregate that could be blamed on any other declared gap.
        let cap_json = serde_json::to_string(&cap_less).unwrap();
        let live_json = serde_json::to_string(&live).unwrap();
        for needle in [
            "DNS query names",
            "TLS SNI/certificates",
            "application payloads",
            "per-flow byte counts",
            "pid + kernel starttime",
            "co-occurrence",
        ] {
            assert!(cap_json.contains(needle), "cap-less view omitted {needle}");
            assert!(live_json.contains(needle), "live view omitted {needle}");
        }
    }

    #[test]
    fn live_report_with_a_deaf_loss_counter_is_critical() {
        let report = TelemetryReport::live(
            RingLoss::unknown(),
            PipelineCounters::unknown(),
            false,
            true,
            &[],
        );
        assert_eq!(report.state, TelemetryState::Critical);
    }

    #[test]
    fn phase5_sensor_health_is_unknown_until_measured_and_never_carries_a_secret() {
        let unknown = SensorHealth::unknown();
        assert_eq!(unknown.state, "UNKNOWN");
        assert_eq!(unknown.ring_loss, "UNKNOWN");
        assert!(unknown.loss_rate.is_none(), "unmeasured is not zero loss");
        let live = SensorHealth::from_report(&TelemetryReport::live(
            RingLoss::observed(26, 74),
            PipelineCounters::unknown(),
            false,
            false,
            &[],
        ));
        assert_ne!(live.state, "HEALTHY", "declared blind spots stay visible");
        assert_eq!(live.ring_loss, "VERIFIED");
        assert!((live.loss_rate.unwrap() - 0.26).abs() < 1e-9);
        let deaf = SensorHealth::from_report(&TelemetryReport::live(
            RingLoss::unknown(),
            PipelineCounters::unknown(),
            false,
            true,
            &[],
        ));
        assert_eq!(deaf.state, "CRITICAL");
        assert!(deaf.loss_rate.is_none());
        // The wire form must never contain a credential of any spelling.
        let wire =
            serde_json::to_string(&unknown).unwrap() + &serde_json::to_string(&live).unwrap();
        for needle in ["api_key", "api-key", "API-Key", "secret", "token"] {
            assert!(!wire.contains(needle), "{needle} leaked into sensor health");
        }
    }

    #[test]
    fn ring_loss_finding_is_a_no_kill_self_signal_without_secrets() {
        let f = ring_loss_finding(26, 74, 570, "ptrace", "256 KiB ring");
        assert_eq!(f.event_type.as_str(), "endpoint:self_degraded");
        assert!(!f.wants_kill);
        assert_eq!(f.detail["signal"], "ring_loss");
        assert_eq!(f.detail["enforcement_requested"], false);
        let wire = serde_json::to_string(&f).unwrap();
        assert!(!wire.contains("api_key"));
        assert!(!wire.contains("X-API-Key"));
    }

    #[test]
    fn broker_loss_finding_is_a_no_kill_void_claim() {
        let f = broker_loss_finding();
        assert_eq!(f.event_type.as_str(), "endpoint:self_degraded");
        assert_eq!(f.severity, Severity::High);
        assert!(!f.wants_kill);
        assert_eq!(f.detail["signal"], "broker_link_lost");
        assert_eq!(f.detail["protection_claim"], "void");
        assert_eq!(f.detail["enforcement_requested"], false);
        assert!(f.summary.contains("VOID"));
    }

    #[test]
    fn a_partially_measured_pipeline_never_invents_zeroes() {
        let measured = PipelineCounters::measured(Some(0), None, None, Some(2), None, None);
        let claim = measured.claim();
        assert_eq!(claim.status, MeasurementStatus::Verified);
        assert!(claim.degraded, "a spool failure is a degraded measurement");
        assert!(measured.enrichment_failed.is_none());
        assert!(measured.quarantined.is_none());
        assert!(measured.replay_failed.is_none());
        let unknown = PipelineCounters::unknown().claim();
        assert_eq!(unknown.status, MeasurementStatus::Unknown);
        assert!(
            !unknown.degraded,
            "unmeasured is not degraded, it is UNKNOWN"
        );
    }

    #[test]
    fn every_measured_pipeline_stage_is_counted_and_missing_stages_stay_none() {
        let p = PipelineCounters::measured(Some(1), Some(2), Some(3), Some(4), Some(5), Some(6));
        assert_eq!(p.status, MeasurementStatus::Verified);
        assert_eq!(p.decode_rejected, Some(1));
        assert_eq!(p.enrichment_failed, Some(2));
        assert_eq!(p.queue_full, Some(3));
        assert_eq!(p.spool_failed, Some(4));
        assert_eq!(p.quarantined, Some(5));
        assert_eq!(p.replay_failed, Some(6));
        assert!(p.claim().degraded, "measured pressure is not clean");

        // No stage spoke: this is UNKNOWN, not six zeroes that sum to healthy.
        let none = PipelineCounters::measured(None, None, None, None, None, None);
        assert_eq!(none.status, MeasurementStatus::Unknown);
        assert!(!none.claim().degraded);
        assert!(none.enrichment_failed.is_none());
        assert!(none.queue_full.is_none());
        assert!(none.replay_failed.is_none());
    }

    #[test]
    fn real_sensor_claims_join_the_same_reduction_as_the_counters() {
        let baseline = TelemetryReport::live(
            RingLoss::observed(0, 100),
            PipelineCounters::unknown(),
            false,
            false,
            &[],
        );
        let with_degraded_hook = TelemetryReport::live(
            RingLoss::observed(0, 100),
            PipelineCounters::unknown(),
            false,
            false,
            &[CoverageClaim::verified("lsm_hook_attachment", true)],
        );
        // This assertion used to require the two states to be EQUAL: the
        // declared blind spots masked a real degraded attachment. That was the
        // conflation. A measured degradation must now be visible in both the
        // legacy word and its own dimension.
        assert_ne!(baseline.state, with_degraded_hook.state);
        assert_eq!(baseline.state, TelemetryState::PartiallyBlind);
        assert_eq!(with_degraded_hook.state, TelemetryState::Degraded);
        assert_eq!(
            baseline.dimensions.operational_health,
            OperationalHealth::Unknown,
            "unmeasured pipeline must not be reported healthy"
        );
        assert_eq!(
            with_degraded_hook.dimensions.operational_health,
            OperationalHealth::Degraded
        );
        // The blind spot did not disappear just because operation degraded.
        assert_eq!(
            with_degraded_hook.dimensions.coverage_completeness,
            CoverageCompleteness::PartiallyUnsupported
        );
        assert_eq!(
            with_degraded_hook.dimensions.measurement_confidence,
            MeasurementConfidence::Unknown
        );
        let degraded = TelemetryReport::live(
            RingLoss::observed(0, 100),
            PipelineCounters::unknown(),
            false,
            false,
            &[CoverageClaim::verified("network_hook_attachment", true)],
        );
        assert_ne!(degraded.state, TelemetryState::Healthy);
        assert_eq!(
            degraded.dimensions.operational_health,
            OperationalHealth::Degraded
        );
    }

    #[test]
    fn a_degraded_sensor_and_a_declared_gap_are_both_visible() {
        // One ordered word cannot carry two simultaneous limitations. The
        // dimensions must not collapse into a single worst-case value.
        let dims = visibility_dimensions(
            &[
                CoverageClaim::verified("delivery", true),
                CoverageClaim::unsupported("dns_payload"),
            ],
            MaintenanceState::Inactive,
        );
        assert_eq!(dims.operational_health, OperationalHealth::Degraded);
        assert_eq!(
            dims.coverage_completeness,
            CoverageCompleteness::PartiallyUnsupported
        );
        assert_eq!(
            state_from_claims(&[
                CoverageClaim::verified("delivery", true),
                CoverageClaim::unsupported("dns_payload"),
            ]),
            TelemetryState::Degraded
        );
    }

    #[test]
    fn a_required_unmeasured_sensor_reduces_coverage_to_blind() {
        let dims = visibility_dimensions(
            &[
                CoverageClaim::required_verified("ring", false),
                CoverageClaim::required_unknown("lsm_hook_attachment"),
            ],
            MaintenanceState::Inactive,
        );
        assert_eq!(dims.operational_health, OperationalHealth::Unknown);
        assert_eq!(dims.coverage_completeness, CoverageCompleteness::Blind);
        assert_eq!(dims.measurement_confidence, MeasurementConfidence::Unknown);
    }

    #[test]
    fn an_expired_maintenance_window_is_reported_expired() {
        let window = MaintenanceWindow {
            started_at_ns: 100,
            expires_at_ns: Some(200),
        };
        assert_eq!(window.state_at(150), MaintenanceState::Active);
        assert_eq!(window.state_at(200), MaintenanceState::Expired);
        assert_eq!(window.state_at(u64::MAX), MaintenanceState::Expired);
        let unbounded = MaintenanceWindow {
            started_at_ns: 100,
            expires_at_ns: None,
        };
        assert_eq!(unbounded.state_at(u64::MAX), MaintenanceState::Inactive);
    }

    #[test]
    fn with_claim_overrides_keeps_maintenance_and_updates_every_dimension() {
        let mut report = TelemetryReport::cap_less()
            .with_claim_overrides(&[CoverageClaim::recovering("queue_backlog")]);
        report.dimensions.maintenance_state = MaintenanceState::Active;
        let updated = report.with_claim_overrides(&[
            CoverageClaim::recovering("queue_backlog"),
            CoverageClaim::required_verified("delivery", false),
        ]);
        assert_eq!(
            updated.dimensions.maintenance_state,
            MaintenanceState::Active
        );
        assert_eq!(
            updated.dimensions.operational_health,
            OperationalHealth::Recovering
        );
        assert_eq!(
            updated.dimensions.coverage_completeness,
            CoverageCompleteness::PartiallyUnsupported
        );
    }

    #[test]
    fn sensor_health_carries_dimensions_but_no_secret() {
        let health = SensorHealth::from_report(&TelemetryReport::live(
            RingLoss::observed(26, 74),
            PipelineCounters::unknown(),
            false,
            false,
            &[],
        ));
        assert_eq!(
            health.dimensions.operational_health,
            OperationalHealth::Degraded
        );
        assert_eq!(
            health.dimensions.coverage_completeness,
            CoverageCompleteness::PartiallyUnsupported
        );
        let wire = serde_json::to_string(&health).unwrap();
        assert!(wire.contains("DEGRADED"));
        assert!(wire.contains("PARTIALLY_UNSUPPORTED"));
        for needle in ["api_key", "secret", "token", "cmdline"] {
            assert!(!wire.contains(needle), "{needle} leaked into sensor health");
        }
    }
}

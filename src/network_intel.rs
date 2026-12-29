//! network_intel.rs — bounded, detection-only network lifecycle intelligence.
//!
//! This module extends the *existing* WARDEN event pipeline; it is not a second
//! sensor, a second event loop, or a second egress engine. Its only input is the
//! `Event` the current ring-buffer decoder already produced, plus the identity
//! the current `Detector::enrich` already resolved. It emits focused,
//! metadata-only observations through the same `Finding` type every other rule
//! uses. Nothing here blocks, kills, rewrites policy, opens a socket, reads a
//! payload, resolves DNS, inspects TLS, or probes a host.
//!
//! What it adds over the existing per-event judges:
//!
//! * **Connection lifecycle** — a CONNECT attempt is paired with its
//!   CONNECT_RESULT verdict, or reported as unconfirmed when no verdict arrives
//!   inside the window. An orphan verdict is reported as an orphan, never
//!   attached to an invented dial.
//! * **Discovery shape** — repeated dials to many addresses on one port
//!   (horizontal) or many ports on one address (vertical). Common client ports
//!   and operator allowlists are excluded so a browser reaching many CDN
//!   addresses on 443 is not reported as a scan.
//! * **Shell egress / listener exposure / relay ambiguity** — a shell-originated
//!   dial, a non-loopback listener, and the *co-occurrence* of an inbound accept
//!   with an outbound dial from the same identity. A relay finding is explicitly
//!   ambiguous: Warden sees two endpoints, not forwarded packets.
//! * **Cross-domain correlation** — a recent sensitive-file observation,
//!   persistence artifact, or shell exec followed by an outbound dial from the
//!   same process identity. This is temporal correlation, not proof that data
//!   left the host.
//! * **Honest gaps** — PID reuse without a start time, missing verdicts,
//!   undecodable endpoints, unreadable netns, and every eviction/drop are
//!   counted and surfaced. Clean state is never presented as a clean host.
//!
//! Bounds are hard: at most [`MAX_ACTORS`] identities, [`MAX_CONNECTS`] dial
//! records, [`MAX_ACCEPTS`] accepts, [`MAX_LISTENS`] listeners, and
//! [`MAX_PREP`] cross-domain markers per identity, plus [`MAX_PENDING`]
//! undelivered findings. TTL expiry and capacity eviction increment counters
//! that ship with the next finding. No payload, argv, file content, or raw
//! packet data enters this module.

use crate::detect::{is_loopback, is_unspecified_addr, split_ip_port};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::IpAddr;

/// Hard cap on remembered process identities. Chosen for a busy host, with
/// least-recently-seen eviction and a counted loss when the cap is hit.
pub(crate) const MAX_ACTORS: usize = 512;
const MAX_CONNECTS: usize = 32;
const MAX_ACCEPTS: usize = 16;
const MAX_LISTENS: usize = 8;
const MAX_PREP: usize = 8;
const MAX_PENDING: usize = 64;
const MAX_COOLDOWNS: usize = 64;

const ACTOR_TTL_NS: u64 = 15 * 60 * 1_000_000_000;
const LIFECYCLE_WINDOW_NS: u64 = 30 * 1_000_000_000;
const DISCOVERY_WINDOW_NS: u64 = 60 * 1_000_000_000;
const CORRELATION_WINDOW_NS: u64 = 5 * 60 * 1_000_000_000;
const COOLDOWN_NS: u64 = 60 * 1_000_000_000;
const GAP_COOLDOWN_NS: u64 = 10 * 60 * 1_000_000_000;

/// A scan-like port spread needs this many distinct endpoints. Shell/interpreter
/// actors use a lower threshold because an interactive host has no business
/// fanning out at all.
const MIN_HORIZONTAL_IPS: usize = 5;
const MIN_VERTICAL_PORTS: usize = 5;
const MIN_SHELL_HORIZONTAL_IPS: usize = 3;
const MIN_SHELL_VERTICAL_PORTS: usize = 3;

/// Ports a normal client legitimately contacts in bulk. A browser opening many
/// 443 connections is not horizontal discovery; an unknown binary doing the
/// same on 4444 is worth an analyst's attention. `comm`-matched shells are not
/// granted this exemption.
const COMMON_CLIENT_PORTS: &[u16] = &[80, 443, 53, 123, 587, 993, 995, 8080, 8443, 5222, 5223];

/// Which focused signal fired. Every variant is an observation, not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Signal {
    ConnectLifecycle,
    HorizontalDiscovery,
    VerticalDiscovery,
    ShellEgress,
    ExposedListener,
    PossibleRelay,
    PreparationToEgress,
    AttributionGap,
}

impl Signal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Signal::ConnectLifecycle => "connect_lifecycle",
            Signal::HorizontalDiscovery => "horizontal_discovery",
            Signal::VerticalDiscovery => "vertical_discovery",
            Signal::ShellEgress => "shell_egress",
            Signal::ExposedListener => "exposed_listener",
            Signal::PossibleRelay => "possible_relay",
            Signal::PreparationToEgress => "preparation_to_egress",
            Signal::AttributionGap => "attribution_gap",
        }
    }
}

/// A local, non-network observation that may precede an outbound dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PrepKind {
    SensitiveFileObserved,
    /// ACCESS carried the kernel's write intent on a configured sensitive inode.
    /// This is an observed intent, NOT a confirmed content modification.
    SensitiveFileWriteIntent,
    PersistenceArtifact,
    /// A persistence chain reached activation configuration or an activation
    /// daemon exec. The identity anchor is measured; the claim is still only
    /// activation-class behaviour, not proof that the artifact executed.
    PersistenceActivation,
    /// A persistence artifact was observed being executed inside its window.
    PersistenceExecution,
    ShellExec,
}

impl PrepKind {
    fn as_str(self) -> &'static str {
        match self {
            PrepKind::SensitiveFileObserved => "sensitive_file_observed",
            PrepKind::SensitiveFileWriteIntent => "sensitive_file_write_intent",
            PrepKind::PersistenceArtifact => "persistence_artifact",
            PrepKind::PersistenceActivation => "persistence_activation",
            PrepKind::PersistenceExecution => "persistence_execution",
            PrepKind::ShellExec => "shell_exec",
        }
    }

    /// Whether this marker came from a bounded persistence lifecycle chain.
    fn domain(self) -> &'static str {
        match self {
            PrepKind::PersistenceArtifact
            | PrepKind::PersistenceActivation
            | PrepKind::PersistenceExecution => "persistence_lifecycle",
            PrepKind::SensitiveFileObserved | PrepKind::SensitiveFileWriteIntent => {
                "sensitive_file"
            }
            PrepKind::ShellExec => "shell_exec",
        }
    }
}

/// One decoded event, reduced to the metadata this module is allowed to use.
/// All borrowed strings come from the `Event`/`ProcessInfo` already owned by the
/// caller; no new `/proc` reads, file reads, or socket calls happen here.
pub(crate) struct Observation<'a> {
    pub ts_ns: u64,
    pub source: &'static str,
    pub pid: u32,
    pub starttime: Option<u64>,
    pub uid: u32,
    pub comm: &'a str,
    pub exe: Option<&'a str>,
    pub cgroup: Option<&'a str>,
    pub dest: Option<&'a str>,
    pub protocol: Option<&'static str>,
    pub outcome: Option<&'static str>,
    pub flow_local_port: Option<u16>,
    pub flow_netns_ino: Option<u64>,
    pub shell_match: Option<&'a str>,
    pub port_allowlisted: bool,
    pub dest_allowlisted: bool,
    pub loopback_allowed: bool,
    pub prep: Option<PrepKind>,
}

/// The process as Warden can actually name it. `identity_key` is emitted only
/// when a kernel start time is available; a bare pid is never called an
/// identity. `netns_ino` is emitted only for the FLOW event that observed it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ActorSnapshot {
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starttime: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<String>,
    pub uid: u32,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netns_ino: Option<u64>,
    pub netns_source: &'static str,
}

/// Shipped with every finding so a reader cannot mistake correlation for
/// attribution or telemetry for content.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AttributionLimits {
    pub identity_rule: &'static str,
    pub shared_socket_ambiguity: &'static str,
    pub unsupported_inputs: &'static [&'static str],
    pub lifetime: &'static str,
}

impl Default for AttributionLimits {
    fn default() -> Self {
        Self {
            identity_rule: "pid + kernel starttime required for any cross-event join; a pid alone is never treated as an identity",
            shared_socket_ambiguity: "one socket can be shared by tasks, and a dial/accept pair does not prove forwarded packets; relay findings are co-occurrence only",
            unsupported_inputs: &[
                "dns_query_names",
                "tls_sni_and_certificates",
                "application_payloads",
                "encrypted_content",
                "per_flow_byte_counts",
                "full_linux_socket_coverage",
            ],
            lifetime: "metadata only; bounded TTL state; no payload, argv, file content, or active probing",
        }
    }
}

/// Loss and visibility counters. Incrementing one of these is how the module
/// refuses to present a partial view as a clean one.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct LossSnapshot {
    pub actors_evicted: u64,
    pub state_expired: u64,
    pub history_dropped: u64,
    pub pending_dropped: u64,
    pub reports_suppressed: u64,
    pub unresolved_identity_events: u64,
    pub orphan_verdicts: u64,
    pub unconfirmed_attempts: u64,
    pub undecodable_endpoints: u64,
    pub netns_unreadable: u64,
}

impl LossSnapshot {
    fn has_gaps(&self) -> bool {
        self.actors_evicted > 0
            || self.state_expired > 0
            || self.history_dropped > 0
            || self.pending_dropped > 0
            || self.reports_suppressed > 0
            || self.unresolved_identity_events > 0
            || self.orphan_verdicts > 0
            || self.unconfirmed_attempts > 0
            || self.undecodable_endpoints > 0
            || self.netns_unreadable > 0
    }
}

/// A queued, focused observation. The renderer in `detect.rs` turns this into
/// an `endpoint:network_intel` Finding with `wants_kill = false`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct NetworkIntelEvent {
    pub signal: Signal,
    pub severity_level: u8,
    pub confidence: &'static str,
    pub summary: String,
    pub source_ts_ns: u64,
    pub actor: ActorSnapshot,
    pub attribution: AttributionLimits,
    pub loss: LossSnapshot,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone)]
struct ConnectAttempt {
    ts_ns: u64,
    dest: String,
    ip: String,
    port: Option<u16>,
    protocol: Option<&'static str>,
    verdict: Option<&'static str>,
    expired_reported: bool,
}

#[derive(Debug, Clone)]
struct AcceptObs {
    ts_ns: u64,
    local_port: u16,
    peer_ip: String,
    netns_ino: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct ListenObs {
    ts_ns: u64,
    port: Option<u16>,
    scope: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct PrepObs {
    ts_ns: u64,
    kind: PrepKind,
}

#[derive(Debug, Clone)]
struct ActorState {
    pid: u32,
    starttime: u64,
    uid: u32,
    comm: String,
    exe: Option<String>,
    cgroup: Option<String>,
    netns_ino: Option<u64>,
    last_seen_ns: u64,
    connects: VecDeque<ConnectAttempt>,
    accepts: VecDeque<AcceptObs>,
    listens: VecDeque<ListenObs>,
    preps: VecDeque<PrepObs>,
    cooldowns: VecDeque<((Signal, String), u64)>,
}

impl ActorState {
    fn new(obs: &Observation<'_>) -> Self {
        Self {
            pid: obs.pid,
            starttime: obs.starttime.unwrap_or(0),
            uid: obs.uid,
            comm: obs.comm.to_string(),
            exe: obs.exe.map(str::to_string),
            cgroup: obs.cgroup.map(str::to_string),
            netns_ino: None,
            last_seen_ns: obs.ts_ns,
            connects: VecDeque::new(),
            accepts: VecDeque::new(),
            listens: VecDeque::new(),
            preps: VecDeque::new(),
            cooldowns: VecDeque::new(),
        }
    }

    fn refresh(&mut self, obs: &Observation<'_>) {
        self.uid = obs.uid;
        if !obs.comm.is_empty() {
            self.comm = obs.comm.to_string();
        }
        if let Some(exe) = obs.exe {
            self.exe = Some(exe.to_string());
        }
        if let Some(cgroup) = obs.cgroup {
            self.cgroup = Some(cgroup.to_string());
        }
        if obs.ts_ns > self.last_seen_ns {
            self.last_seen_ns = obs.ts_ns;
        }
    }

    fn admit(&mut self, signal: Signal, key: &str, now: u64) -> bool {
        if let Some((_, at)) = self
            .cooldowns
            .iter()
            .rev()
            .find(|((s, k), _)| *s == signal && k == key)
        {
            if now.saturating_sub(*at) < COOLDOWN_NS {
                return false;
            }
        }
        while self.cooldowns.len() >= MAX_COOLDOWNS {
            self.cooldowns.pop_front();
        }
        self.cooldowns.push_back(((signal, key.to_string()), now));
        true
    }
}

fn join_key(pid: u32, starttime: Option<u64>) -> Option<(u32, u64)> {
    starttime.map(|st| (pid, st))
}

fn snapshot_from_obs(obs: &Observation<'_>) -> ActorSnapshot {
    ActorSnapshot {
        pid: obs.pid,
        starttime: obs.starttime,
        identity_key: obs
            .starttime
            .map(|st| format!("pid={}@starttime={}", obs.pid, st)),
        uid: obs.uid,
        comm: obs.comm.to_string(),
        exe: obs.exe.map(str::to_string),
        cgroup: obs.cgroup.map(str::to_string),
        netns_ino: obs.flow_netns_ino.filter(|ino| *ino != 0),
        netns_source: if obs.flow_netns_ino.is_some() {
            "flow_hook"
        } else {
            "not_observed"
        },
    }
}

fn snapshot_from_state(st: &ActorState) -> ActorSnapshot {
    ActorSnapshot {
        pid: st.pid,
        starttime: Some(st.starttime),
        identity_key: Some(format!("pid={}@starttime={}", st.pid, st.starttime)),
        uid: st.uid,
        comm: st.comm.clone(),
        exe: st.exe.clone(),
        cgroup: st.cgroup.clone(),
        netns_ino: st.netns_ino,
        netns_source: if st.netns_ino.is_some() {
            "flow_hook"
        } else {
            "not_observed"
        },
    }
}

// A flat constructor keeps every signal's provenance and loss snapshot visible
// at the call site; bundling these into a builder would hide a field and make an
// honest claim easy to omit. The arity is deliberate.
#[allow(clippy::too_many_arguments)]
fn event(
    signal: Signal,
    severity_level: u8,
    confidence: &'static str,
    summary: String,
    source_ts_ns: u64,
    actor: ActorSnapshot,
    loss: LossSnapshot,
    detail: serde_json::Value,
) -> NetworkIntelEvent {
    NetworkIntelEvent {
        signal,
        severity_level,
        confidence,
        summary,
        source_ts_ns,
        actor,
        attribution: AttributionLimits::default(),
        loss,
        detail,
    }
}

/// Is this an address a dial can meaningfully aim at? Loopback depends on
/// operator policy; multicast/link-local/unspecified are never discovery
/// targets and counting them would manufacture scans from mDNS and NTP.
fn discovery_candidate(ip: &str) -> bool {
    if is_unspecified_addr(ip) || is_loopback(ip) {
        return false;
    }
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !v4.is_multicast() && !v4.is_broadcast() && !v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => !v6.is_multicast() && !v6.is_unicast_link_local(),
        Err(_) => false,
    }
}

fn endpoint_of(dest: Option<&str>) -> (Option<String>, Option<u16>) {
    dest.map(split_ip_port).unwrap_or((None, None))
}

fn common_port(port: u16) -> bool {
    COMMON_CLIENT_PORTS.contains(&port)
}

/// A bounded, single-threaded tracker. All mutation happens behind
/// `Detector`'s `RefCell` on the existing event loop.
pub struct NetworkIntelTracker {
    actors: std::collections::HashMap<(u32, u64), ActorState>,
    pending: VecDeque<NetworkIntelEvent>,
    last_ts_ns: u64,
    last_gap_report_ns: u64,
    loss: LossSnapshot,
}

impl Default for NetworkIntelTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkIntelTracker {
    pub(crate) fn new() -> Self {
        Self {
            actors: std::collections::HashMap::new(),
            pending: VecDeque::new(),
            last_ts_ns: 0,
            last_gap_report_ns: 0,
            loss: LossSnapshot::default(),
        }
    }

    /// Test/ops visibility into the hard bounds, without exposing state for
    /// mutation. A full cache is a reported limitation, never a silent reset.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.actors.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub(crate) fn loss(&self) -> LossSnapshot {
        self.loss
    }

    /// Feed one already-decoded event. Correlation is skipped entirely when the
    /// kernel start time is missing: a pid without it is not an identity, and
    /// joining on the number alone would inherit the previous occupant's state.
    pub(crate) fn observe(&mut self, obs: &Observation<'_>) {
        if obs.ts_ns > self.last_ts_ns {
            self.last_ts_ns = obs.ts_ns;
        }
        self.prune(obs.ts_ns);
        match obs.source {
            "connect" => self.on_connect(obs),
            "connect_result" => self.on_verdict(obs),
            "flow" => self.on_flow(obs),
            "listen" => self.on_listen(obs),
            "exec" | "file" | "service" | "access_observed" | "persistence_chain" => {
                self.on_prep(obs)
            }
            _ => {}
        }
        self.enforce_actor_cap();
    }

    /// FIFO TTL/cap enforcement. Evictions are counted; nothing is silently
    /// dropped, and the next emitted finding carries the counters.
    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(ACTOR_TTL_NS);
        let before = self.actors.len();
        self.actors.retain(|_, st| st.last_seen_ns >= cutoff);
        self.loss.actors_evicted = self
            .loss
            .actors_evicted
            .saturating_add((before - self.actors.len()) as u64);

        self.enforce_actor_cap();

        let mut expired = 0u64;
        let mut dropped = 0u64;
        for st in self.actors.values_mut() {
            let connect_cutoff = now.saturating_sub(DISCOVERY_WINDOW_NS);
            let before_connects = st.connects.len();
            st.connects
                .retain(|c| c.ts_ns >= connect_cutoff || c.verdict.is_some());
            expired = expired.saturating_add((before_connects - st.connects.len()) as u64);
            while st.connects.len() > MAX_CONNECTS {
                st.connects.pop_front();
                dropped = dropped.saturating_add(1);
            }
            let cross_cutoff = now.saturating_sub(CORRELATION_WINDOW_NS);
            let before_accepts = st.accepts.len();
            st.accepts.retain(|a| a.ts_ns >= cross_cutoff);
            expired = expired.saturating_add((before_accepts - st.accepts.len()) as u64);
            let before_listens = st.listens.len();
            st.listens.retain(|l| l.ts_ns >= cross_cutoff);
            expired = expired.saturating_add((before_listens - st.listens.len()) as u64);
            let before_preps = st.preps.len();
            st.preps.retain(|p| p.ts_ns >= cross_cutoff);
            expired = expired.saturating_add((before_preps - st.preps.len()) as u64);
        }
        self.loss.state_expired = self.loss.state_expired.saturating_add(expired);
        self.loss.history_dropped = self.loss.history_dropped.saturating_add(dropped);
    }

    /// Least-recently-seen eviction. Called both before an event (to make room)
    /// and after it (so a single insertion can never leave the cache over cap).
    fn enforce_actor_cap(&mut self) {
        if self.actors.len() <= MAX_ACTORS {
            return;
        }
        let excess = self.actors.len() - MAX_ACTORS;
        // R27-T2-03: Evict idle single-dial actors before actors holding active
        // multi-step correlation state (preps, listens, accepts, or unconfirmed connects).
        let mut oldest: Vec<((u32, u64), (bool, u64))> = self
            .actors
            .iter()
            .map(|(k, st)| {
                let has_corr = !st.preps.is_empty()
                    || !st.listens.is_empty()
                    || !st.accepts.is_empty()
                    || st.connects.iter().any(|c| c.verdict.is_none());
                (*k, (has_corr, st.last_seen_ns))
            })
            .collect();
        oldest.sort_unstable_by_key(|(_, rank)| *rank);
        for (key, _) in oldest.into_iter().take(excess) {
            if self.actors.remove(&key).is_some() {
                self.loss.actors_evicted = self.loss.actors_evicted.saturating_add(1);
            }
        }
    }

    fn ensure_actor(&mut self, obs: &Observation<'_>) -> Option<&mut ActorState> {
        let key = join_key(obs.pid, obs.starttime)?;
        if obs.source == "flow" && obs.flow_netns_ino == Some(0) {
            self.loss.netns_unreadable = self.loss.netns_unreadable.saturating_add(1);
        }
        let st = self
            .actors
            .entry(key)
            .or_insert_with(|| ActorState::new(obs));
        st.refresh(obs);
        if obs.source == "flow" {
            if let Some(ino) = obs.flow_netns_ino {
                st.netns_ino = if ino == 0 { None } else { Some(ino) };
            }
        }
        Some(st)
    }

    fn emit(&mut self, ev: NetworkIntelEvent, dedup_key: String) {
        // Cooldown state is itself identity-scoped. An event with no start time
        // gets no cooldown bucket at all: keying it by pid would be the very
        // PID-only coupling this module exists to avoid.
        if let Some(starttime) = ev.actor.starttime {
            if let Some(st) = self.actors.get_mut(&(ev.actor.pid, starttime)) {
                if !st.admit(ev.signal, &dedup_key, ev.source_ts_ns) {
                    self.loss.reports_suppressed = self.loss.reports_suppressed.saturating_add(1);
                    return;
                }
            }
        }
        // R27-T2-02: Never let unanchored (starttime == None) bursts evict higher-severity
        // anchored correlation findings from self.pending.
        if self.pending.len() >= MAX_PENDING {
            if ev.actor.starttime.is_none() {
                if let Some(pos) = self
                    .pending
                    .iter()
                    .position(|p| p.actor.starttime.is_none())
                {
                    self.pending.remove(pos);
                } else {
                    self.loss.pending_dropped = self.loss.pending_dropped.saturating_add(1);
                    return;
                }
            } else if let Some(pos) = self
                .pending
                .iter()
                .position(|p| p.actor.starttime.is_none())
            {
                self.pending.remove(pos);
            } else {
                self.pending.pop_front();
            }
            self.loss.pending_dropped = self.loss.pending_dropped.saturating_add(1);
        }
        self.pending.push_back(ev);
    }

    fn on_connect(&mut self, obs: &Observation<'_>) {
        let (ip, port) = endpoint_of(obs.dest);
        if obs.dest.is_none() || ip.is_none() || port.is_none() || port == Some(0) {
            self.loss.undecodable_endpoints = self.loss.undecodable_endpoints.saturating_add(1);
        }
        if obs.port_allowlisted || obs.dest_allowlisted {
            return;
        }
        let (Some(ip), Some(port)) = (ip, port) else {
            return;
        };
        // W8-M23: Only skip allowlisted loopback here; do NOT drop link-local
        // (e.g. Cloud IMDS 169.254.169.254) or non-allowlisted loopback relays
        // before ShellEgress / PreparationToEgress / PossibleRelay / ConnectLifecycle.
        if obs.loopback_allowed && is_loopback(&ip) {
            return;
        }

        // Snapshot the counters before taking a mutable actor borrow: findings
        // built inside that borrow must describe the loss state at this event.
        let loss = self.loss;
        // Shell egress needs no cross-event join: the hook attributed the dial
        // to this task and the identity match is made against this event alone.
        let mut queued: Vec<(NetworkIntelEvent, String)> = Vec::new();
        if let Some(matched_by) = obs.shell_match {
            queued.push((
                event(
                    Signal::ShellEgress,
                    2,
                    "medium",
                    format!(
                        "shell/interpreter (matched by {matched_by}) dialed {} from pid {}; no payload or TLS evidence",
                        obs.dest.unwrap_or("an undecodable endpoint"),
                        obs.pid
                    ),
                    obs.ts_ns,
                    snapshot_from_obs(obs),
                    loss,
                    serde_json::json!({
                        "reason": "shell_process_initiated_outbound_dial",
                        "destination": obs.dest,
                        "dest_ip": ip,
                        "dest_port": port,
                        "protocol": obs.protocol,
                        "matched_by": matched_by,
                        "claim": "possible interactive egress; not proof of a reverse shell",
                    }),
                ),
                format!("shell:{}", obs.dest.unwrap_or("unknown")),
            ));
        }

        let Some(_key) = join_key(obs.pid, obs.starttime) else {
            self.loss.unresolved_identity_events =
                self.loss.unresolved_identity_events.saturating_add(1);
            for (ev, dedup) in queued {
                self.emit(ev, dedup);
            }
            return;
        };

        let mut history_dropped = 0u64;
        let Some(st) = self.ensure_actor(obs) else {
            return;
        };
        st.connects.push_back(ConnectAttempt {
            ts_ns: obs.ts_ns,
            dest: obs.dest.unwrap_or("").to_string(),
            ip: ip.clone(),
            port: Some(port),
            protocol: obs.protocol,
            verdict: None,
            expired_reported: false,
        });
        if st.connects.len() > MAX_CONNECTS {
            st.connects.pop_front();
            history_dropped = 1;
        }

        let shell = obs.shell_match.is_some();
        if discovery_candidate(&ip) {
            if let Some((signal, detail)) = Self::discovery_signal(st, &ip, port, shell, obs.ts_ns)
            {
                let dedup = match signal {
                    Signal::HorizontalDiscovery => format!("horizontal:{port}"),
                    _ => format!("vertical:{ip}"),
                };
                queued.push((
                    event(
                        signal,
                        1,
                        "low",
                        format!(
                            "possible {} pattern from pid {} ({})",
                            signal.as_str().replace('_', " "),
                            obs.pid,
                            obs.comm
                        ),
                        obs.ts_ns,
                        snapshot_from_state(st),
                        loss,
                        detail,
                    ),
                    dedup,
                ));
            }
        }
        if let Some(detail) = Self::relay_detail(st, &ip, port, obs.ts_ns) {
            queued.push((
                event(
                    Signal::PossibleRelay,
                    1,
                    "low",
                    format!(
                        "inbound listener/accept and outbound dial overlap for pid {} ({})",
                        obs.pid, obs.comm
                    ),
                    obs.ts_ns,
                    snapshot_from_state(st),
                    loss,
                    detail,
                ),
                format!("relay:{ip}:{port}"),
            ));
        }
        if let Some((kind, at)) = st
            .preps
            .iter()
            .rev()
            .find(|p| obs.ts_ns.saturating_sub(p.ts_ns) <= CORRELATION_WINDOW_NS)
            .map(|p| (p.kind, p.ts_ns))
        {
            queued.push((
                event(
                    Signal::PreparationToEgress,
                    2,
                    "medium",
                    format!(
                        "local {} preceded an outbound dial from pid {} ({})",
                        kind.as_str().replace('_', " "),
                        obs.pid,
                        obs.comm
                    ),
                    obs.ts_ns,
                    snapshot_from_state(st),
                    loss,
                    serde_json::json!({
                        "reason": "cross_domain_temporal_correlation",
                        "preparation_signal": kind.as_str(),
                        "preparation_domain": kind.domain(),
                        "preparation_ts_ns": at,
                        "dial_ts_ns": obs.ts_ns,
                        "destination": obs.dest,
                        "dest_port": port,
                        "identity_key": "pid and kernel start time",
                        "claim": "same identity and time window; no proof the observed file was transmitted",
                        "not_claimed": [
                            "file contents read",
                            "network payload inspected",
                            "data exfiltration confirmed",
                            "enforcement requested"
                        ],
                    }),
                ),
                format!("prep:{:?}", kind),
            ));
        }
        self.loss.history_dropped = self.loss.history_dropped.saturating_add(history_dropped);
        for (ev, dedup) in queued {
            self.emit(ev, dedup);
        }
    }

    fn discovery_signal(
        st: &ActorState,
        ip: &str,
        port: u16,
        shell: bool,
        now: u64,
    ) -> Option<(Signal, serde_json::Value)> {
        let cutoff = now.saturating_sub(DISCOVERY_WINDOW_NS);
        let h_min = if shell {
            MIN_SHELL_HORIZONTAL_IPS
        } else {
            MIN_HORIZONTAL_IPS
        };
        let v_min = if shell {
            MIN_SHELL_VERTICAL_PORTS
        } else {
            MIN_VERTICAL_PORTS
        };

        let mut ips: Vec<&str> = st
            .connects
            .iter()
            .filter(|c| c.ts_ns >= cutoff && c.port == Some(port))
            .map(|c| c.ip.as_str())
            .filter(|candidate| discovery_candidate(candidate))
            .collect();
        ips.sort_unstable();
        ips.dedup();
        if ips.len() >= h_min && (!common_port(port) || shell) {
            // R37-T2-12: Capture true distinct_ips count before truncating sample to 8.
            let total_ips = ips.len();
            let sample: Vec<&str> = ips.into_iter().take(8).collect();
            return Some((
                Signal::HorizontalDiscovery,
                serde_json::json!({
                    "reason": "many_addresses_same_port",
                    "window_secs": DISCOVERY_WINDOW_NS / 1_000_000_000,
                    "distinct_ips": total_ips,
                    "port": port,
                    "sample_ips": sample,
                    "claim": "dial pattern only; no packets, probes, or responses were inspected",
                }),
            ));
        }

        let mut ports: Vec<u16> = st
            .connects
            .iter()
            .filter(|c| c.ts_ns >= cutoff && c.ip == ip)
            .filter_map(|c| c.port)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if ports.len() >= v_min && (!ports.iter().all(|p| common_port(*p)) || shell) {
            // R37-T2-12: Capture true distinct_ports count before truncating sample to 16.
            let total_ports = ports.len();
            let sample: Vec<u16> = ports.into_iter().take(16).collect();
            return Some((
                Signal::VerticalDiscovery,
                serde_json::json!({
                    "reason": "many_ports_same_address",
                    "window_secs": DISCOVERY_WINDOW_NS / 1_000_000_000,
                    "distinct_ports": total_ports,
                    "dest_ip": ip,
                    "sample_ports": sample,
                    "claim": "dial pattern only; no packets, probes, or responses were inspected",
                }),
            ));
        }
        None
    }

    fn relay_detail(st: &ActorState, ip: &str, port: u16, now: u64) -> Option<serde_json::Value> {
        let cutoff = now.saturating_sub(CORRELATION_WINDOW_NS);
        // RASA-082: Match both same-peer hairpin relays and cross-peer pivots (Peer A accept -> Peer B dial),
        // and include long-lived open listeners beyond the 5-minute window.
        let accept = st
            .accepts
            .iter()
            .rev()
            .find(|a| a.ts_ns >= cutoff && (a.peer_ip != ip || a.local_port != port));
        let listen = st
            .listens
            .iter()
            .rev()
            .find(|l| l.scope != "loopback" && l.port != Some(port));
        if accept.is_none() && listen.is_none() {
            return None;
        }
        Some(serde_json::json!({
            "reason": "inbound_and_outbound_endpoints_overlap_in_time",
            "peer_ip": ip,
            "outbound_port": port,
            "accept_local_port": accept.map(|a| a.local_port),
            "recent_accept_local_port": accept.map(|a| a.local_port),
            "accept_netns_ino": accept.and_then(|a| a.netns_ino),
            "recent_listener_port": listen.and_then(|l| l.port),
            "claim": "possible proxy/bridge; co-occurrence only, not proof of forwarding",
        }))
    }

    fn on_verdict(&mut self, obs: &Observation<'_>) {
        let Some(outcome) = obs.outcome else {
            return;
        };
        if obs.dest.is_none() {
            self.loss.undecodable_endpoints = self.loss.undecodable_endpoints.saturating_add(1);
        }
        // Mirror `on_connect`: allowlisted ports/destinations and allowlisted
        // loopback never produce a dial finding, so their verdicts must not be
        // reported as orphaned attempts (that would manufacture a finding for
        // traffic the operator explicitly allowed).
        if obs.port_allowlisted || obs.dest_allowlisted {
            return;
        }
        let (ip, _port) = endpoint_of(obs.dest);
        if obs.loopback_allowed && ip.as_deref().is_some_and(is_loopback) {
            return;
        }
        let Some(_key) = join_key(obs.pid, obs.starttime) else {
            self.loss.unresolved_identity_events =
                self.loss.unresolved_identity_events.saturating_add(1);
            self.queue_orphan_verdict(obs, outcome, "verdict_without_kernel_identity");
            return;
        };
        let loss = self.loss;
        let Some(st) = self.ensure_actor(obs) else {
            return;
        };
        let dest = obs.dest.unwrap_or("");
        let matched = st
            .connects
            .iter_mut()
            .rev()
            .find(|c| {
                c.verdict.is_none()
                    && !c.expired_reported
                    && c.dest == dest
                    && obs.ts_ns.saturating_sub(c.ts_ns) <= LIFECYCLE_WINDOW_NS
            })
            .map(|c| {
                c.verdict = Some(outcome);
                c.ts_ns
            });
        let actor = snapshot_from_state(st);
        let Some(dial_ts) = matched else {
            self.loss.orphan_verdicts = self.loss.orphan_verdicts.saturating_add(1);
            self.queue_orphan_verdict(obs, outcome, "no_unpaired_dial_in_window");
            return;
        };
        // A routine established dial is already covered by the dial-time
        // finding; reporting it again would be the finding flood this detector
        // was tuned to avoid. Non-success verdicts are the useful new fact.
        if outcome != "established" {
            let severity = if matches!(outcome, "refused" | "timeout" | "unreachable" | "blocked") {
                1
            } else {
                0
            };
            self.emit(
                event(
                    Signal::ConnectLifecycle,
                    severity,
                    "low",
                    format!(
                        "dial to {} returned {outcome} for pid {} ({})",
                        dest, obs.pid, obs.comm
                    ),
                    obs.ts_ns,
                    actor,
                    loss,
                    serde_json::json!({
                        "reason": "verdict_paired_with_dial",
                        "lifecycle": "attempt_then_verdict",
                        "dial_ts_ns": dial_ts,
                        "verdict_ts_ns": obs.ts_ns,
                        "destination": obs.dest,
                        "outcome": outcome,
                        "claim": "transport outcome at connect time; no TCP teardown, duration, or byte claim",
                    }),
                ),
                format!("outcome:{dest}:{outcome}"),
            );
        }
    }

    fn queue_orphan_verdict(&mut self, obs: &Observation<'_>, outcome: &str, why: &str) {
        let loss = self.loss;
        self.emit(
            event(
                Signal::ConnectLifecycle,
                1,
                "low",
                format!(
                    "dial verdict {outcome} for pid {} ({}) has no paired attempt; not attributed to an earlier task",
                    obs.pid, obs.comm
                ),
                obs.ts_ns,
                snapshot_from_obs(obs),
                loss,
                serde_json::json!({
                    "reason": "orphan_connect_result",
                    "why": why,
                    "destination": obs.dest,
                    "outcome": outcome,
                    "claim": "verdict observed without a correlatable dial; no PID-only join performed",
                }),
            ),
            format!("orphan:{:?}:{outcome}", obs.dest),
        );
    }

    fn on_flow(&mut self, obs: &Observation<'_>) {
        let Some((ip, _)) = obs.dest.map(split_ip_port) else {
            self.loss.undecodable_endpoints = self.loss.undecodable_endpoints.saturating_add(1);
            return;
        };
        let Some(ip) = ip else {
            self.loss.undecodable_endpoints = self.loss.undecodable_endpoints.saturating_add(1);
            return;
        };
        if obs.flow_netns_ino == Some(0) {
            self.loss.netns_unreadable = self.loss.netns_unreadable.saturating_add(1);
        }
        let Some(_key) = join_key(obs.pid, obs.starttime) else {
            self.loss.unresolved_identity_events =
                self.loss.unresolved_identity_events.saturating_add(1);
            return;
        };
        let Some(port) = obs.flow_local_port else {
            return;
        };
        let loss = self.loss;
        let mut history_dropped = 0u64;
        let Some(st) = self.ensure_actor(obs) else {
            return;
        };
        st.accepts.push_back(AcceptObs {
            ts_ns: obs.ts_ns,
            local_port: port,
            peer_ip: ip.clone(),
            netns_ino: obs.flow_netns_ino.filter(|ino| *ino != 0),
        });
        if st.accepts.len() > MAX_ACCEPTS {
            st.accepts.pop_front();
            history_dropped = 1;
        }
        let mut queued = Vec::new();
        let cutoff = obs.ts_ns.saturating_sub(CORRELATION_WINDOW_NS);
        if let Some(dial) = st
            .connects
            .iter()
            .rev()
            .find(|c| c.ts_ns >= cutoff && (c.ip != ip || c.port != Some(port)))
        {
            queued.push((
                event(
                    Signal::PossibleRelay,
                    1,
                    "low",
                    format!(
                        "accepted flow and outbound dial overlap for pid {} ({})",
                        obs.pid, obs.comm
                    ),
                    obs.ts_ns,
                    snapshot_from_state(st),
                    loss,
                    serde_json::json!({
                        "reason": "accept_then_dial_same_peer",
                        "peer_ip": ip,
                        "accept_local_port": port,
                        "dial_port": dial.port,
                        "accept_netns_ino": obs.flow_netns_ino.filter(|ino| *ino != 0),
                        "claim": "possible proxy/bridge; co-occurrence only, not proof of forwarding",
                    }),
                ),
                format!("relay:{ip}:{}", dial.port.unwrap_or(0)),
            ));
        }
        self.loss.history_dropped = self.loss.history_dropped.saturating_add(history_dropped);
        for (ev, dedup) in queued {
            self.emit(ev, dedup);
        }
    }

    fn on_listen(&mut self, obs: &Observation<'_>) {
        let (ip, port) = endpoint_of(obs.dest);
        if ip.is_none() || port.is_none() {
            self.loss.undecodable_endpoints = self.loss.undecodable_endpoints.saturating_add(1);
        }
        if obs.port_allowlisted || obs.dest_allowlisted {
            return;
        }
        let scope = match ip.as_deref() {
            None => "undecoded",
            Some(addr) if is_unspecified_addr(addr) => "wildcard",
            Some(addr) if is_loopback(addr) => "loopback",
            Some(_) => "specific",
        };
        if scope == "undecoded" || (obs.loopback_allowed && scope == "loopback") {
            return;
        }
        let loss = self.loss;
        self.emit(
            event(
                Signal::ExposedListener,
                2,
                "medium",
                format!(
                    "listener on {} ({}) opened by pid {} ({})",
                    obs.dest.unwrap_or("an undecodable endpoint"),
                    scope,
                    obs.pid,
                    obs.comm
                ),
                obs.ts_ns,
                snapshot_from_obs(obs),
                loss,
                serde_json::json!({
                    "reason": "listener_outside_allowlist",
                    "endpoint": obs.dest,
                    "bind_scope": scope,
                    "bind_port": port,
                    "protocol": obs.protocol,
                    "claim": "off-box reachability is possible but was not probed; no accept or payload proof",
                }),
            ),
            format!("listen:{:?}:{:?}", obs.dest, port),
        );
        if let Some(key) = join_key(obs.pid, obs.starttime) {
            let mut history_dropped = 0u64;
            let st = self
                .actors
                .entry(key)
                .or_insert_with(|| ActorState::new(obs));
            st.refresh(obs);
            st.listens.push_back(ListenObs {
                ts_ns: obs.ts_ns,
                port,
                scope,
            });
            if st.listens.len() > MAX_LISTENS {
                st.listens.pop_front();
                history_dropped = 1;
            }
            self.loss.history_dropped = self.loss.history_dropped.saturating_add(history_dropped);
        } else {
            self.loss.unresolved_identity_events =
                self.loss.unresolved_identity_events.saturating_add(1);
        }
    }

    fn on_prep(&mut self, obs: &Observation<'_>) {
        let Some(kind) = obs.prep else {
            return;
        };
        let Some(key) = join_key(obs.pid, obs.starttime) else {
            self.loss.unresolved_identity_events =
                self.loss.unresolved_identity_events.saturating_add(1);
            return;
        };
        let mut history_dropped = 0u64;
        let st = self
            .actors
            .entry(key)
            .or_insert_with(|| ActorState::new(obs));
        st.refresh(obs);
        st.preps.push_back(PrepObs {
            ts_ns: obs.ts_ns,
            kind,
        });
        if st.preps.len() > MAX_PREP {
            st.preps.pop_front();
            history_dropped = 1;
        }
        self.loss.history_dropped = self.loss.history_dropped.saturating_add(history_dropped);
    }

    /// Drain queued observations and report expired dials that never received a
    /// verdict. "No verdict" is reported as such; it is never upgraded into an
    /// established connection or a data-transfer claim.
    pub(crate) fn drain(&mut self) -> Vec<NetworkIntelEvent> {
        let now = self.last_ts_ns;
        let loss = self.loss;
        let mut queued: Vec<(NetworkIntelEvent, String)> = Vec::new();
        let mut unconfirmed = 0u64;
        for st in self.actors.values_mut() {
            let snapshot = snapshot_from_state(st);
            for attempt in st.connects.iter_mut() {
                if attempt.verdict.is_none()
                    && !attempt.expired_reported
                    && now.saturating_sub(attempt.ts_ns) > LIFECYCLE_WINDOW_NS
                {
                    attempt.expired_reported = true;
                    unconfirmed = unconfirmed.saturating_add(1);
                    queued.push((
                        event(
                            Signal::ConnectLifecycle,
                            1,
                            "low",
                            format!(
                                "dial to {} from pid {} ({}) has no observed verdict",
                                attempt.dest, snapshot.pid, snapshot.comm
                            ),
                            now,
                            snapshot.clone(),
                            loss,
                            serde_json::json!({
                                "reason": "unconfirmed_connect_attempt",
                                "lifecycle": "attempt_without_verdict",
                                "dial_ts_ns": attempt.ts_ns,
                                "verdict": null,
                                "protocol": attempt.protocol,
                                "destination": attempt.dest,
                                "claim": "connect() was attempted; establishment and data transfer are unknown",
                            }),
                        ),
                        format!("unconfirmed:{}", attempt.dest),
                    ));
                }
            }
        }
        self.loss.unconfirmed_attempts = self.loss.unconfirmed_attempts.saturating_add(unconfirmed);
        for (ev, dedup) in queued {
            self.emit(ev, dedup);
        }

        // A gap report is rate-limited and carries the counters. A tracker with
        // no gaps says nothing; a tracker that lost state must say so.
        if self.loss.has_gaps() && now.saturating_sub(self.last_gap_report_ns) >= GAP_COOLDOWN_NS {
            self.last_gap_report_ns = now;
            let actor = ActorSnapshot {
                pid: 0,
                starttime: None,
                identity_key: None,
                uid: 0,
                comm: "warden-network-intel".to_string(),
                exe: None,
                cgroup: None,
                netns_ino: None,
                netns_source: "not_observed",
            };
            let loss = self.loss;
            self.emit(
                event(
                    Signal::AttributionGap,
                    0,
                    "low",
                    "network intelligence telemetry gaps are present; see loss counters"
                        .to_string(),
                    now,
                    actor,
                    loss,
                    serde_json::json!({
                        "reason": "bounded_state_or_attribution_gap",
                        "semantics": "observability degradation, not an attacker action",
                    }),
                ),
                "gaps".to_string(),
            );
        }

        self.pending.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::basename;

    fn obs<'a>(source: &'static str, pid: u32, starttime: Option<u64>, ts: u64) -> Observation<'a> {
        Observation {
            ts_ns: ts,
            source,
            pid,
            starttime,
            uid: 1000,
            comm: "worker",
            exe: Some("/app/bin/worker"),
            cgroup: Some("/app.slice"),
            dest: None,
            protocol: Some("tcp"),
            outcome: None,
            flow_local_port: None,
            flow_netns_ino: None,
            shell_match: None,
            port_allowlisted: false,
            dest_allowlisted: false,
            loopback_allowed: true,
            prep: None,
        }
    }

    fn dial(pid: u32, starttime: Option<u64>, ts: u64, dest: &'static str) -> Observation<'static> {
        let mut o = obs("connect", pid, starttime, ts);
        o.dest = Some(dest);
        o
    }

    fn verdict(
        pid: u32,
        starttime: Option<u64>,
        ts: u64,
        dest: &'static str,
        outcome: &'static str,
    ) -> Observation<'static> {
        let mut o = obs("connect_result", pid, starttime, ts);
        o.dest = Some(dest);
        o.outcome = Some(outcome);
        o
    }

    fn signals(events: &[NetworkIntelEvent]) -> Vec<Signal> {
        events.iter().map(|e| e.signal).collect()
    }

    #[test]
    fn established_verdict_pairs_without_a_second_finding() {
        let mut t = NetworkIntelTracker::new();
        t.observe(&dial(11, Some(100), 1_000, "203.0.113.9:443"));
        t.observe(&verdict(
            11,
            Some(100),
            2_000,
            "203.0.113.9:443",
            "established",
        ));
        assert!(t.drain().is_empty());
        assert_eq!(t.loss().orphan_verdicts, 0);
    }

    #[test]
    fn failed_verdict_is_reported_with_the_dial_timestamp() {
        let mut t = NetworkIntelTracker::new();
        t.observe(&dial(11, Some(100), 1_000, "203.0.113.9:4444"));
        t.observe(&verdict(
            11,
            Some(100),
            2_000,
            "203.0.113.9:4444",
            "refused",
        ));
        let events = t.drain();
        assert!(events.iter().any(|e| e.signal == Signal::ConnectLifecycle));
        let e = events
            .iter()
            .find(|e| e.signal == Signal::ConnectLifecycle)
            .unwrap();
        assert_eq!(e.detail["outcome"], "refused");
        assert_eq!(e.detail["dial_ts_ns"], 1_000);
        assert_eq!(
            e.actor.identity_key.as_deref(),
            Some("pid=11@starttime=100")
        );
    }

    #[test]
    fn allowlisted_verdicts_do_not_manufacture_orphan_findings() {
        let mut port = NetworkIntelTracker::new();
        let mut allowed_port = verdict(21, Some(101), 2_000, "203.0.113.9:443", "refused");
        allowed_port.port_allowlisted = true;
        port.observe(&allowed_port);
        assert!(port.drain().is_empty());
        assert_eq!(port.loss().orphan_verdicts, 0);

        let mut dest = NetworkIntelTracker::new();
        let mut allowed_dest = verdict(22, Some(102), 2_000, "203.0.113.10:4444", "timeout");
        allowed_dest.dest_allowlisted = true;
        dest.observe(&allowed_dest);
        assert!(dest.drain().is_empty());
        assert_eq!(dest.loss().orphan_verdicts, 0);

        let mut loopback = NetworkIntelTracker::new();
        loopback.observe(&verdict(23, Some(103), 2_000, "127.0.0.1:8080", "refused"));
        assert!(loopback.drain().is_empty());
        assert_eq!(loopback.loss().orphan_verdicts, 0);
    }

    #[test]
    fn non_allowlisted_verdict_without_identity_is_still_reported() {
        let mut t = NetworkIntelTracker::new();
        t.observe(&verdict(24, None, 2_000, "203.0.113.11:4444", "refused"));
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::ConnectLifecycle)
            .expect("non-allowlisted orphan verdict is reported");
        assert_eq!(e.detail["reason"], "orphan_connect_result");
        assert_eq!(t.loss().unresolved_identity_events, 1);
    }

    #[test]
    fn pid_without_starttime_is_never_joined_to_an_earlier_task() {
        let mut t = NetworkIntelTracker::new();
        // Same pid, no start time: the tracker must not inherit the first
        // task's dial just because the number repeated.
        t.observe(&dial(7, None, 1_000, "203.0.113.9:4444"));
        t.observe(&verdict(7, None, 2_000, "203.0.113.9:4444", "established"));
        let events = t.drain();
        assert!(events.iter().any(|e| {
            e.signal == Signal::ConnectLifecycle && e.detail["reason"] == "orphan_connect_result"
        }));
        assert_eq!(t.loss().unresolved_identity_events, 2);
        assert!(events
            .iter()
            .all(|e| e.actor.identity_key.is_none() || e.actor.pid == 0));
    }

    #[test]
    fn missing_verdict_is_unconfirmed_not_established() {
        let mut t = NetworkIntelTracker::new();
        t.observe(&dial(11, Some(100), 1_000, "203.0.113.9:4444"));
        let mut refresh = obs("listen", 11, Some(100), 1_000 + LIFECYCLE_WINDOW_NS + 1);
        refresh.dest = Some("127.0.0.1:22");
        t.observe(&refresh); // advances the clock without adding a new dial
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.detail["reason"] == "unconfirmed_connect_attempt")
            .expect("unconfirmed dial is reported");
        assert_eq!(e.detail["verdict"], serde_json::Value::Null);
        assert_eq!(t.loss().unconfirmed_attempts, 1);
    }

    #[test]
    fn horizontal_discovery_ignores_common_client_ports_and_single_dials() {
        let mut t = NetworkIntelTracker::new();
        for i in 0..5u8 {
            t.observe(&dial(
                12,
                Some(200),
                1_000 + i as u64,
                Box::leak(format!("198.51.100.{}:4444", i + 1).into_boxed_str()),
            ));
        }
        assert!(signals(&t.drain()).contains(&Signal::HorizontalDiscovery));

        let mut browser = NetworkIntelTracker::new();
        for i in 0..8u8 {
            let mut o = dial(
                13,
                Some(300),
                2_000 + i as u64,
                Box::leak(format!("203.0.113.{}:443", i + 1).into_boxed_str()),
            );
            o.comm = "browser";
            o.exe = Some("/usr/bin/chromium");
            browser.observe(&o);
        }
        assert!(!signals(&browser.drain()).contains(&Signal::HorizontalDiscovery));
    }

    #[test]
    fn vertical_discovery_counts_ports_on_one_address() {
        let mut t = NetworkIntelTracker::new();
        for port in [21u16, 22, 23, 80, 445, 3389] {
            t.observe(&dial(
                14,
                Some(400),
                3_000 + port as u64,
                Box::leak(format!("192.0.2.10:{port}").into_boxed_str()),
            ));
        }
        assert!(signals(&t.drain()).contains(&Signal::VerticalDiscovery));
    }

    #[test]
    fn wildcard_listener_is_exposed_but_loopback_is_not() {
        let mut t = NetworkIntelTracker::new();
        let mut listen = obs("listen", 15, Some(500), 4_000);
        listen.dest = Some("0.0.0.0:4444");
        t.observe(&listen);
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::ExposedListener)
            .unwrap();
        assert_eq!(e.detail["bind_scope"], "wildcard");
        assert_eq!(e.severity_level, 2);

        let mut local = NetworkIntelTracker::new();
        let mut listen = obs("listen", 16, Some(600), 4_000);
        listen.dest = Some("127.0.0.1:8081");
        local.observe(&listen);
        assert!(!signals(&local.drain()).contains(&Signal::ExposedListener));
    }

    #[test]
    fn shell_dial_is_reported_with_the_identity_source() {
        let mut t = NetworkIntelTracker::new();
        let mut o = dial(17, Some(700), 5_000, "203.0.113.20:4444");
        o.comm = "bash";
        o.shell_match = Some("comm");
        t.observe(&o);
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::ShellEgress)
            .unwrap();
        assert_eq!(e.detail["matched_by"], "comm");
        assert_eq!(
            e.actor.identity_key.as_deref(),
            Some("pid=17@starttime=700")
        );
    }

    #[test]
    fn relay_finding_is_explicitly_ambiguous() {
        let mut t = NetworkIntelTracker::new();
        let mut accept = obs("flow", 18, Some(800), 6_000);
        accept.dest = Some("203.0.113.30:51000");
        accept.flow_local_port = Some(4444);
        accept.flow_netns_ino = Some(99);
        t.observe(&accept);
        t.observe(&dial(18, Some(800), 6_100, "203.0.113.30:8080"));
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::PossibleRelay)
            .unwrap();
        assert_eq!(e.detail["accept_local_port"], 4444);
        assert_eq!(e.actor.netns_ino, Some(99));
        assert_eq!(e.actor.netns_source, "flow_hook");
        assert!(e.detail["claim"].as_str().unwrap().contains("not proof"));
    }

    #[test]
    fn sensitive_file_then_dial_is_a_temporal_correlation_only() {
        let mut t = NetworkIntelTracker::new();
        let mut prep = obs("access_observed", 19, Some(900), 7_000);
        prep.prep = Some(PrepKind::SensitiveFileObserved);
        t.observe(&prep);
        t.observe(&dial(19, Some(900), 7_100, "203.0.113.40:4444"));
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::PreparationToEgress)
            .unwrap();
        assert_eq!(e.detail["preparation_signal"], "sensitive_file_observed");
        assert!(e.detail["claim"].as_str().unwrap().contains("no proof"));
    }

    #[test]
    fn sensitive_file_write_intent_then_dial_names_intent_not_confirmed_modification() {
        let mut t = NetworkIntelTracker::new();
        let mut prep = obs("access_observed", 190, Some(901), 7_000);
        prep.prep = Some(PrepKind::SensitiveFileWriteIntent);
        t.observe(&prep);
        t.observe(&dial(190, Some(901), 7_100, "203.0.113.41:4444"));
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::PreparationToEgress)
            .unwrap();
        assert_eq!(
            e.detail["preparation_signal"],
            "sensitive_file_write_intent"
        );
        assert_eq!(e.detail["preparation_domain"], "sensitive_file");
        assert_eq!(e.detail["identity_key"], "pid and kernel start time");
        assert!(e.detail["not_claimed"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
    }

    #[test]
    fn persistence_execution_then_dial_is_a_lifecycle_cross_domain_marker() {
        let mut t = NetworkIntelTracker::new();
        let mut prep = obs("persistence_chain", 191, Some(902), 8_000);
        prep.prep = Some(PrepKind::PersistenceExecution);
        t.observe(&prep);
        t.observe(&dial(191, Some(902), 8_100, "203.0.113.42:4444"));
        let events = t.drain();
        let e = events
            .iter()
            .find(|e| e.signal == Signal::PreparationToEgress)
            .unwrap();
        assert_eq!(e.detail["preparation_signal"], "persistence_execution");
        assert_eq!(e.detail["preparation_domain"], "persistence_lifecycle");
        assert!(e.detail["claim"].as_str().unwrap().contains("no proof"));
    }

    #[test]
    fn hard_caps_and_pending_overflow_are_counted() {
        let mut t = NetworkIntelTracker::new();
        for pid in 1..=(MAX_ACTORS + 5) as u32 {
            t.observe(&dial(pid, Some(pid as u64), 8_000, "203.0.113.50:4444"));
        }
        assert!(t.len() <= MAX_ACTORS);
        assert!(t.loss().actors_evicted > 0);
        for pid in 1..=(MAX_PENDING + 5) as u32 {
            let mut o = dial(pid, Some(pid as u64), 9_000, "198.51.100.200:4444");
            o.comm = "bash";
            o.shell_match = Some("comm");
            t.observe(&o);
        }
        assert!(t.pending_len() <= MAX_PENDING);
    }

    #[test]
    fn serialized_findings_are_metadata_only_and_name_the_gaps() {
        let mut t = NetworkIntelTracker::new();
        let mut o = dial(20, Some(1_000), 10_000, "203.0.113.60:4444");
        o.exe = Some("/tmp/.x/sh");
        o.cgroup = Some("/user.slice");
        o.comm = "bash";
        o.shell_match = Some("exe");
        t.observe(&o);
        let json = serde_json::to_string(&t.drain()).unwrap();
        assert!(json.contains("pid=20@starttime=1000"));
        assert!(json.contains("dns_query_names"));
        assert!(json.contains("shared_socket_ambiguity"));
        assert!(!json.contains("cmdline"));
        // The word "payload"/"sni" appears only inside the declared unsupported
        // list; no field may carry their values.
        assert!(!json.contains("payload_bytes"));
        assert!(!json.contains("payload_content"));
        assert!(!json.contains("sni_value"));
        assert!(!json.contains("\"dns_query_name\":"));
    }

    #[test]
    fn basename_reuse_keeps_paths_out_of_identity_claims() {
        // The module never derives identity from basename; it only receives the
        // detector's identity match label. Pin that the helper we borrow is a
        // path normaliser, not an identity source.
        assert_eq!(basename("/tmp/evil.sh"), "evil.sh");
        let mut t = NetworkIntelTracker::new();
        let mut o = dial(21, Some(1_100), 11_000, "203.0.113.70:4444");
        o.exe = Some("/tmp/evil.sh");
        o.shell_match = Some("exe");
        o.starttime = None;
        t.observe(&o);
        let events = t.drain();
        assert!(events.iter().any(|e| e.signal == Signal::ShellEgress));
        assert!(events
            .iter()
            .filter(|e| e.signal == Signal::ShellEgress)
            .all(|e| e.actor.identity_key.is_none()));
    }
}

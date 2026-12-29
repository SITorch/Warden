//! Isolated plugin runtime host (`PluginHost` / `PluginHandle`).
//!
//! Responsibilities:
//! - Authenticate connected plugin processes via kernel `SO_PEERCRED`
//!   (`crate::broker::peer_credentials`).
//! - Negotiate `warden.plugin.v1` `Hello` / `HelloAck` without allowing a
//!   plugin to escalate beyond its manifest's `allowed_events` or
//!   `allowed_capabilities`.
//! - Enforce bounded non-blocking event queues so slow/dead plugins never
//!   stall eBPF ring-buffer processing.
//! - Enforce per-plugin socket timeouts, proposal rate limits, and a
//!   `Closed -> Open -> HalfOpen` circuit breaker.
//! - Return validated [`AcceptedProposal`] values to core; never execute OS
//!   actions directly inside the plugin subsystem.

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::broker::peer_credentials;

use super::manifest::{verify_binary_sha256, verify_socket_path, PluginManifest, PluginTrustStore};
use super::protocol::{
    read_frame, validate_proposal, write_frame, EventEnvelope, HelloPayload, PluginCapability,
    PluginEventKind, PluginMessage, PluginProposal, MAX_PROPOSALS_PER_RESPONSE,
    PLUGIN_PROTOCOL_VERSION,
};

/// Current state of a plugin's fault-isolation circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

/// Reason a plugin proposal was rejected by core policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalRejectionReason {
    CapabilityDenied,
    RateLimited,
    ValidationFailed,
    TooManyProposals,
}

/// Audit record for a rejected plugin proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalRejection {
    pub plugin_id: String,
    pub event_id: u64,
    pub reason: ProposalRejectionReason,
    pub detail: String,
}

/// A validated, capability-authorized, rate-limited proposal ready for core
/// policy evaluation and `audit_chain` recording.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcceptedProposal {
    pub plugin_id: String,
    pub event_id: u64,
    pub proposal: PluginProposal,
}

/// Counters tracking plugin health, backpressure, and security rejections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginMetrics {
    pub events_enqueued: u64,
    pub events_sent: u64,
    pub events_dropped_full: u64,
    pub events_dropped_open: u64,
    pub events_skipped_unsubscribed: u64,
    pub errors: u64,
    pub peer_cred_rejections: u64,
    pub handshake_failures: u64,
    pub proposals_accepted: u64,
    pub proposals_rejected: u64,
    pub circuit_trips: u64,
}

/// Exportable point-in-time health snapshot for one plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHealthSnapshot {
    pub id: String,
    pub version: String,
    pub enabled: bool,
    pub connected: bool,
    pub circuit_state: CircuitState,
    pub queue_len: usize,
    pub queue_cap: usize,
    pub metrics: PluginMetrics,
}

/// Result of flushing one queued event to a plugin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DispatchOutcome {
    pub plugin_id: String,
    pub event_id: u64,
    pub delivered: bool,
    pub accepted_proposals: Vec<AcceptedProposal>,
    pub rejected_proposals: Vec<ProposalRejection>,
    pub error: Option<String>,
}

/// Sliding-window fixed-60s proposal rate limiter per plugin.
struct ProposalRateLimiter {
    window_start: Instant,
    used_in_window: u32,
    limit_per_min: u32,
}

impl ProposalRateLimiter {
    fn new(limit_per_min: u32, now: Instant) -> Self {
        Self {
            window_start: now,
            used_in_window: 0,
            limit_per_min,
        }
    }

    fn try_consume(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(60) {
            self.window_start = now;
            self.used_in_window = 0;
        }
        if self.used_in_window >= self.limit_per_min {
            return false;
        }
        self.used_in_window += 1;
        true
    }
}

/// Runtime state and isolated Unix-socket session for a single plugin.
pub struct PluginHandle {
    manifest: PluginManifest,
    stream: Option<UnixStream>,
    queue: VecDeque<EventEnvelope>,
    circuit_state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    rate_limiter: ProposalRateLimiter,
    negotiated_events: Vec<PluginEventKind>,
    negotiated_capabilities: Vec<PluginCapability>,
    metrics: PluginMetrics,
}

impl PluginHandle {
    /// Construct a new handle after validating its manifest invariants.
    /// Does not connect until [`Self::connect_and_handshake`] is called.
    pub fn new(manifest: PluginManifest) -> Result<Self> {
        manifest.validate()?;
        let queue_cap = manifest.max_queue_len;
        let limit = manifest.max_proposals_per_min;
        let events = manifest.allowed_events.clone();
        let caps = manifest.allowed_capabilities.clone();
        Ok(Self {
            manifest,
            stream: None,
            queue: VecDeque::with_capacity(queue_cap.min(64)),
            circuit_state: CircuitState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            rate_limiter: ProposalRateLimiter::new(limit, Instant::now()),
            negotiated_events: events,
            negotiated_capabilities: caps,
            metrics: PluginMetrics::default(),
        })
    }

    pub fn id(&self) -> &str {
        &self.manifest.id
    }

    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    pub fn circuit_state(&self) -> CircuitState {
        self.circuit_state
    }

    pub fn metrics(&self) -> &PluginMetrics {
        &self.metrics
    }

    pub fn health_snapshot(&self) -> PluginHealthSnapshot {
        PluginHealthSnapshot {
            id: self.manifest.id.clone(),
            version: self.manifest.version.clone(),
            enabled: self.manifest.enabled,
            connected: self.stream.is_some(),
            circuit_state: self.circuit_state,
            queue_len: self.queue.len(),
            queue_cap: self.manifest.max_queue_len,
            metrics: self.metrics.clone(),
        }
    }

    /// Connect to the plugin's Unix domain socket, verify the manifest
    /// signature against `trust_store`, verify `binary_sha256` (if configured),
    /// verify socket ownership/ancestors, verify `SO_PEERCRED`, and complete the
    /// `Hello`/`HelloAck` handshake with strict capability intersection.
    pub fn connect_and_handshake(
        &mut self,
        host_version: &str,
        trust_store: &PluginTrustStore,
        require_signed: bool,
    ) -> Result<()> {
        ensure!(
            self.manifest.enabled,
            "plugin '{}' is disabled",
            self.manifest.id
        );

        self.manifest
            .verify_signature_with_trust(trust_store, require_signed)?;

        if let (Some(bin), Some(expected)) =
            (&self.manifest.binary_path, &self.manifest.binary_sha256)
        {
            verify_binary_sha256(bin, expected, Some(self.manifest.expected_uid))?;
        }

        verify_socket_path(&self.manifest.socket_path, self.manifest.expected_uid)?;
        let mut stream = UnixStream::connect(&self.manifest.socket_path).with_context(|| {
            format!(
                "failed to connect to plugin '{}' socket '{}'",
                self.manifest.id,
                self.manifest.socket_path.display()
            )
        })?;

        let timeout = Duration::from_millis(self.manifest.timeout_ms);
        stream
            .set_read_timeout(Some(timeout))
            .context("failed to set plugin SO_RCVTIMEO")?;
        stream
            .set_write_timeout(Some(timeout))
            .context("failed to set plugin SO_SNDTIMEO")?;

        // Authenticate the kernel-verified peer process credentials.
        let cred = peer_credentials(stream.as_fd()).with_context(|| {
            self.metrics.peer_cred_rejections += 1;
            format!(
                "failed to read SO_PEERCRED for plugin '{}'",
                self.manifest.id
            )
        })?;
        if cred.uid != self.manifest.expected_uid || cred.gid != self.manifest.expected_gid {
            self.metrics.peer_cred_rejections += 1;
            bail!(
                "plugin '{}' SO_PEERCRED mismatch: got uid={} gid={}, expected uid={} gid={}",
                self.manifest.id,
                cred.uid,
                cred.gid,
                self.manifest.expected_uid,
                self.manifest.expected_gid
            );
        }

        // Send Hello advertising manifest-authorized events and capabilities.
        let hello = PluginMessage::Hello(HelloPayload {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            host_version: host_version.to_string(),
            plugin_id: self.manifest.id.clone(),
            subscribed_events: self.manifest.allowed_events.clone(),
            granted_capabilities: self.manifest.allowed_capabilities.clone(),
        });
        if let Err(err) = write_frame(&mut stream, &hello) {
            self.metrics.handshake_failures += 1;
            return Err(err).context("failed to send plugin Hello");
        }

        let ack = match read_frame(&mut stream) {
            Ok(PluginMessage::HelloAck(ack)) => ack,
            Ok(other) => {
                self.metrics.handshake_failures += 1;
                bail!(
                    "plugin '{}' expected HelloAck, got {:?}",
                    self.manifest.id,
                    other
                );
            }
            Err(err) => {
                self.metrics.handshake_failures += 1;
                return Err(err).context("failed to read plugin HelloAck");
            }
        };

        if ack.protocol_version != PLUGIN_PROTOCOL_VERSION {
            self.metrics.handshake_failures += 1;
            bail!(
                "plugin '{}' protocol mismatch: got '{}', expected '{}'",
                self.manifest.id,
                ack.protocol_version,
                PLUGIN_PROTOCOL_VERSION
            );
        }
        if ack.plugin_id != self.manifest.id {
            self.metrics.handshake_failures += 1;
            bail!(
                "plugin id mismatch in HelloAck: got '{}', expected '{}'",
                ack.plugin_id,
                self.manifest.id
            );
        }

        // Intersect requested events/capabilities with manifest allowlists.
        // A plugin can request a subset, never escalate beyond its manifest.
        let events: Vec<PluginEventKind> = if ack.requested_events.is_empty() {
            self.manifest.allowed_events.clone()
        } else {
            ack.requested_events
                .into_iter()
                .filter(|e| self.manifest.allows_event(*e))
                .collect()
        };
        if events.is_empty() {
            self.metrics.handshake_failures += 1;
            bail!(
                "plugin '{}' negotiated zero authorized events",
                self.manifest.id
            );
        }
        let caps: Vec<PluginCapability> = ack
            .requested_capabilities
            .into_iter()
            .filter(|c| self.manifest.allows_capability(*c))
            .collect();

        self.negotiated_events = events;
        self.negotiated_capabilities = caps;
        self.stream = Some(stream);
        self.consecutive_failures = 0;
        self.circuit_state = CircuitState::Closed;
        self.opened_at = None;
        Ok(())
    }

    /// Gracefully disconnect from the plugin socket.
    pub fn disconnect(&mut self) {
        self.stream = None;
    }

    /// Non-blockingly enqueue an event into this plugin's bounded queue.
    /// Returns `true` if queued, `false` if dropped or unsubscribed.
    pub fn try_enqueue(&mut self, event: EventEnvelope, now: Instant) -> bool {
        if !self.manifest.enabled || !self.negotiated_events.contains(&event.kind) {
            self.metrics.events_skipped_unsubscribed += 1;
            return false;
        }
        self.refresh_circuit(now);
        if self.circuit_state == CircuitState::Open {
            self.metrics.events_dropped_open += 1;
            return false;
        }
        if self.queue.len() >= self.manifest.max_queue_len {
            self.metrics.events_dropped_full += 1;
            return false;
        }
        self.queue.push_back(event);
        self.metrics.events_enqueued += 1;
        true
    }

    /// Transition `Open -> HalfOpen` once cooldown has elapsed.
    pub fn refresh_circuit(&mut self, now: Instant) {
        if self.circuit_state == CircuitState::Open {
            if let Some(opened_at) = self.opened_at {
                let cooldown = Duration::from_secs(self.manifest.circuit_breaker_cooldown_secs);
                if now.duration_since(opened_at) >= cooldown {
                    self.circuit_state = CircuitState::HalfOpen;
                }
            }
        }
    }

    fn record_failure(&mut self, now: Instant) {
        self.metrics.errors += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.stream = None;
        if self.circuit_state == CircuitState::HalfOpen
            || self.consecutive_failures >= self.manifest.circuit_breaker_threshold
        {
            self.circuit_state = CircuitState::Open;
            self.opened_at = Some(now);
            self.metrics.circuit_trips += 1;
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.circuit_state = CircuitState::Closed;
        self.opened_at = None;
    }

    /// Pop and deliver one queued event, validating every returned proposal.
    pub fn flush_one(&mut self, now: Instant) -> Option<DispatchOutcome> {
        self.refresh_circuit(now);
        if self.circuit_state == CircuitState::Open {
            return None;
        }
        let event = self.queue.pop_front()?;
        let event_id = event.event_id;
        let plugin_id = self.manifest.id.clone();

        let Some(stream) = self.stream.as_mut() else {
            self.record_failure(now);
            return Some(DispatchOutcome {
                plugin_id,
                event_id,
                delivered: false,
                error: Some("plugin socket is not connected".to_string()),
                ..Default::default()
            });
        };

        let msg = PluginMessage::Event(event);
        if let Err(err) = write_frame(stream, &msg) {
            self.record_failure(now);
            return Some(DispatchOutcome {
                plugin_id,
                event_id,
                delivered: false,
                error: Some(format!("write failed: {err:#}")),
                ..Default::default()
            });
        }
        self.metrics.events_sent += 1;

        let resp = match read_frame(stream) {
            Ok(PluginMessage::Response(r)) => r,
            Ok(other) => {
                self.record_failure(now);
                return Some(DispatchOutcome {
                    plugin_id,
                    event_id,
                    delivered: false,
                    error: Some(format!("unexpected plugin message: {other:?}")),
                    ..Default::default()
                });
            }
            Err(err) => {
                self.record_failure(now);
                return Some(DispatchOutcome {
                    plugin_id,
                    event_id,
                    delivered: false,
                    error: Some(format!("read failed: {err:#}")),
                    ..Default::default()
                });
            }
        };

        if resp.event_id != event_id {
            self.record_failure(now);
            return Some(DispatchOutcome {
                plugin_id,
                event_id,
                delivered: false,
                error: Some(format!(
                    "mismatched response event_id: got {}, expected {event_id}",
                    resp.event_id
                )),
                ..Default::default()
            });
        }

        if !resp.ok {
            self.record_failure(now);
            return Some(DispatchOutcome {
                plugin_id,
                event_id,
                delivered: false,
                error: resp
                    .error
                    .or_else(|| Some("plugin returned ok=false".to_string())),
                ..Default::default()
            });
        }

        self.record_success();

        let mut accepted = Vec::new();
        let mut rejected = Vec::new();

        for (idx, proposal) in resp.proposals.into_iter().enumerate() {
            if idx >= MAX_PROPOSALS_PER_RESPONSE {
                self.metrics.proposals_rejected += 1;
                rejected.push(ProposalRejection {
                    plugin_id: plugin_id.clone(),
                    event_id,
                    reason: ProposalRejectionReason::TooManyProposals,
                    detail: format!(
                        "exceeded MAX_PROPOSALS_PER_RESPONSE ({MAX_PROPOSALS_PER_RESPONSE})"
                    ),
                });
                continue;
            }
            let required = proposal.required_capability();
            if !self.negotiated_capabilities.contains(&required) {
                self.metrics.proposals_rejected += 1;
                rejected.push(ProposalRejection {
                    plugin_id: plugin_id.clone(),
                    event_id,
                    reason: ProposalRejectionReason::CapabilityDenied,
                    detail: format!("plugin lacks capability {required:?}"),
                });
                continue;
            }
            if let Err(err) = validate_proposal(&proposal, event_id) {
                self.metrics.proposals_rejected += 1;
                rejected.push(ProposalRejection {
                    plugin_id: plugin_id.clone(),
                    event_id,
                    reason: ProposalRejectionReason::ValidationFailed,
                    detail: format!("{err:#}"),
                });
                continue;
            }
            if !self.rate_limiter.try_consume(now) {
                self.metrics.proposals_rejected += 1;
                rejected.push(ProposalRejection {
                    plugin_id: plugin_id.clone(),
                    event_id,
                    reason: ProposalRejectionReason::RateLimited,
                    detail: format!(
                        "exceeded max_proposals_per_min ({})",
                        self.manifest.max_proposals_per_min
                    ),
                });
                continue;
            }
            self.metrics.proposals_accepted += 1;
            accepted.push(AcceptedProposal {
                plugin_id: plugin_id.clone(),
                event_id,
                proposal,
            });
        }

        Some(DispatchOutcome {
            plugin_id,
            event_id,
            delivered: true,
            accepted_proposals: accepted,
            rejected_proposals: rejected,
            error: None,
        })
    }

    /// Send a `Ping` frame and verify the matching `Pong`.
    pub fn ping(&mut self, seq: u64, now: Instant) -> Result<()> {
        let Some(stream) = self.stream.as_mut() else {
            bail!("plugin '{}' is not connected", self.manifest.id);
        };
        if let Err(err) = write_frame(stream, &PluginMessage::Ping { seq }) {
            self.record_failure(now);
            return Err(err);
        }
        match read_frame(stream) {
            Ok(PluginMessage::Pong { seq: got }) if got == seq => {
                self.record_success();
                Ok(())
            }
            Ok(other) => {
                self.record_failure(now);
                bail!("unexpected reply to Ping({seq}): {other:?}");
            }
            Err(err) => {
                self.record_failure(now);
                Err(err)
            }
        }
    }
}

/// Manages the lifecycle and non-blocking fan-out of all registered plugins.
pub struct PluginHost {
    host_version: String,
    trust_store: PluginTrustStore,
    require_signed: bool,
    plugins: BTreeMap<String, PluginHandle>,
}

impl PluginHost {
    /// Construct a fail-closed `PluginHost` requiring signed manifests against
    /// an out-of-band [`PluginTrustStore`] (WRD-P-01).
    pub fn new(host_version: impl Into<String>) -> Self {
        Self {
            host_version: host_version.into(),
            trust_store: PluginTrustStore::new(),
            require_signed: true,
            plugins: BTreeMap::new(),
        }
    }

    /// Construct a `PluginHost` with an explicit out-of-band trust store and
    /// signature enforcement policy.
    pub fn with_trust_policy(
        host_version: impl Into<String>,
        trust_store: PluginTrustStore,
        require_signed: bool,
    ) -> Self {
        Self {
            host_version: host_version.into(),
            trust_store,
            require_signed,
            plugins: BTreeMap::new(),
        }
    }

    /// Register a plugin handle; rejects duplicate plugin IDs.
    pub fn register(&mut self, manifest: PluginManifest) -> Result<()> {
        let id = manifest.id.clone();
        ensure!(
            !self.plugins.contains_key(&id),
            "duplicate plugin id '{id}'"
        );
        let handle = PluginHandle::new(manifest)?;
        self.plugins.insert(id, handle);
        Ok(())
    }

    /// Connect all enabled plugins, returning per-plugin errors without
    /// aborting healthy siblings.
    pub fn connect_all(&mut self) -> Vec<(String, anyhow::Error)> {
        let mut errors = Vec::new();
        let host_version = self.host_version.clone();
        for (id, handle) in &mut self.plugins {
            if !handle.manifest.enabled {
                continue;
            }
            if let Err(err) =
                handle.connect_and_handshake(&host_version, &self.trust_store, self.require_signed)
            {
                errors.push((id.clone(), err));
            }
        }
        errors
    }

    /// Non-blockingly fan out one event to every subscribed plugin.
    pub fn enqueue_event(&mut self, event: &EventEnvelope, now: Instant) -> usize {
        let mut accepted = 0usize;
        for handle in self.plugins.values_mut() {
            if handle.try_enqueue(event.clone(), now) {
                accepted += 1;
            }
        }
        accepted
    }

    /// Drain up to `max_per_plugin` queued events from each registered plugin.
    pub fn flush_all(&mut self, max_per_plugin: usize, now: Instant) -> Vec<DispatchOutcome> {
        let mut outcomes = Vec::new();
        for handle in self.plugins.values_mut() {
            for _ in 0..max_per_plugin {
                match handle.flush_one(now) {
                    Some(outcome) => outcomes.push(outcome),
                    None => break,
                }
            }
        }
        outcomes
    }

    pub fn health_snapshots(&self) -> Vec<PluginHealthSnapshot> {
        self.plugins
            .values()
            .map(PluginHandle::health_snapshot)
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<&PluginHandle> {
        self.plugins.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut PluginHandle> {
        self.plugins.get_mut(id)
    }

    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
}

# WARDEN Cross-Domain Attack-Chain Intelligence

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03`, Phase 8

## 1. Existing correlation surface

`src/network_intel.rs` already had bounded actors, connect/accept/listen histories, prep markers, cooldowns, TTL expiry, eviction counters and a `PreparationToEgress` finding. This campaign extended the inputs to that surface; it did not create a second correlation subsystem.

## 2. Identity rule

Every cross-event join requires `(pid, kernel starttime)`. A bare PID is a reusable number, not an identity. Missing start time increments `unresolved_identity_events`; it is never joined to a known actor, never defaulted to zero and never refined by exe, comm, uid or cgroup similarity.

## 3. New chain links

The detector now passes persistence lifecycle advances into the existing prep queue:

- `persistence_activation` for activation configuration or activation-daemon execution.
- `persistence_execution` for observed artifact execution inside the lifecycle window.

Sensitive ACCESS write intent is passed as `sensitive_file_write_intent`. Shell execution and persistence-shaped paths retain their existing markers. When a later outbound dial is attributed to the same measured identity within the bounded correlation window, the existing signal emits a `CORRELATED` finding.

## 4. Claim boundaries

The finding states that the same measured identity performed the preparation-shaped event and the dial within the window. It explicitly does not claim file contents were read, network payload was inspected, data was exfiltrated, or enforcement was requested. `wants_kill` remains false.

## 5. State bounds and privacy

Actor count, history lengths, prep count, cooldown count and pending-finding count are hard-capped. Expiry, eviction, pending drops, undecodable endpoints and unresolved identity events are counted and shipped with findings. No raw file content, argv, payload, packet bytes or secret value is stored.

## 6. Tests and evidence

- `network_intel` write-intent and persistence-execution marker tests passed.
- A detector-level test proved a measured persistence lifecycle marker reaches the network correlation before the dial and yields `persistence_execution` with the same start time.
- Logs: `tests/network_intel_tests.log`, `tests/detect_tests.log`.
- Full all-target tests and clippy passed.

## 7. Limitations

Temporal correlation is not causation or exfiltration proof. Missing start time, ring loss, expired state and capacity eviction reduce confidence and are reported. No live attack chain was exercised; kernel/live qualification is `NOT_TESTED`.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

# Cross-domain attack-chain intelligence evidence

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## Existing subsystem reused

`NetworkIntelTracker` already had bounded, identity-scoped `preps` and a `PreparationToEgress` signal. This campaign extended the markers it accepts rather than creating a second correlation engine.

## New markers

- `SensitiveFileWriteIntent`: ACCESS observed on a configured sensitive inode with the kernel's write-intent bit. The claim is an observed intent, not a confirmed modification.
- `PersistenceActivation`: a lifecycle chain reached activation configuration or an activation daemon exec.
- `PersistenceExecution`: an artifact was observed being executed inside its window.

`judge_and_drain()` now feeds newly queued persistence lifecycle stages into the same prep queue before draining network findings. A chain with no measured `(pid, starttime)` anchor is still fed in with `None`, so the tracker counts it as unresolved identity rather than silently losing it.

## Claim discipline

The resulting finding says: same measured identity and time window; no proof the observed file was transmitted. Explicit non-claims include file contents read, network payload inspected, data exfiltration confirmed and enforcement requested. `wants_kill` remains false.

## Bounds

The existing tracker caps actors, connects, accepts, listens, preps, cooldowns and pending findings; TTL expiry, cap eviction, pending drops and unresolved identity events are counted and shipped with findings. No raw file content, argv, payload or packet data is retained.

## Tests

- `network_intel::tests::sensitive_file_write_intent_then_dial_names_intent_not_confirmed_modification`
- `network_intel::tests::persistence_execution_then_dial_is_a_lifecycle_cross_domain_marker`
- `detect::tests::persistence_lifecycle_reaches_network_intel_with_a_measured_identity`
- `detect::tests::sensitive_file_write_intent_is_not_promoted_to_confirmed_modification`
- Focused logs: `tests/network_intel_tests.log`, `tests/detect_tests.log`, `tests/persistence_tests.log`.

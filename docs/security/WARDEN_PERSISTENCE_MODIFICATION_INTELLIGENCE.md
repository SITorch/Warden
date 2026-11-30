# WARDEN Persistence and Sensitive-File Modification Intelligence

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03`, Phase 7

## 1. Existing tracker extended, not duplicated

`src/persistence.rs` remains the single bounded lifecycle tracker. Its only inputs are decoded events and the identity `Detector::enrich()` already supplies. No new file walk, config parser, polling loop or BPF program was added.

## 2. Lifecycle stages

The tracker reports `created`, `modified`, `registered`, `activation_configured`, `activation_observed`, `execution_observed` and `disabled`. Each stage is emitted at most once per artifact. Evidence rows, actors and pending findings are hard-capped; eviction and drops are counted.

Identity is `(pid, starttime)` when both rows carry the same measured kernel start time. Missing start time lowers attribution to `unresolved`; it is never turned into wildcard identity or `starttime: 0`.

## 3. Modification evidence

FILE events carry only a leaf name. A leaf shared by multiple tracked artifacts is ambiguous and produces no stage advance. A unique leaf can advance a registered artifact to `modified` or `disabled`, with `leaf_only` detail and medium confidence. The finding does not claim full-path identity from the leaf alone.

Sensitive ACCESS events now carry explicit modification labels:

- `modification_intent_observed`: true only when the kernel stamped the write-intent bit.
- `confirmed_modification`: always false.
- `modification_claim`: `OBSERVED_INTENT_NOT_CONFIRMED_WRITE` or `NO_WRITE_INTENT_OBSERVED`.

No file content, private key, password, shell history, authentication data, script body or arbitrary config body is read to produce these findings.

## 4. Cross-domain hand-off

Newly advanced lifecycle stages are handed to the existing network-intelligence prep queue as `persistence_activation` or `persistence_execution` markers. This allows a later dial from the same measured identity to be reported as a temporal correlation. Unresolved chains are counted as identity gaps, not silently joined.

## 5. Tests

- `persistence::tests`: 31 passed, 0 failed.
- `detect::tests`: 190 passed, 0 failed, including write-intent and lifecycle hand-off tests.
- `network_intel::tests`: 18 passed, 0 failed.
- Logs: `tests/persistence_tests.log`, `tests/detect_tests.log`, `tests/network_intel_tests.log`.

## 6. Limitations

Content-level modification of an existing file, rename-into installs, symlink enablement and in-memory-only persistence remain unsupported by the current sensor shape. Clean tracker state is not a clean host; TTL expiry, ambiguous leaves and missing anchors are reported as gaps.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

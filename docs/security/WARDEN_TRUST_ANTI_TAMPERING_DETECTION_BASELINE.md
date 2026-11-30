# WARDEN Trust, Anti-Tampering and Detection Expansion — Authoritative Baseline

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## 1. Purpose

This document fixes the authority boundary for the campaign. It records what source was verified, what was deliberately not treated as authority, what was measured, and what remained unknown before any implementation work began. It is the reference against which every later phase report and the final report must be read.

## 2. Authoritative source

- Archive: `Warden/warden.zip`, identified as `warden(20261129-172154).zip`.
- Expected SHA-256: `01ffa05017b3739c0ad654ef036f3fe8e26cd754cf0232108a7ea41e6799c424`.
- Measured SHA-256: the same value; result `MATCH`.
- Reconciliation: all `717` archive entries were byte-identical to the `Warden/` subtree at the time of baseline capture.
- Baseline Git HEAD at capture: `f8c5eda64546866996cb4a75fd62898d842979f4`, branch `feature/warden-deep-network-intelligence-01`.
- Baseline evidence: `evidence/warden_trust_anti_tampering_detection_expansion_01/baseline/`.

## 3. Non-authoritative sources

The following were treated as historical or contextual only:

- GitHub `main`, PR #22 (`ed302a0ba68ceb92eed15182f036e93a1bd715ff`) and open PR #23.
- Older ZIP snapshots, prior campaign reports, worktrees and external copies.
- Operational notes that could not be tied to current source.

No non-authoritative source was copied over the verified baseline. No merge, push, publish or commit was performed.

## 4. Baseline inventory

Measured from the verified source:

- `29` Rust modules, `54,535` Rust source lines.
- `13` integration test sources, `4,330` integration test lines.
- `38` BPF programs, `17` event-kind slots, `13` BPF maps in the embedded object.

The baseline all-target test run on a fresh target completed successfully. A stale-target run failed only `the_embedded_object_is_byte_for_byte_the_object_on_disk`; that failure was cache-related and is retained as evidence rather than deleted.

## 5. Workstream order

1. `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03`
2. `WARDEN-ADVANCED-ANTI-TAMPERING-AND-SELF-PROTECTION-02`
3. `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03`

Each workstream was executed against the same source tree; no workstream replaced or reverted another.

## 6. Guardrails

- Detection-first and report-only. No kill, containment, quarantine of a process, deletion, repair, config rollback, BPF reattachment, policy change, egress expansion, active scan, packet inspection or service restart.
- No privileged BPF attachment, kernel/live enforcement test, root experiment, firewall change or live Sentinel call.
- Deterministic unit tests, synthetic events, temp directories, fault injection and structural BPF/ABI checks only.
- No duplicate telemetry, event, persistence, network, identity, config, finding, delivery, health or file-monitor subsystem.
- No new dependency except the justified runtime move of `aya-obj` for embedded object map metadata. `Cargo.lock` was unchanged.
- Owner work outside `Warden/` was left untouched.

## 7. Evidence vocabulary

`OBSERVED`, `CORRELATED`, `INFERRED`, `ATTEMPTED`, `SUCCESS_CONFIRMED`, `UNKNOWN`, `UNSUPPORTED`, `NOT_TESTED` have their literal campaign meanings. For MITRE mappings the measurable subset is `DIRECTLY_OBSERVED`, `CORRELATED`, `PARTIALLY_OBSERVED`, `UNSUPPORTED`, `UNKNOWN`, `NOT_TESTED`.

An unknown is never clean. A missing identity anchor is `unresolved`, not `starttime: 0`. A write intent is not a confirmed modification. A temporal correlation is not data transfer. A cap-less health view is not detection coverage.

## 8. Baseline verdict

Phase 0: `COMPLETE`.

Kernel/live qualification: `NOT_TESTED`. Production readiness: `NOT GRANTED`. Automatic enforcement: `NOT AUTHORIZED`.

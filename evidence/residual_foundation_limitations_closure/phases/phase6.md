# Phase 6 — Cross-subsystem identity/evidence consistency (RIC-009, RIC-010)

Sources: `src/persistence.rs`, `src/detect.rs`, `src/bridge.rs`.

- `measured_actor_anchor()` is the single authority for the anchor a lifecycle
  chain may attribute to a finding: `Some(anchor)` only when EVERY retained
  actor and EVERY retained evidence record names the same pid and the same
  measured start time. A missing anchor, a recycled pid, or disagreement stays
  unresolved. No unknown is converted to zero and no first row is promoted.
- `Detector::persistence_finding()` no longer hard-codes
  `ProcessInfo.starttime = None`. A measured chain now carries its anchor into
  the finding's top-level process block, so the finding is at least as strong as
  its own evidence; unresolved chains still carry `None`.
- `bridge::identity_consistency()` is a pure, read-only cross-check between the
  finding's process block and any embedded persistence evidence. It returns
  `measured`, `unresolved` or `not_applicable` and is included BOTH in
  `Finding.detail.identity_consistency` and in the wire envelope. "Not
  applicable" is distinct from "measured"; the checker never mutates a finding
  or repairs an identity.
- Nothing here grants authority: persistence findings keep `wants_kill = false`,
  and the consistency verdict is visibility only.

Tests: `tests/phase6_persistence.txt` (19), `tests/phase6_detect.txt` (181),
`tests/phase6_bridge.txt` (35); all passed, 0 failed. Covers single measured
anchor, missing anchor, recycled pid, finding weaker than its own evidence,
disagreeing ids/anchors, no-evidence findings and the wire field.

## Verdict

`COMPLETE` — cross-subsystem identity is checked by one authority, explicitly
unresolved when unknown, and visible on the wire without repair or enforcement.

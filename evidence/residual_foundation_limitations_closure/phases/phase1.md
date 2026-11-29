# Phase 1 — Process identity and evidence provenance (RIC-001, RIC-002)

Source: `src/persistence.rs`.

- Added `same_measured_actor(a, b)` as the single authority for actor identity:
  only `(Some(x), Some(y))` with `x == y` merges. `None → Some`, `Some → None`
  and `None → None` stay unresolved and separate.
- `EvidenceRecord` now carries `actor_starttime: Option<u64>` with
  `#[serde(default)]`; old serialized records deserialize to `None`, never `0`.
  `source` is owned `String` so the record round-trips and can be deserialized.
- Every observation writes its own per-record anchor; no cross-event refinement
  of an unknown anchor is permitted.
- Added `attribution_confidence` (`measured` / `unresolved`) to emitted
  lifecycle findings, separate from the path-shape `confidence` word.
- Bounds preserved: `MAX_EVIDENCE`, `MAX_ARTIFACTS`, `MAX_PENDING`, TTL pruning,
  loss counters.

Tests (17 passed, 0 failed): `tests/phase_persistence_focused.txt`.
Covers PID reuse, unknown→measured→unknown separation, distinct measured
anchors, repeated same identity, artifact expiry, attribution confidence and
legacy JSON defaulting to `null`.

## Verdict

`COMPLETE` — strict identity, per-record provenance, backward-compatible wire
format, no invented zero anchors.

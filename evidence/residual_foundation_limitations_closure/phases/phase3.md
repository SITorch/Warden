# Phase 3 — Multi-dimensional visibility model (RIC-006)

Source: `src/telemetry.rs`, wire block in `src/bridge.rs`.

- Kept the legacy aggregate `TelemetryState` for SENTINEL wire compatibility and
  added four independent dimensions: `OperationalHealth`,
  `CoverageCompleteness`, `MeasurementConfidence`, `MaintenanceState`, carried
  together by `VisibilityDimensions`.
- `visibility_dimensions()` computes all dimensions from the same claim set;
  `state_from_claims()` is the conserved aggregate with one deliberate change:
  a MEASURED degradation now outranks a declared blind spot. Declared gaps still
  outrank `UNKNOWN` so a cap-less view stays `PARTIALLY_BLIND`; `UNKNOWN` still
  never becomes `HEALTHY`.
- `CoverageClaim` gained `required`, `disabled`, `blind` and `recovering` flags
  with named constructors, so a required unmeasured sensor can reduce coverage
  to `BLIND` without being averaged into a clean operational state.
- `MaintenanceWindow::state_at()` is TTL-aware: an expired window reports
  `EXPIRED`, not active for the life of the process; `None` expiry means no
  authorization.
- `TelemetryReport` carries `dimensions` in all three constructors;
  `with_claim_overrides()` preserves the maintenance dimension.
- `SensorHealth` (the block on EVERY finding) now carries the dimensions next
  to the legacy word, with `UNVERIFIED` confidence before first measurement.
  No new secret-bearing field was added.

Tests (21 passed, 0 failed): `tests/phase_telemetry_focused.txt`.
Covers dimension independence, required-unmeasured → BLIND, maintenance expiry,
masking removal (the assertion that previously required degraded and baseline
states to be EQUAL was inverted), and secret-free wire output.

## Design decision

Legacy compatibility is preserved by keeping `state` unchanged in shape and
adding (not replacing) `dimensions`. Operational health and coverage are never
merged: two simultaneous limitations are both visible.

## Verdict

`COMPLETE` — separate operational, coverage, confidence and maintenance
dimensions; no masking; no `UNKNOWN`→`HEALTHY` promotion.

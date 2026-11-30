# Phase 3 independent sensor-health source references

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`

## Four independent dimensions

`src/telemetry.rs` defines `VisibilityDimensions` with exactly four independent fields:

1. `operational_health`
2. `coverage_completeness`
3. `measurement_confidence`
4. `maintenance_state`

`visibility_dimensions()` reduces required/unknown claims to `BLIND` coverage and `UNKNOWN` health/confidence. An empty or unknown claim set is never `HEALTHY`.

## Four read-only BPF inventory dimensions

`src/loader.rs::ReconciliationReport::claims()` emits:

- `bpf_program_inventory`
- `bpf_link_inventory`
- `bpf_link_identity`
- `bpf_map_inventory`

`INCOMPLETE`, `UNAVAILABLE` and `UNKNOWN` become `required_unknown`; they never reduce to `MATCHED`. Map ownership is explicitly `LIMITED` because the kernel map API does not expose a reliable owner field.

## Runtime wiring

Every `PROTECT_REFRESH` tick, `src/main.rs` reads reconciliation, logs non-`Matched` summaries, builds `TelemetryReport::live()` from inventory and sensor claims, logs all four dimensions and stamps them on subsequent findings through `set_sensor_health()`.

## Cap-less health view

`src/health.rs --health --json` emits `warden.health.v1` with `claims`, `telemetry` and status totals. Its `cannot see/` lines remain in both text and JSON. It reads `/proc`, not BPF maps, and explicitly does not measure detection.

## Evidence captured

- `telemetry/health_text.txt`
- `telemetry/health_json.json`
- `tests/loader_tests.log`
- `tests/all_targets_test.log`
- `bpf/structural_checks.log`

The captured host snapshot is a local, non-privileged observation only. It is not kernel/live qualification.

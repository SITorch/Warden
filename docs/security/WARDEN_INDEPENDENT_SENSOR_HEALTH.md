# WARDEN Independent Sensor Health

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-TRUST-BOUNDARIES-AND-RECONCILIATION-CLOSURE-03`, Phase 3

## 1. Question answered

Sensor health answers four separate questions. It never answers "is the host clean" and it never measures detection efficacy.

1. Is the agent operationally healthy?
2. Is coverage complete?
3. How confident is the measurement?
4. Is the system in a declared maintenance window?

## 2. Four independent dimensions

`src/telemetry.rs::VisibilityDimensions` keeps these as separate fields: `operational_health`, `coverage_completeness`, `measurement_confidence`, `maintenance_state`. A required unknown claim reduces coverage to `BLIND`; an unreadable or truncated inventory reduces operational health and confidence to `UNKNOWN`. An empty or unknown claim set is never `HEALTHY`.

## 3. Four BPF inventory claims

`src/loader.rs` emits `bpf_program_inventory`, `bpf_link_inventory`, `bpf_link_identity` and `bpf_map_inventory`. `INCOMPLETE`, `UNAVAILABLE` and `UNKNOWN` become `required_unknown`; they do not reduce to `MATCHED`. Map ownership remains `LIMITED`.

## 4. Cap-less health view

`health.rs` renders text lines in the form `warden: health: <claim>: <STATUS> — <detail>`, then builds `warden.health.v1` JSON from the same redacted lines. The schema contains `claims`, `telemetry` and `totals`. Explicit `cannot see/` lines survive into both views.

It reads `/proc`, the config path named by the agent's own argv, task state, exe link and fd/2. It makes no `bpf()` call, opens no map, attaches nothing, takes no capability, sends no signal, writes no file and spawns no subprocess. It does not measure detection.

## 5. Runtime wiring

Each reconciliation tick logs the four dimensions and stamps `TelemetryReport` onto subsequent findings through the shared bridge envelope. Ring-loss degradation emits `endpoint:self_degraded` with `wants_kill = false`. Unreadable counter paths log `UNKNOWN, not zero`.

## 6. Evidence

- `telemetry/health_text.txt`, `telemetry/health_json.json`
- `telemetry/phase3_source_refs.md`
- `tests/loader_tests.log`, `tests/all_targets_test.log`
- `bpf/structural_checks.log`

## 7. Limitations

The captured health snapshot is local and `/proc`-only. Kernel/live qualification is `NOT_TESTED`; detection coverage is not inferred from health; ring and map counters were not read in the cap-less health command.

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.

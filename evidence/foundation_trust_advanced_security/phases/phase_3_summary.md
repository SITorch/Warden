# Phase 3 — Telemetry measurement and loss accounting

## Verdict
LIMITED

## Implemented behavior
- `PipelineCounters::measured` fills only counters that actually exist; unmeasured stages remain `None`/`UNKNOWN` and are never summed as zero.
- A counter with a positive loss value is a degraded measurement, not a clean bill of health.
- `TelemetryReport::live` accepts additional real coverage claims; loader attachment facts and a `live_hook_reattach_check` UNKNOWN claim now join the same state reduction.
- Main loop reports window deltas for decode rejection, spool failure, quarantine, delivery loss, and ring drops; lifetime totals remain separate.

## Evidence
- `phase3/telemetry_tests.log` — `15 passed`, `0 failed`.
- `phase3/consolidated_targeted_tests.log` — `29 passed`, `0 failed`.
- `tests/full_suite_final.log` — full suite green.

## Limitation
Several pipeline stages (queue full, replay failure, and content-level visibility) remain unmeasured on the current path. They are declared UNKNOWN/UNSUPPORTED, not converted to HEALTHY. No live Sentinel receiver was exercised.

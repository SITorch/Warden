# Phase 4 — Anti-tamper visibility ledger

## Verdict
COMPLETE

## Implemented behavior
- `Detector::VisibilityLedger` counts tamper-shaped kernel events at the single `judge` dispatch point, before any exemption or verdict can suppress them.
- It separately counts findings emitted from those events, so "observed but judged benign" is no longer rendered as "nothing happened".
- The periodic telemetry line logs both counts and adds a verified `tamper_shaped_observation` claim.

## Evidence
- `phase4/visibility_tests.log` — `1 passed`, `0 failed`, pinning four benign READ-shaped ptrace observations with zero findings, followed by one ATTACH with one finding.
- `tests/full_suite_final.log` — full suite green.

## Boundary
The ledger is an observation counter, not a second detector or a new rule set. It does not claim live tamper exercise or production-grade anti-tamper assurance.

# Phase 6 — Cross-domain correlation and PID reuse

## Verdict
LIMITED

## Implemented behavior
- Persistence `ActorRecord` and `Observation` now carry `starttime: Option<u64>`.
- Actor identity is `(pid, starttime)` where the kernel supplied a start time; two measured but different start times are never merged.
- A recycled PID therefore creates a new actor record instead of inheriting the previous actor's lifecycle evidence.
- Missing start time remains `None` and is reported as missing identity, not zero.

## Evidence
- `phase6/pid_reuse_tests.log` — `10 passed`, `0 failed`.
- `tests/full_suite_final.log` — full suite green.

## Limitation
Where `/proc` could not supply a start time, identity remains unresolved by design. No live PID-reuse exercise was performed, and no claim is made about kernel task identity beyond the measured field.

# Phase 5 — Detection consolidation

## Verdict
COMPLETE

## Implemented behavior
- `Detector::judge_and_drain` is the one seam through which an event's findings leave the detector.
- Fixed order: primary judge, persistence lifecycle drain, network-intelligence drain.
- The event loop uses this seam instead of three separate call sites, eliminating early-continue and double-response paths without adding a detector or correlation engine.

## Evidence
- `phase5/consolidated_drain_tests.log` — `1 passed`, `0 failed`.
- `tests/full_suite_final.log` — full suite green.

## Boundary
This consolidates delivery of findings. It does not merge rule sets, change severity policy, or arm new enforcement.

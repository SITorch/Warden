# Phase 4 — Real pipeline telemetry accounting (RIC-007)

Sources: `src/detect.rs`, `src/deliver.rs`, `src/telemetry.rs`, `src/main.rs`.

- Detector: `enrichment_counts() -> (fetches, cache_hits, incomplete_fetches)`.
  A fetch is incomplete when either the kernel start-time anchor or the
  executable path is missing. Counted in BOTH the `/proc` read path and the
  metadata-only path; a cache hit reuses an already-counted result and never
  mints a new failure.
- Delivery: `queue_full` counts bounded-channel overflow that bypasses memory
  for the durable spool (NOT a loss); `replay_failed` counts durable records
  whose replay attempt failed (they stay on disk or are dead-lettered).
  Both are exposed in `DeliveryStats`, `summary()` and `self_finding()` so the
  platform sees pressure separately from loss. Severity: replay failure HIGH,
  queue pressure MEDIUM, loss CRITICAL. No finding ever requests a kill.
- `PipelineCounters::measured()` now accepts all six stages. A stage with no
  counter stays `None`/UNKNOWN; no missing stage is summed as zero.
- `main.rs` reports deltas since the last tick for decode, enrichment, queue,
  spool, dead-letter and replay counters. Only the delivery counters are
  wrapped in `Option`, because only the deliverer can be absent.
- The periodic log now prints all four visibility dimensions.

Tests: `tests/phase4_telemetry.txt` (21), `tests/phase4_detect.txt` (179),
`tests/phase4_deliver.txt` (28), `tests/phase4_bridge.txt` (31); all passed,
0 failed. One existing assertion that expected `PARTIALLY_BLIND` to mask a
measured ring loss was corrected to `DEGRADED` plus an explicit
`PARTIALLY_UNSUPPORTED` coverage dimension.

## Verdict

`COMPLETE` — every available stage has a measured counter; unavailable stages
remain `None`; deltas, not lifetime totals, drive the current-window state.

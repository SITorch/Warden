# Phase 2 — Hook attachment state and rollback

## Verdict
LIMITED

## Implemented behavior
- `loader.rs` now records per-hook `LsmHookState` and `NetworkHookCoverage` rather than a single attached boolean.
- BPF-LSM links are confirmed individually; if the set is incomplete, confirmed links are rolled back rather than leaving a partially enforced policy.
- `__inet_stream_connect` and `inet_accept` entry/result probes are attempted as optional enrichment through `attach_one_kprobe`.
- A missing optional probe records `Failed` for that half, logs a named degradation, and leaves core process/credential sensors running.
- `main.rs` publishes per-hook state as DEBUG lines and as real telemetry claims.

## Evidence
- `phase2/loader_tests.log` — `9 passed`, `0 failed`.
- `tests/accept_flow_abi.rs` and `tests/connect_outcome_abi.rs` now pin both halves of each optional pair and the degrading attach seam.
- `tests/full_suite_final.log` — all ABI tests green.

## Limitation
No live kernel was qualified. Attachment behavior is verified by source structure and unit tests, not by a privileged load on the deployment kernel. Live hook re-attachment remains an explicit `UNKNOWN` claim.

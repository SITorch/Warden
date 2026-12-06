# M15.2 — Focused source validation (before live validation)

Date: 2026-11-23. All commands ran on the host workstation with no privileges.
This file records focused checks only; the full M15.13 gate is deliberately
deferred until after all live and documentation work.

## Changed surface

- `bpf/warden.bpf.c`, `bpf/warden.h`: UDP receive cap `min(ret, len)`, six
  per-hook invocation slots incremented before the emit gate and map-full
  check, IPv6-socket-path wording.
- `src/btf_compat.rs` (new), `src/main.rs`, `src/loader.rs`, `src/net_vol.rs`,
  `src/doctor.rs`, `src/health.rs`: raw BTF prototype preflight, explicit
  `abi_rejected` reasons, `VolumeInvocations` read from stats slots 2..8,
  operator-facing reporting.
- `src/bridge.rs`, `src/c2.rs`, `src/detect.rs`: bracketed clock sampling with
  time-namespace detection and explicit conversion statuses; C2 jitter/median/
  MAD share one named population; both full-window and run statistics shipped.
- `Backend/sentinel/api.py`, `Backend/sentinel/tests/test_host_ingest.py`:
  explicit conversion-status validation and sealed storage.

## Commands and results

| Command | Result |
|---|---|
| `make bpf` | object rebuilt; 1_243_776 bytes; SHA-256 `5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a`; FNV-1a `0x12b9ea8166db40df` |
| `cargo check --offline --all-targets` | clean, no warnings |
| `cargo test --offline --test net_volume_abi` | 8 passed |
| `cargo test --offline --bin warden btf_compat::` | 3 passed |
| `cargo test --offline --bin warden bridge::` | 31 passed |
| `cargo test --offline --bin warden c2::` | 17 passed |
| `cargo test --offline --bin warden net_vol::` | 19 passed |
| `cargo test --offline --bin warden doctor::` | 21 passed |
| `cargo test --offline --bin warden health::` | 34 passed |
| `cargo test --offline --bin warden detect::` | 163 passed |
| `.venv/bin/python -m pytest Backend/sentinel/tests/test_host_ingest.py -q -k 'clock_conversion or kernel_stamped or kernel_clock_label or contradictory_or_wrong_typed_clock_lineage'` | 6 passed |

## Defects found and fixed during focused validation

1. Synthetic BTF fixture declared a 2-parameter FUNC_PROTO while writing three
   parameter records, desynchronising the parser; the fixture now writes exactly
   `vlen` records.
2. The C2 long-gap regression placed the first dial *after* the gap, producing a
   sequence of uniform 60-second intervals; the fixture now places a dial at the
   epoch so the measured interval really is 1800 seconds.
3. A stale net-volume coverage assertion still demanded the old "IPv6 datagram
   volume" wording; it now pins the honest IPv6-socket-path claim.
4. The health test fixture carried the previous object's size and FNV digest;
   both were refreshed from `warden --version` after `make bpf` (the test is an
   intentional canary, not an assertion to relax).

## State boundaries

These are source and unit/integration results. No verifier acceptance, attach,
byte-delta observation, or SENTINEL persistence is claimed by this file. The
shipped BPF object has been rebuilt but not yet loaded on any kernel.

## Addendum (same day, after this snapshot)

The `btf_compat::` row above records the pre-live snapshot: three tests. The
real-BTF regression was added afterwards and the count is now **four passed**;
its results on the target kernel are in `M15_09_vm_btf_parser_fixed.txt` and on
the host kernel in the final report. The BPF object hash is unchanged by these
userspace-only parser fixes. The `ops` phrase in M15.1 means a completed call
charged to a cgroup row (errors and zero-byte calls included) while the emit gate
is on and the row exists; the six `net_volume_stats` invocation counters, not
`ops`, are the ones that advance before both checks.

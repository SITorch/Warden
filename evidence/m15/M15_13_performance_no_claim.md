# M15.13 — Performance / soak: explicit UNVERIFIED, no claim

Date: 2026-11-23. Scope: WARDEN MISSION 15.

## Decision

No new throughput, latency, per-program runtime, or long-duration soak
measurement was executed in M15. Performance status is **UNVERIFIED** and this
mission makes **no overhead claim** for the six network-volume hooks, the BTF
preflight, the clock sampling, or the C2 statistics.

## Why no number is published

- `Warden/scripts/LIVE_VALIDATION.md` §22 step 6 already refused an overhead
  claim from three gate-off and three gate-on loopback runs: medians 684.5 vs
  799.6 MB/s sat inside the transfer's own 384.9–915.5 MB/s spread. The honest
  reading there was "not measurable at this resolution", not "cheap"; repeating
  that design with the two extra hooks would still not separate syscall cost
  from generator noise.
- A per-program cost would require enabling `kernel.bpf_stats_enabled` on the
  isolated kernel. That sysctl change was not authorised for this mission, so it
  was not made. No `bpftool prog dump` runtime statistics are presented.
- The clean M15 run lasted only the controlled traffic phases plus a 10-second
  reporting tick. It establishes verifier acceptance, attach and correctness of
  byte/op deltas; it does not establish long-run stability, memory behaviour, or
  cost under sustained load. A multi-hour soak was not scheduled.

## What is nevertheless evidenced

- `M15_11_vm_fixed_parser_clean_traffic.txt`: six programs attached, counters
  and totals readable, controlled traffic charged correctly, no loader failure.
- `M15_12_vm_cleanup_restore.txt`: throwaway programs and maps released and the
  installed service restored. That is a clean teardown observation, not a soak.

## State boundary

`SOURCE_IMPLEMENTED`, `ARTIFACT_PRESENT`, `TARGET_COMPATIBLE`,
`VERIFIER_ACCEPTED`, `ATTACHED`, `ENABLED`, `OBSERVED_ACTIVE` and
`FUNCTIONALLY_VALIDATED` are evidenced for the lab run in the other M15 files.
**Performance/soak remains `UNVERIFIED`**; no `DEGRADED` or `LOW OVERHEAD`
status is inferred from the absence of a crash.

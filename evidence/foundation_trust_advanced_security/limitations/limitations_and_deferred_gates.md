# Limitations and deferred gates

## Standing gate status

| Gate | Status | Basis |
|---|---|---|
| Kernel Qualification | **DEFERRED** | No privileged BPF load/attach qualification was performed; the shipped object was not rebuilt or changed by this campaign. |
| Live Production Testing | **DEFERRED** | No live host, production workload, or Sentinel receiver was exercised. |
| Production Readiness | **NOT GRANTED** | The project remains `PUBLIC ALPHA — EXPERIMENTAL — NOT PRODUCTION QUALIFIED`. |
| Automatic Enforcement Expansion | **NOT AUTHORIZED** | No enforcement default, kill policy, or response expansion was changed. |
| Licensing changes | **NONE** | Historical license audit remained context only. |

## Functional limitations

1. **Optional network probes are not kernel-qualified.** The four `__inet_stream_connect`/`inet_accept` halves are attempted and their states are reported, but a kernel that inlines or hides a symbol will degrade that half. This is recorded, not repaired.
2. **Live hook re-attachment is not checked.** The daemon reports `live_hook_reattach_check = UNKNOWN`; per-hook load-time state is a fact about the loaded object, not a continuous attestation.
3. **Several telemetry stages remain unmeasured.** Queue pressure, replay failure, and content-level visibility are not invented from absent counters. They remain UNKNOWN/UNSUPPORTED in the state reduction.
4. **Trusted file I/O is not kernel integrity verification.** `O_NOFOLLOW`, opened-inode checks, and `renameat` bound substitution and unsafe modes for WARDEN-owned files. They do not provide fs-verity/IMA/EVM authenticity or boot-chain trust.
5. **PID reuse safety is conditional on a measured start time.** Where `starttime` is unavailable, identity remains unresolved rather than guessed.
6. **The visibility ledger is not a live tamper exercise.** It proves that an observed tamper-shaped event cannot be erased by a benign verdict; it does not prove kernel tripwire completeness on an unqualified kernel.
7. **Fixture reconciliation was required.** Three ABI/source assertion tests and one process-level config test needed updates to match the optional attach table and the trusted-loader policy. The invariants were preserved; assertions were made format-stable rather than weakened.
8. **No production rollout, reload-race, service restart, or privilege transition was executed.** Systemd and capability declarations were reviewed only.
9. **Build-environment note.** To work around a full `/home` filesystem without deleting `target/`, evidence, or owner WIP, Cargo's generated `target/debug/incremental` cache was moved to `/tmp/opencode/warden-home-target-incremental` and replaced with a symlink. No source, evidence, or build output directory was deleted.

## Claim vocabulary

- `loaded` is not `attached`.
- `attached` is not `collected`.
- `collected` is not `detected`.
- `detected` is not `durable`.
- `durable` is not `verified`.
- `UNKNOWN` is never folded into `HEALTHY`.
- Missing counters are never summed as zero.
- A journal-only signal is described as journal-only, not as a platform finding.

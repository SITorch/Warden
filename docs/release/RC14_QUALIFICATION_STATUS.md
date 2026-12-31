# WARDEN — Release Candidate 14 Qualification Status (2026-12-31)

**Decision: `NOT_QUALIFIED`.** `v0.1.0-rc.14` is an unpublished, untagged,
unqualified source candidate. No release, tag, package or publication is
authorized by this record. `NOT_RUN`, `BLOCKED`, `ABORTED`, `PARTIAL` and
`FAIL` are never counted as `PASS`.

## Current identity

| Item | Value |
| :--- | :--- |
| Candidate binary | `target/release/warden`, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` |
| Reported version | `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)` |
| Embedded object | `bpf/warden.bpf.o`, 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3` |
| Source digest | `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` (`bpf/.built-from`) |
| WardenCloud binary used for local fixture checks | SHA-256 `43535c9fad8178cc20ae45546850c26ea286d3226b3704663274a3668aafb773`, unchanged |

The prior `8d7a2ddc…` binary (11,553,136 bytes) and all records naming it,
including `evidence/rc14-kernel-matrix-rebuilt/`,
`evidence/rc14-verifier-fix-validation/` and `evidence/rc14-soak-24h-aborted/`,
are historical only and do not transfer to the current artifact.

## Completed evidence on the current artifact/object

| Row | Result | Evidence |
| :--- | :--- | :--- |
| Five-kernel guest matrix (Debian 12 `6.1.0-60-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.38.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-217-generic`, Ubuntu 24.04 `6.8.0-163-generic`) | `PASS` 5/5; 252 PASS / 0 FAIL / 0 BLOCKED per guest; 1,260 / 0 / 0 total | `evidence/rc14-kernel-matrix-71248152/` |
| Standalone exhaustive egress matrix | `PASS` 96 / 0 FAIL / 0 BLOCKED on one Debian 13 guest | `evidence/rc14-standalone-egress-deb13/` |
| Standalone kill-responder edge matrix | `PASS` 49 / 0 FAIL / 0 BLOCKED on one Debian 13 guest | `evidence/rc14-standalone-kill-responder-deb13/` |
| Bare-host row | `PASS` 57 / 0 FAIL / 0 BLOCKED / 0 SKIPPED, host config unchanged, Debian 13 `6.12.122+deb13-amd64` | `evidence/rc14-bare-host-rebuilt/` |
| Clean-host installer/operator row | `PASS` 84 / 0 / 0 / 0 (preboot 61 + postboot 23) across reboot | `evidence/rc14-clean-host-rebuilt/` |
| Synthetic 24 h soak | `PASS` all 15/15 pre-registered criteria | `evidence/rc14-soak-24h-rebuilt/`, [`RC14_SOAK_RESULT.md`](RC14_SOAK_RESULT.md) |
| Phase 1 runtime E2E (local WardenCloud) | `PASS` 3/3, rc=0 | `evidence/rc14-qualification-campaign/phase1-e2e/` |
| Phase 2 posture upload / CIS | `PASS` 5/5, cleanup PASS | `evidence/rc14-qualification-campaign/phase2-posture-cis/` |
| Phase 3 deep remote actions | `PASS` 51/51, cleanup PASS, rc=0 | `evidence/rc14-qualification-campaign/phase3-remote-actions/` |
| Wave-5 OS hardening / tracefs | `PASS` 28/28, cleanup PASS, rc=0 | `evidence/rc14-qualification-campaign/wave5-hardening/` |
| Phase 4 bounded local FP/FN harness | `PASS` smoke 47/47; full 141/141 (3 repeats), 0 blocked, 0 mismatches, cleanup/pins PASS, rc=0 | `evidence/rc14-qualification-campaign/phase4-fpfn-full/` |

Phase 4 harness counts only: detection 90 TP / 0 FN, adjudicated benign
33 TN / 0 FP, enforcement 48 TP / 0 FN, shadow allowed 24/24, A13 12/12.
They are bounded local harness evidence, not official TP/FN/TN/FP
adjudication.

## Genuine product FAIL — Phase 2 containment

Phase 2 containment final result is **`FAIL`**: `164 PASS / 2 FAIL / 0 BLOCKED`,
exit 1, 1 retained note, cleanup PASS (`evidence/rc14-qualification-campaign/phase2-containment/`).

The two failures are real product checks, not harness flakes:

- `contain.egress.tcp4_lifeline`: an IPv4 egress destination in operator extra
  `lifeline_cidrs` returned `EPERM` instead of `OK` while containment was armed.
- `contain.egress.tcp6_lifeline`: an IPv6 egress destination in operator extra
  `lifeline_cidrs` returned `EPERM` instead of `OK` while containment was armed.

Containment ingress lifelines and the cloud exact-tuple lifeline passed. The
defect is consistent with deny-wins egress evaluation where an extra-CIDR
allow lifeline is overridden by the containment DENY rule; fixing it changes
the artifact/object/source identity and requires a new artifact/object and full
requalification. No threshold or assertion was weakened and all raw failed
attempts and harness amendments are preserved:

- attempts under `evidence/rc14-qualification-campaign/phase2-containment-attempts/`
  (attempt 1 `BLOCKED` missing `bpftool`; attempt 2 `96/3/0`; attempt 3 `157/7/0`);
- `evidence/rc14-qualification-campaign/AMENDMENT_PHASE2_CONTAINMENT.md`.

Retained note: WardenCloud reports `contained=true` after a local deadline
auto-lift until an operator sends `lift_containment`.

## Remaining `NOT_RUN` / unresolved rows

- Live production WardenCloud / SENTINEL delivery (`NOT_RUN` / `BLOCKED`; no
  authorized endpoint, tenant, credentials, CA or test-data permission).
- Official Phase 4 TP/FN/TN/FP adjudication (`NOT_RUN` / unresolved).
- E-09 forced `map_full` live insert refusal (`NOT_RUN`; blocked by shipped
  capacity guards).
- 24 h real-environment false-positive/availability measurement (`NOT_RUN`;
  the completed soak is synthetic only).
- Explicit `lsm.socket_create.containment_armed_denied` live check (`NOT_RUN`
  per guest; 5 total, recorded in `evidence/rc14-kernel-matrix-71248152/NOT_RUN.txt`).
- Standalone and bare-host thirty-hook BPF-LSM armed matrix (`NOT_RUN`; the
  guest rows cover 195 PASS per guest plus the explicit `NOT_RUN` line).
- Long-duration tracefs group exposure measurement (`NOT_RUN`; Wave-5 covered
  the grant lifecycle on one disposable VM).
- Other kernels/distributions beyond the five guest kernels and Debian 13
  bare/clean hosts remain `UNKNOWN` / `NOT_RUN`.

## Harness truthfulness

Current evidence was gathered with exact harness hashes recorded in
`evidence/rc14-kernel-matrix-71248152/HARNESSES.sha256`, campaign
`DRIVER.sha256` files, and standalone `run.log` records. Tracked
`run_guest_matrix.sh`, `egress_matrix_live.py`, `kill_responder_matrix_live.py`
and `containment_live.py` still carry the historical `8d7a2ddc…` default;
`lsm_hook_matrix.py` has an unstaged working-tree update to `71248152…`; the
untracked `run_guest_matrix_rc14_rebuilt.sh` and `run_bare_host_rc14.sh`
wrappers and evidence driver copies pin `71248152…`; `scripts/soak/run-soak.sh`
pins `71248152…`. Reproducting the campaign requires using the recorded
harness copies/hashes, not assuming every committed default was repinned.

See [`PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`](PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md),
[`WARDEN_FINAL_KNOWN_LIMITATIONS.md`](WARDEN_FINAL_KNOWN_LIMITATIONS.md) and
[`WARDEN_FINAL_PRODUCTION_QUALIFICATION.md`](WARDEN_FINAL_PRODUCTION_QUALIFICATION.md)
for full boundaries and historical records.

# WARDEN — Release Candidate 14 Synthetic 24 h Soak Result (2026-12-31)

**Status: `PASS` for the pre-registered synthetic soak criteria only.** This is
one synthetic run on one kernel, one disposable virtual host and one local
sink. It is not qualification, not production delivery and not a
real-environment false-positive/availability measurement. Release Candidate 14
remains `NOT_QUALIFIED`.

## Identity and pre-registration

| Item | Value |
| :--- | :--- |
| Artifact | `target/release/warden` rc.14 candidate, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` |
| Embedded object | `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, 2,190,632 bytes, FNV-1a `7cc7028511f5bce3` |
| Version reported in guest | `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)` |
| Pre-registered plan | [`RC14_SOAK_PLAN_REBUILT.md`](RC14_SOAK_PLAN_REBUILT.md), SHA-256 `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242` (unchanged; no threshold or warm-up edited) |
| Guest | Disposable Incus VM `w-rc14-soak-rebuilt-deb13`, profile `soakfinal`, Debian 13 (trixie), kernel `6.12.122+deb13-amd64`, 2 vCPU, 2 GiB RAM |
| Run window | 2026-12-30T12:13:52Z to 2026-12-31T12:15:09Z; actual 86,442 s vs planned 86,400 s; 1,441 samples at 60 s interval |
| Cleanup | VM exported and deleted; profile deleted; no protected VM touched |

Staged tool hashes in the guest matched the committed tools/plan
(`staged-tool-hashes.txt`), and the guest artifact matched
`target/release/warden`. The prior aborted soak on the superseded `8d7a2ddc…`
artifact remains preserved at `evidence/rc14-soak-24h-aborted/STOP_NOTE.md`
(stopped at 42,300 s with RSS +50.0% vs the ≤25% bound; no `RESULT.txt`) and
does not transfer.

## Analyzer verdict — 15/15 criteria PASS

Source: `evidence/rc14-soak-24h-rebuilt/result/RESULT.txt` (raw analyzer output
retains the shared analyzer's legacy `=== RC.2 SOAK RESULT ===` header).

| Criterion | Result | Detail |
| :--- | :--- | :--- |
| `soak.samples` | `PASS` | 1,441 samples of ~1,440; max gap 61 s |
| `soak.availability` | `PASS` | No unplanned downtime samples |
| `soak.memory` | `PASS` | Baseline 42,516 KB → final 45,072 KB (+6.0%); max 50,180 KB (+18.03%); tail slope 156.17 KB/h vs ≤2,048 KB/h |
| `soak.fds` | `PASS` | Baseline 187, max 189, final 188 |
| `soak.threads` | `PASS` | Baseline 4, max 4 |
| `soak.cpu` | `PASS` | Mean 12.13% of one vCPU; p95 14.85% |
| `soak.ring_drops` | `PASS` | Max dropped since start 0; `DROPPED` line=False |
| `soak.bridge_lost` | `PASS` | No loss line; 0 LOST in every shutdown summary |
| `soak.delivery` | `PASS` | 319,193 delivered of 319,193 (100.00%); pending on disk 0; final spool 0 B; exit status 0 |
| `soak.outage_recovery` | `PASS` | Spool peak 5,518,633 B; drained and delivery resumed 57 s after sink return |
| `soak.restart` | `PASS` | Stop 10.71 s, startup 5.43 s, PID 1978 → 1371762, spool drained=True |
| `soak.sighup` | `PASS` | PID 1978 → 1978, up for 119 s after (2 samples)=True |
| `soak.disk` | `PASS` | Free 8,378 MiB; journal 158,270 KiB; peak spool 5,389 KiB |
| `soak.kernel` | `PASS` | No OOM/verifier/lockup line in 1 captured line |
| `soak.liveness` | `PASS` | Accepted 564,008 → 588,541 in final hour |

Memory bound `<= +25%` was met: baseline 42,516 KB → final 45,072 KB (+6.0%),
with maximum observed RSS 50,180 KB (+18.03%) during the planned 300 s
sink-outage drain, settling near 45 MB afterwards. Planned SIGHUP kept the same
PID; planned restart stopped cleanly and drained the spool; shutdown summary
reports 5,898,597 events processed, 319,191 findings at shutdown plus tail,
0 undecodable and 0 dropped in-kernel.

## Evidence integrity

- Raw tarball `/tmp/opencode/rc14-soak-24h-rebuilt.tgz`: SHA-256
  `eb4c03ca3fc341a5ba4deb16aa4758701cebe1e76b2c88d9cf555681f8ed1435`
  (recorded in `evidence/rc14-soak-24h-rebuilt/evidence-tarball.sha256`).
- Extracted raw files under `evidence/rc14-soak-24h-rebuilt/result/`, verified
  by `result/SHA256SUMS.txt` (`sha256sum -c` all OK).
- Raw `RESULT.txt` SHA-256:
  `2431023ccff8a43a662e6ebfaf4396cb7e96d8fe1b2eca9f1296fbb10d2da512`.
- Local analyzer re-run on the exported `result/` files reproduced byte-identical
  `RESULT.txt`.
- Environment/provenance: `export-environment.txt`, `local-provenance.txt`,
  `instance-config.txt`, `profile-soakfinal.txt`, `staged-tool-hashes.txt`.

## Limits

The local synthetic sink accepted every request and never validated finding
content. This is not a WardenCloud deployment, not a multi-kernel soak, not a
real-environment false-positive/availability measurement and not general
qualification of the rc.14 artifact. Other rc.14 rows — including the Phase 2
containment `FAIL` and remaining `NOT_RUN` items — are recorded in
[`RC14_QUALIFICATION_STATUS.md`](RC14_QUALIFICATION_STATUS.md).

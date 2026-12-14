# RC.5 soak smoke (completed deviation from the 24-hour plan)

status=`COMPLETED 2026-12-14 — 15 of 15 observed criteria PASS, overall PARTIAL; 24 h qualification NOT_RUN`

This document fixes the parameters of a **70-minute** soak smoke of the
`0.1.0-rc.5` portable artifact before the run starts. It is a deliberate
deviation from the 24-hour plan in `RC2_SOAK_PLAN.md` and it is **not** a
24-hour qualification:

- the duration is 4,200 s instead of 86,400 s;
- the memory criterion's last-12-hour slope window is longer than the whole
  run, so that sub-criterion is **not evaluable** here;
- one kernel, one virtual host and one synthetic local sink are exercised.

A completed run of this plan reports per-criterion results for the 70 minutes
it observed. It cannot satisfy the 24-hour qualification criterion, it cannot
be reported as a `PASS`, and it cannot change the project's production
decision. Production remains `NOT QUALIFIED` regardless of the outcome.

## 1. Environment

| Item | Value |
|---|---|
| Artifact | `warden 0.1.0-rc.5` portable build, SHA-256 `890af7311abcae5cae1d278895e78d7e799052688095a1823a154370c82e5ec0` |
| eBPF object | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0`, 1,744,440 bytes, FNV-1a `242f69259ab6f9b3` |
| Guest | Ubuntu 24.04.5 LTS, kernel `6.8.0-155-generic`, 2 vCPU, 2 GiB RAM, 8 GiB root |
| Config | `observe` mode, shipped resource limits, `soak.slice` app selector, local sink |
| Bridge | cleartext loopback `http://127.0.0.1:18080`, dummy key, default 64 MiB spool cap |

The guest is disposable. This guest does not carry `bpf` in its boot `lsm=`
list, so the run exercises the observation path and the bridge, not BPF-LSM
denial. Denial paths are covered by the five-kernel matrix rows, not here.

## 2. Duration and schedule

| Item | Value |
|---|---|
| Planned duration | 70 min (4,200 s) |
| Sampling | every 60 s (≈70 samples) |
| Warm-up | 300 s |
| Sink outage | at 20 min (1,200 s), 120 s; sink stopped, then restarted |
| SIGHUP | at 40 min (2,400 s) |
| Planned graceful restart | at 40 min + 60 s (2,460 s) |
| End | graceful `SIGTERM`, then evidence export |

Intervention times are scaled from the 24-hour plan so that all three
interventions fit inside the shorter run. The workload, thresholds and
evidence format are unchanged.

## 3. Workload

`scripts/soak/workload.sh`, unchanged from the rc.2 and rc.3 runs: shell
execs, file create/rename/chmod/delete, and loopback TCP connects inside
`soak.slice`. No privilege escalation, no external network traffic, no real
malware.

## 4. Acceptance criteria

The criteria in `RC2_SOAK_PLAN.md` §4 are applied unchanged by
`scripts/soak/analyze.py`. In this run:

- `soak.memory` is expected to be `UNKNOWN` because the last-12-hour slope
  window exceeds the run;
- `soak.liveness` is evaluable because the run is longer than one hour;
- every other criterion is evaluable on the observed window.

The overall verdict can be `PARTIAL` at best. `PASS` is impossible for a run
shorter than 24 hours, and any `FAIL` is reported as a `FAIL`.

## 5. Result

The run started at `2026-12-14T22:22:53Z` and finished at `2026-12-14T23:33:51Z`.
`run.log` records the artifact SHA-256 `890af731…` and
`config_check_rc=0`; the run lasted 4,210 s against a planned 4,200 s and
produced 71 samples. The planned outage, SIGHUP and graceful restart all
executed at their scheduled offsets. `RESULT.txt` reports every criterion as
`PASS`:

| Criterion | Status | Detail from `RESULT.txt` |
|---|---|---|
| `soak.samples` | PASS | 71 samples of ~70; max gap 61 s |
| `soak.availability` | PASS | no unplanned downtime samples |
| `soak.memory` | PASS | baseline 64,112 KB → final 64,640 KB (+0.8 %), max 75,868 KB, slope −1,122.49 KB/h |
| `soak.fds` | PASS | baseline 123, max 125, final 123 |
| `soak.threads` | PASS | baseline 4, max 4 |
| `soak.cpu` | PASS | mean 13.43 % of one vCPU, p95 15.57 % |
| `soak.ring_drops` | PASS | max dropped since start 0; no `DROPPED` line |
| `soak.bridge_lost` | PASS | no loss line and 0 `LOST` in every shutdown summary |
| `soak.delivery` | PASS | 79,535 delivered of 79,535 (100.00 %), pending_on_disk 0, final spool 0 B, exit status 0 |
| `soak.outage_recovery` | PASS | spool peak 7,349,885 B; drained and delivery resumed 57 s after the sink returned |
| `soak.restart` | PASS | stop 4.55 s, startup 4.22 s, pid 1525 → 102903, spool drained |
| `soak.sighup` | PASS | pid 1525 → 1525, up for 59 s after (1 sample) |
| `soak.disk` | PASS | free 6,296 MiB, journal 33,248 KiB, peak spool 7,177 KiB |
| `soak.kernel` | PASS | no OOM/verifier/lockup line in 4 captured line(s) |
| `soak.liveness` | PASS | accepted 5,018 → 35,636 in the final hour |

**Verdict: `PARTIAL`, not `PASS`.** `analyze.py` printed `OVERALL: PASS`
because its mechanical verdict has no duration guard, but this document
pre-registers that a run shorter than 24 hours cannot be reported as `PASS`.
Two facts keep the verdict at `PARTIAL`:

- the 24-hour duration criterion was not met, so the 24 h soak remains
  `NOT_RUN`;
- the memory criterion's last-12-hour slope window does not exist in a
  70-minute run. The analyzer's cutoff (`duration − 12 h`) is negative, so it
  computed the slope over the whole observed window instead; the −1,122.49 KB/h
  reading describes 70 minutes only and is **not** the 12-hour tail the 24 h
  plan requires. The pre-registration expected `soak.memory` to be `UNKNOWN`
  for this reason; the analyzer evaluated it, and that short-window reading is
  reported here as such, not as a 24 h memory `PASS`.

The run also does not repeat the previous failures: the rc.2 CPU bound is met
(mean 13.43 % ≤ 15 %) and the rc.3 startup ring-drop failure is absent (0
drops). Those readings are evidence for this artifact on this one kernel only.

Boundary: one kernel, one virtual host, one synthetic local sink that accepted
every request without validating a finding. The guest has no `bpf` LSM, so this
run exercises observation, ring delivery, spooling and bridge recovery, not
BPF-LSM denial. It is not a WardenCloud deployment and not a production
qualification; the candidate remains **NOT QUALIFIED**.

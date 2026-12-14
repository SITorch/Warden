# RC.5 soak smoke (pre-registration, deviation from the 24-hour plan)

status=`PRE-REGISTERED — 70-minute smoke on the rc.5 portable artifact; 24 h qualification NOT_RUN`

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

Filled in after the run from `RESULT.txt`; until then this section is empty
and the run is `NOT_RUN`.

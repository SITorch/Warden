# RC.3 short-soak run (pre-registration, deviation from the 24-hour plan)

status=`COMPLETED 2026-12-14 — 15 of 16 criteria PASS, soak.ring_drops FAIL; 24 h qualification NOT_RUN`

Result: the six-hour run finished on `2026-12-14T05:12:08Z` with 15 `PASS`
and one `FAIL` (`soak.ring_drops`: 329 events lost in the startup attach
window with the shipped 256 KiB ring), so the short-run verdict is `FAIL`.
The CPU criterion passed at mean 14.28 % / p95 19.28 %. The plan below was
fixed before the run and is reproduced unchanged; the per-criterion results,
the root cause, the supplementary 4 MiB probe and the recommended follow-up
are in `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.2. The 24 h criterion remains
`NOT_RUN` and the object remains `NOT_QUALIFIED`.

This document fixes the parameters of a **6-hour** soak of the `0.1.0-rc.3`
portable artifact before the run starts. It is a deliberate deviation from the
24-hour plan in `RC2_SOAK_PLAN.md`, authorised by the operator for one overnight
window. It is **not** a 24-hour qualification:

- the duration is 21,600 s instead of 86,400 s;
- the memory criterion's last-12-hour slope window is longer than the whole
  run, so that sub-criterion is **not evaluable** here;
- one kernel, one virtual host and one synthetic local sink are exercised.

A completed run of this plan can report per-criterion results for the six hours
it observed, but it cannot satisfy the 24-hour qualification criterion and it
cannot change the project's production decision. Production remains
`NOT QUALIFIED` regardless of the outcome.

## 1. Environment

| Item | Value |
|---|---|
| Artifact | `warden 0.1.0-rc.3` portable build, SHA-256 `579f44366ddf1d7a6b0fd5cbe7d23f605a37fd33b681794a5f48297351edf688`, 8,428,600 bytes |
| eBPF object | `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3`, 1,741,312 bytes, FNV-1a `e70e70569ffaaa01` |
| Guest | Ubuntu 24.04.5 LTS, kernel `6.8.0-155-generic`, `bpf` in the boot `lsm=` list, io_uring enabled |
| Virtual hardware | 2 vCPU, 2 GiB RAM, 8 GiB root (Incus VM on the same physical host) |
| Config | `observe` mode, shipped resource limits, `soak.slice` app selector, local sink |
| Bridge | cleartext loopback `http://127.0.0.1:18080`, dummy key, default 64 MiB spool cap |

The guest is disposable. The sink accepts every finding. The run measures
steady-state delivery plus one planned outage; it does not exercise a real
WardenCloud deployment.

The rc.2 run used Rocky Linux 10.3. The locally cached Rocky 10 image crashes
in its UEFI boot loader on this host (`X64 Exception Type - 06`, invalid
opcode) and could not be used. Ubuntu 24.04.5 was selected instead because it
is a qualified matrix row, has a newer kernel than the rc.2 guest, and keeps
the io_uring sensor active. The kernel difference is part of the deviation and
is stated in the result.

## 2. Duration and schedule

| Item | Value |
|---|---|
| Planned duration | 6 h (21,600 s) |
| Sampling | every 60 s (≈360 samples) |
| Warm-up | 600 s |
| Sink outage | at 1 h (3,600 s), 300 s; sink stopped, then restarted |
| SIGHUP | at 3 h (10,800 s) |
| Planned graceful restart | at 3 h + 120 s (10,920 s) |
| End | graceful `SIGTERM`, then evidence export |

The intervention times are scaled from the 24-hour plan so that all three
interventions fit inside the shorter run. The workload, the thresholds and the
evidence format are unchanged.

## 3. Workload

`scripts/soak/workload.sh`, unchanged from the rc.2 run. Inside `soak.slice`,
for the whole run, approximately:

- 5 shell execs per second;
- 20 file create/rename/chmod/delete operations per second;
- 10 loopback TCP connections per second (connect and close, port 22);
- 0.2 s pacing between loop iterations.

No privilege escalation, no external network traffic, no real malware.

## 4. Acceptance criteria

Every criterion is evaluated from raw samples, journal lines and event records.
`PASS` requires the property to hold; missing evidence is `UNKNOWN`, never a
pass. The criteria and thresholds are those of `RC2_SOAK_PLAN.md` §4, with the
two duration-dependent readings below.

| ID | Criterion |
|---|---|
| `soak.samples` | at least 99% of the planned 360 samples exist, with no gap > 180 s |
| `soak.availability` | no sample shows the agent down outside the planned restart window (stop + 180 s) |
| `soak.memory` | RSS after 10 min warm-up grows ≤ 25% by the end, final RSS ≤ 256 MiB; the last-12 h slope sub-criterion is **not evaluable** in a 6 h run (see below) |
| `soak.fds` | maximum file descriptors ≤ baseline + 16, final ≤ baseline + 8 |
| `soak.threads` | maximum threads ≤ baseline + 2 |
| `soak.cpu` | mean CPU ≤ 15% of one vCPU; p95 ≤ 40% |
| `soak.ring_drops` | the in-kernel drop counter reads 0 in every sample, and no `ringbuf: … DROPPED` line exists |
| `soak.bridge_lost` | no loss line exists and every shutdown summary reports `0 LOST` |
| `soak.delivery` | shutdown summaries report `delivered ≥ 99%` of `produced`, and the spool is empty at the end |
| `soak.outage_recovery` | after the sink returns, accepted findings increase and the spool drains to 0 within 15 min |
| `soak.restart` | graceful stop ≤ 30 s, startup ≤ 60 s, new PID, and the spool is 0 within 15 min |
| `soak.sighup` | PID is unchanged, the process stays up, and samples continue |
| `soak.disk` | guest free space ≥ 2 GiB at the end; journal + spool growth ≤ 1.5 GiB |
| `soak.kernel` | no OOM, BPF verifier failure, soft lock-up or hung-task line in the kernel log after the run starts |
| `soak.liveness` | findings are still produced in the final hour |

`analyze.py` (`2cc11d32…`) computes the memory slope over every sample because
`duration - 12 h` is negative for a 6 h run. The printed slope is therefore a
whole-run slope, not the pre-registered last-12 h slope. The result will label
this explicitly. The whole-run slope is still checked against the same
2 MiB/h bound as an additional, non-qualifying sanity check; passing it does
not make the 24-hour memory criterion satisfied.

## 5. Resource bounds

| Resource | Bound |
|---|---|
| Agent RSS | ≤ 256 MiB |
| Agent CPU | ≤ 15% of one vCPU on average |
| Spool | ≤ 64 MiB (configured cap); expected < 16 MiB during the 5 min outage |
| Disk growth | ≤ 1.5 GiB total (journal + spool) |
| Guest free space | ≥ 2 GiB remaining |

## 6. Reporting

Per-criterion results are reported as `PASS`, `FAIL` or `UNKNOWN`. The overall
six-hour outcome is reported separately from qualification:

- a six-hour run that meets every applicable criterion is a **short-run
  PASS (24 h qualification NOT_RUN)**;
- a missed criterion is a `FAIL` of the short run;
- a cut-short run is `PARTIAL`/`UNKNOWN`, never `PASS`.

The report must name the one kernel, the one host, the synthetic sink, the
deviation from 24 h, and the non-evaluable last-12 h window. Production
remains `NOT QUALIFIED` regardless of the outcome.

## 7. Tool identity before the run

| File | SHA-256 |
|---|---|
| `scripts/soak/run-soak.sh` | `e349f7c7c4d90f87a4cc182bc6f962d29c80dff363d896020434ee7a9cb9a570` |
| `scripts/soak/analyze.py` | `2cc11d326bbbe9133b78802b01959968671ab0702765715f87ce929daedc8231` |
| `scripts/soak/workload.sh` | `ec5a1f6a5abe86d06c006723fea00d652c3d5dfbde0553218a46177090a59bb4` |
| `scripts/soak/sink.py` | `9b26f996e47f0997a2a86f042d65b32d14bb7696f6a0b5404c201a6a8e56919e` |
| `scripts/soak/soak.toml` | `b8feed1ebb9cb3fdbd82789a44d6c61d13a1047de13d80f4909b3dfd38b903f1` |

`run-soak.sh` differs from the rc.2 driver only in its `EXPECTED_SHA` and in
comments/labels: it now pins the rc.3 portable artifact. `analyze.py`,
`workload.sh`, `sink.py` and `soak.toml` are byte-for-byte the rc.2 files.

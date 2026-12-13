# RC.2 24-hour soak plan (pre-registration)

status=`PLANNED — criteria fixed before the run; results appended only after the run`

This document fixes the workload, duration, acceptance criteria and resource
bounds **before** the soak starts. It exists because `PRQ_07` says a soak that
does not define those four things cannot produce a `PASS`. The run described
here is one data point on one kernel, not production qualification; the
project's `NOT_QUALIFIED` production decision is unchanged by it.

## 1. Environment

| Item | Value |
|---|---|
| Artifact | `warden 0.1.0-rc.2`, SHA-256 `f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e` |
| eBPF object | `1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e` |
| Guest | Rocky Linux 10.3, kernel `6.12.0-264.16.1.el10_3.x86_64`, SELinux enforcing |
| Virtual hardware | 2 vCPU, 2 GiB RAM, 8.4 GiB root (LXD VM on a rented KVM host) |
| Config | `observe` mode, shipped resource limits, `soak.slice` app selector, local sink |
| Bridge | cleartext loopback `http://127.0.0.1:18080`, dummy key, default 64 MiB spool cap |

The guest is disposable. The sink is a local HTTP server that accepts every
finding, so the run measures steady-state delivery plus one planned outage; it
does **not** exercise a real WardenCloud deployment.

## 2. Duration and schedule

| Item | Value |
|---|---|
| Planned duration | 24 h (86,400 s) |
| Sampling | every 60 s |
| Sink outage | at 6 h, 300 s; sink stopped, then restarted |
| SIGHUP | at 12 h |
| Planned graceful restart | at 12 h + 120 s |
| End | graceful `SIGTERM`, then evidence export |

One 24 h run on one kernel yields one data point. It cannot prove absence of
slow leaks on other kernels or under other workloads.

## 3. Workload

Inside a throwaway cgroup (`soak.slice`), for the whole run, approximately:

- 5 shell execs per second (`bash -c 'exit 0'`);
- 20 file create/rename/chmod/delete operations per second;
- 10 loopback TCP connections per second (connect and close, port 22);
- 0.2 s pacing between loop iterations.

This matches the intensity of the earlier 300 s bounded soak, scaled in time.
No privilege escalation, no external network traffic, no real malware.

## 4. Acceptance criteria

Every criterion is evaluated from raw samples, journal lines and event records.
`PASS` requires the property to hold; missing evidence is `UNKNOWN`, never a
pass.

| ID | Criterion |
|---|---|
| `soak.samples` | at least 99% of the planned 1,440 samples exist, with no gap > 180 s |
| `soak.availability` | no sample shows the agent down outside the planned restart window (stop + 120 s) |
| `soak.memory` | RSS after 10 min warm-up grows ≤ 25% by the end, final RSS ≤ 256 MiB, and the last-12 h slope is ≤ 2 MiB/h |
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
| `soak.kernel` | no OOM, BPF verifier failure, soft lock-up or hung-task line in `dmesg` after the run starts |
| `soak.liveness` | findings are still produced in the final hour |

## 5. Resource bounds

| Resource | Bound |
|---|---|
| Agent RSS | ≤ 256 MiB |
| Agent CPU | ≤ 15% of one vCPU on average |
| Spool | ≤ 64 MiB (configured cap); expected < 16 MiB during the 5 min outage |
| Disk growth | ≤ 1.5 GiB total (journal + spool) |
| Guest free space | ≥ 2 GiB remaining |

## 6. Reporting

The result is reported as `PASS`, `PARTIAL` or `FAIL` per criterion and overall.
A run that is cut short is `PARTIAL` or `UNKNOWN`, never `PASS`. The report
must name the single kernel, the single host and the synthetic sink. Production
remains `NOT QUALIFIED` regardless of the outcome.

## 7. Analyzer revisions

`analyze.py` is post-run analysis only; it does not touch the running agent, the
workload or the raw samples. It was revised **once during the run, before any
result existed** (`ef99bac0…` → `4cbde237…`), after dry-running it against a
synthetic fixture with no real soak data:

1. `soak.sighup` was evaluated over `[SIGHUP, SIGHUP+300 s]`, but §2 schedules
   the planned restart at `SIGHUP+120 s`, so the restart's own downtime would
   have been reported as a SIGHUP failure. The window now ends when the planned
   stop begins, which yields a 117 s observation window. The criterion is
   unchanged: PID unchanged, process up, samples continue.
2. The shutdown bridge summary was searched only 6 journal lines after the
   shutdown header, although other threads keep logging during the stop. The
   search window is now 40 lines, anchored on a digit immediately after
   `bridge: `, so the periodic `bridge: uplink healthy — N produced …` line can
   never be mistaken for the shutdown total.

No threshold, workload or schedule changed. `run-soak.sh` (`757725ca…`),
`workload.sh`, `sink.py` and `soak.toml` were already deployed and stayed
untouched; the guest evidence records both analyzer hashes in
`analyzer-v2.txt`.

## 8. Execution record (post-run)

The run finished on 2026-12-13T12:35:52Z after 86,437 s on Rocky Linux 10.3
(kernel `6.12.0-264.16.1.el10_3.x86_64`) with the published rc.2 artifact
`f170751f…` and object `1343ce72…`. The collector bundle (`final.tgz`,
SHA-256 `4681fecf…`) and its raw files are retained as evidence.

Raw `RESULT.txt` (`6730109c…`) printed `OVERALL: PASS`, but that verdict is not
valid. Review found two analysis defects; the pre-registered criteria were not
changed:

1. **CPU sample at the restart.** The first sample after the PID change
   (`2026-12-13T00:38:51Z`, PID 132,962 → 1,334,398) is `-13814.08 %` because
   `run-soak.sh` carries `/proc/<pid>/stat` jiffies across a PID change.
   `analyze.py` included that impossible value. Excluding it (1,439 valid
   samples) gives **mean 18.45 %** and p95 20.18 %, so `soak.cpu` **FAILS** the
   pre-registered 15 % mean bound. The raw analyzer's 8.84 % is an artifact.
2. **Empty dmesg capture.** The driver's `dmesg.log` is 0 bytes (harness
   defect; reproducible in a transient service on this guest, root cause not
   isolated). `analyze.py` treats an empty file as a clean scan and printed
   `soak.kernel | PASS`. The ring buffer was re-read before anything cleared
   it: it is intact from `12:35:19Z` (3 s after start) and contains only two
   benign lines, with no OOM, verifier, lockup, hung-task or `BUG:` pattern.
   `soak.kernel` is recorded `PASS` from that recapture, with the capture
   defect stated.

Final classification: 14 criteria `PASS`, `soak.cpu` `FAIL`, overall **FAIL**.
Production remains **NOT QUALIFIED**; this is one kernel, one virtual host and
one synthetic local sink that validated no finding. The artifact and object
hashes are unchanged.

### 8.1 Analyzer and harness correction

The two defects above were fixed before any result was published in the tree
(merge `e3e22db`):

- `run-soak.sh` (`b5115b95…`) tracks the sampled PID and only computes a CPU
  delta while it is unchanged; the first sample after a restart is blank. It
  also captures the kernel log through a pipe and falls back to
  `journalctl -k`, leaving the file empty if both fail.
- `analyze.py` (`2cc11d32…`) drops non-finite, negative and above-thread-count
  CPU values and reports the ignored count, and classifies an empty dmesg
  capture as `UNKNOWN` instead of `PASS`.
- `scripts/tests/test_soak_analyzer.py` covers both defects as black-box
  regression tests and runs in CI.

Re-running the corrected analyzer on the preserved raw samples reproduces the
verdict unchanged: `soak.cpu` `FAIL`, mean **18.45 %**, p95 20.18 %, one
ignored impossible sample at `2026-12-13T00:38:51Z`. With the original empty
`dmesg.log` the corrected analyzer reports `soak.kernel` `UNKNOWN`; with the
intact ring-buffer recapture it reports `PASS` over two captured lines.
No threshold, workload or schedule was changed, and the next soak still needs
a new run under these fixed tools.

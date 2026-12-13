# WARDEN-PRQ-01 — Phase 7 Test Coverage & Performance / Soak Report

status=`PASS` for unprivileged test execution; `UNKNOWN` for long-duration
performance and soak qualification.

## 1. Test coverage (unprivileged)

Full evidence: `evidence/prq/PRQ_03_FULL_TEST_SUITE.txt`.

**RC.3 current tree (2026-12-13):** the full default suite ran on this tree as
**2,339 passed, 0 failed, 7 ignored** across 23 targets: 1,027 library unit
tests, 1,050 binary unit tests, and 262 integration tests in 21 binaries. The
seven ignored tests are the privileged LSM/XDP/cgroup cases and the two
explicit wall-clock benchmarks (`perf_full_bench`, `cpu_hotspot_bench`). The
table below is the historical rc.2 run and is retained unchanged.

| Suite group | Result |
|---|---|
| Main unit tests (`src/main.rs`) | 655 passed, 0 failed, 1 ignored |
| Config-engine CLI regression | 7 passed |
| Installer wizard CLI regression | 4 passed |
| Additional integration suites (network, egress, health, ABI, object integrity, etc.) | 52 passed across 12 binaries |
| **Total** | **718 passed, 0 failed, 2 ignored** |

What the ignored tests are:

1. the privileged BPF-LSM runtime case (deliberately `#[ignore]`d, run only via
   `scripts/test-privileged.sh`);
2. one pre-existing ignored test from the M16 baseline.

Structural/ABI coverage includes: accept-flow ABI, connect-outcome ABI,
network ABI, net-volume ABI, ring-size override, ring-buffer drop counter,
shipped-unit failure path, uplink identity gate, capability matrix, embedded
object equals shipped object, and the repository doc-mirror equality check.

## 2. Performance evidence available

| Measurement | Source | Bounded meaning |
|---|---|---|
| 60 s measured workload with 32,797 ring submissions and 0 reserve failures | M16 privileged VM evidence (historical) | Bounded-window observation; **not** a soak result and not a universal loss proof |
| `[::1]` transfer 2800 B / 4 ops each way on v6 UDP hooks | M15 evidence (historical) | Functional counter delta, not throughput characterisation |
| Explicit local Phase 1+2 harness (`tests/perf_full_bench.rs`, `--ignored`) | One host, one mock sink | 500 batches / 4,000 findings: keep-alive used 1 TCP handshake instead of 500 and 49 ms vs 113 ms wall (2.3x); 20,000 short-lived PID churn moved VmRSS by +9.3 MB. A local micro-measurement, not a soak, capacity claim, or production benchmark |
| Explicit local hot-path harness (`tests/cpu_hotspot_bench.rs`, `--ignored`) | One host | Per-engine CPU micro-measurement only; no external validity claimed |

## 3. Soak status

| Dimension | Status |
|---|---|
| Long-duration (hours/days) stability | `FAIL` — 24 h run completed; `soak.cpu` exceeded its pre-registered bound, see §3.1 |
| Memory growth over time | `PASS` — 49,288 → 53,124 KB (+7.8 %), tail slope 31.66 KB/h |
| Spool growth and compaction under sustained bridge outage | `PASS` — 5,127,195 B peak, drained 60 s after the sink returned |
| Ring drain behaviour under sustained high event rate | `PASS` — 0 in-kernel drop samples in 1,441 samples |
| Reconnect/backoff behaviour over extended outage | `PASS` — delivery resumed and spool drained, see §3.1 |
| Watchdog/deadman unit behaviour over time | `UNKNOWN` — not exercised by the synthetic soak |

### 3.1 RC.2 24-hour soak (completed, FAIL)

A 24 h soak ran from 2026-12-12T12:35:16Z to 2026-12-13T12:35:52Z (86,437 s)
on the Rocky Linux 10.3 row (kernel `6.12.0-264.16.1.el10_3.x86_64`) with the
published artifact `f170751f…` and object `1343ce72…`. Workload, sampling,
planned outage, SIGHUP, restart and every acceptance criterion were written
down **before** the start in `RC2_SOAK_PLAN.md`; the harness is
`scripts/soak/`.

The collector bundle contains 1,441 samples (max gap 61 s). Results against the
pre-registered criteria:

| Criterion | Result | Measurement |
|---|---|---|
| `soak.samples` | `PASS` | 1,441 of ~1,440; max gap 61 s |
| `soak.availability` | `PASS` | no unplanned down sample |
| `soak.memory` | `PASS` | +7.8 %; max 60,480 KB; tail slope 31.66 KB/h |
| `soak.fds` | `PASS` | 123 baseline, 125 max, 123 final |
| `soak.threads` | `PASS` | 4 baseline, 4 max |
| `soak.cpu` | `FAIL` | valid mean 18.45 % > 15 %; p95 20.18 % |
| `soak.ring_drops` | `PASS` | 0 in every sample; no `DROPPED` line |
| `soak.bridge_lost` | `PASS` | 0 LOST in both shutdown summaries |
| `soak.delivery` | `PASS` | 524,880 / 524,880 (100 %); spool 0 B; exit 0 |
| `soak.outage_recovery` | `PASS` | spool peak 5,127,195 B; drained in 60 s |
| `soak.restart` | `PASS` | stop 2.81 s, startup 2.36 s, new PID, spool drained |
| `soak.sighup` | `PASS` | PID unchanged; process up; samples continue |
| `soak.disk` | `PASS` | 5,046 MiB free; journal 376,550 KiB; spool peak 5,007 KiB |
| `soak.kernel` | `PASS` | no OOM/verifier/lockup line (see capture note) |
| `soak.liveness` | `PASS` | accepted 397,802 → 415,497 in the final hour |

`RESULT.txt` as printed by `analyze.py` says `OVERALL: PASS`, but that output is
not valid and is not the verdict here. The analyzer's CPU mean of 8.84 %
includes one physically impossible sample, `-13814.08 %`, at
`2026-12-13T00:38:51Z`: the first sample after the PID change at the planned
restart, where `run-soak.sh` subtracts the new process's jiffies from the old
process's total. Excluding that invalid value, the 1,439 valid samples average
**18.45 %**, which fails the pre-registered 15 % mean bound. The criterion, the
workload and the schedule were not changed.

The driver's `dmesg.log` capture is 0 bytes (a harness defect: reproducible in
a transient service on this guest, root cause not isolated). `analyze.py`
treats an empty file as clean; that default is unsafe. The ring buffer was
re-read before anything cleared it and is intact from 3 s after the run start,
containing only two benign lines; `journalctl -k` for the same window has no
OOM, verifier, lockup, hung-task or `BUG:` line. `soak.kernel` is recorded
`PASS` from that recapture, with the capture defect stated rather than hidden.

Overall: 14 criteria `PASS`, `soak.cpu` `FAIL`, so the soak is **FAIL**.
Production remains **NOT QUALIFIED**: this is one kernel, one virtual host and
one synthetic local sink that accepted every request and validated no finding.

There is no benchmark threshold in this mission and none is invented. The raw
analyzer output, the corrected calculation and the recapture are retained in
the soak evidence bundle. The post-restart CPU baseline, the impossible-value
filter and the empty-dmesg handling were fixed in merge `e3e22db`
(`run-soak.sh` `b5115b95…`, `analyze.py` `2cc11d32…`) with black-box
regression tests in CI; re-running the corrected analyzer on the preserved
samples reproduces the same `soak.cpu` `FAIL` at 18.45 %. Any future soak still
defines its own workload, duration and acceptance criteria, and needs a new run
under the corrected tools, before it can produce a `PASS`.

### 3.2 RC.3 source candidate soak (NOT_RUN)

The `0.1.0-rc.3` source candidate carries a different eBPF object
(`69442fb3…`, 1,803,232 bytes, 63 entries) and different userspace bridge and
detection code. No soak has run against it: every criterion above is `NOT_RUN`
for rc.3, and the rc.2 `FAIL` is retained as the last completed result. A new
24 h run must use its own pre-registered workload and acceptance criteria; the
rc.2 numbers are not transferred.

## 4. Ring-loss and telemetry caveats affecting performance claims

- `set_ring_loss_ratio()` is only called on lossy ticks; clean/unreadable ticks
  do not reset it, so C2 confidence can stay degraded after one bad window
  (`PRQ_02_EBPF_RISK_REGISTER.md` E-02).
- The drop counter counts `bpf_ringbuf_reserve()` failures only, not
  userspace/spool/bridge loss (E-07).
- Therefore "0 drops" means "0 reserve failures in that bounded window", not
  "no events lost end to end".

## 5. Decision

Unprivileged test execution: `PASS`. Long-duration performance/soak
qualification for rc.2: `FAIL` — the 24 h run missed the pre-registered CPU mean
bound (18.45 % > 15 %), and the raw analyzer's `OVERALL: PASS` is invalid
because it included an impossible sample. For the current rc.3 object the soak
is `NOT_RUN` (§3.2). Production remains `NOT QUALIFIED`, a production
qualification blocker. No performance superiority or capacity claim is made.

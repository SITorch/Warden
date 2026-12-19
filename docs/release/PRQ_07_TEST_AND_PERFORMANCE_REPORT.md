# WARDEN-PRQ-01 — Phase 7 Test Coverage & Performance / Soak Report

> **Release Candidate 8 boundary (2026-12-19):** the current candidate is
> `0.1.0-rc.8` (no release binary built for the rebuilt object; object
> `1885a842…`, 2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, 82 sections / 88
> symbols / 73 logical programs / 28 BPF-LSM hooks, carrying Wave 1 through
> Wave 8 source fixes). The prior Wave-4 local binary `99fcaf4e…` is superseded
> and must not be paired with this rebuilt object. It has **not been
> requalified**: every privileged and soak row is `NOT_RUN`
> on the current object. Unprivileged source tests pass on this tree, but they
> do not qualify a kernel, enforcement path or soak. The rc.3/rc.6 soak
> evidence and the dated rc.7 boundary below apply only to their own historical
> objects and do not transfer to Release Candidate 8.

> **Release Candidate 7 boundary (2026-12-17):** the current candidate is
> `0.1.0-rc.7` (artifact `a5c297e8…`, object `5cec550c…`, 2,063,088 bytes). It
> has not been requalified: every privileged and soak row is `NOT_RUN` on the
> current object. The rc.3/rc.6 soak evidence and plan below apply only to their
> own historical objects and do not transfer.


status=`PASS` for unprivileged test execution; the rc.3 six-hour short soak
FAILED `soak.ring_drops` (startup transient), and the 24 h soak and
long-duration qualification remain `NOT_RUN`.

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

| Dimension | rc.2 24 h (§3.1) | rc.3 6 h short soak (§3.2) |
|---|---|---|
| Long-duration (hours/days) stability | `FAIL` — 24 h run completed; `soak.cpu` exceeded its pre-registered bound | `FAIL` — only 6 h (deviation); 15 of 16 criteria `PASS`, `soak.ring_drops` `FAIL`; the 24 h criterion is `NOT_RUN` |
| Memory growth over time | `PASS` — 49,288 → 53,124 KB (+7.8 %), tail slope 31.66 KB/h | `PASS` — 56,264 → 62,584 KB (+11.2 %), max 73,736 KB; the last-12 h slope is not evaluable in 6 h |
| Spool growth and compaction under sustained bridge outage | `PASS` — 5,127,195 B peak, drained 60 s after the sink returned | `PASS` — 21,271,010 B peak, drained and delivery resumed 55 s after the sink returned |
| Ring drain behaviour under sustained high event rate | `PASS` — 0 in-kernel drop samples in 1,441 samples | `FAIL` — 0 steady-state drops, but 329 events lost in the startup window (`soak.ring_drops`) |
| Reconnect/backoff behaviour over extended outage | `PASS` — delivery resumed and spool drained, see §3.1 | `PASS` — 100 % delivery after the outage, see §3.2 |
| Watchdog/deadman unit behaviour over time | `UNKNOWN` — not exercised by the synthetic soak | `UNKNOWN` — not exercised by the synthetic soak |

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

### 3.2 RC.3 six-hour short soak (deviation; 24 h qualification NOT_RUN)

A **6 h** run (`21,600 s` planned, `21,640 s` actual) started
`2026-12-13T23:10:26Z` on the `w-soak24` guest: Ubuntu 24.04.5 LTS, kernel
`6.8.0-155-generic`, `bpf` in the boot `lsm=` list, io_uring enabled, 2 vCPU,
2 GiB RAM, 8 GiB root. The artifact was the portable `579f4436…` build
(8,428,600 bytes) embedding object `59e6447e…` (1,741,312 bytes, FNV-1a
`e70e70569ffaaa01`). The workload, sink, thresholds and evidence format are the
rc.2 ones; the duration, intervention times and the not-evaluable last-12 h
memory window were fixed before the run in
`RC3_SHORT_SOAK_DEVIATION.md` (`1273ea67…`, recorded `2026-12-13T23:03:34Z`).
The environment deviations (shared 2-core host, a stuck crashed VM removed
15 min into the run, debug-level logging) were recorded during the run in
`RC3_SHORT_SOAK_ENVIRONMENT.md` (`0a79214e…`, `2026-12-13T23:27:31Z`).

This run **cannot** satisfy the 24 h qualification criterion. It is a
short-run data point, not a qualification.

| Criterion | Result | Measurement |
|---|---|---|
| `soak.samples` | `PASS` | 361 of ~360; max gap 61 s |
| `soak.availability` | `PASS` | no unplanned down sample |
| `soak.memory` | `PASS` | 56,264 → 62,584 KB (+11.2 %), max 73,736 KB, tail slope −595.75 KB/h (whole-run, not the 12 h window) |
| `soak.fds` | `PASS` | 123 baseline, 125 max, 123 final |
| `soak.threads` | `PASS` | 4 baseline, 4 max |
| `soak.cpu` | `PASS` | mean 14.28 % of one vCPU, p95 19.28 % (bounds 15 % / 40 %) |
| `soak.ring_drops` | `FAIL` | max 329 dropped; one `ringbuf: … DROPPED` line at startup |
| `soak.bridge_lost` | `PASS` | 0 LOST in both shutdown summaries |
| `soak.delivery` | `PASS` | 425,105 / 425,105 (100.00 %); pending 0; final spool 0 B; exit 0 |
| `soak.outage_recovery` | `PASS` | spool peak 21,271,010 B; drained and delivery resumed 55 s after the sink returned |
| `soak.restart` | `PASS` | stop 4.04 s, startup 5.38 s, PID 1449 → 462235, spool drained |
| `soak.sighup` | `PASS` | PID unchanged; process up for 118 s until the planned restart |
| `soak.disk` | `PASS` | 5,917 MiB free; journal 175,081 KiB; peak spool 20,772 KiB |
| `soak.kernel` | `PASS` | 15 captured kernel lines; no OOM, verifier, lock-up or hung-task line |
| `soak.liveness` | `PASS` | accepted findings 166,612 → 198,560 in the final hour |

**Overall: `FAIL`.** Fifteen criteria passed; `soak.ring_drops` failed, and the
raw analyzer prints `OVERALL: FAIL`. The 24 h soak is `NOT_RUN`; this result
does not replace it and does not qualify the object. Production remains
`NOT_QUALIFIED`.

#### The ring-drop failure and its cause

The only failure is a **startup transient**. The 10 s window ending
`2026-12-13T23:11:17Z` reported:

> `ringbuf: 329 event(s) DROPPED in the last 10s — 2651 of 2980 reached
> userspace: 33/s lost … 329 dropped since start (worst: cred_attempt
> (64 since start)). The 256 KiB ring is too small for this event rate…`

Every later sample reports `0` drops, and the planned restart (new process
entered the loop at `2026-12-14T02:13:22Z`) reported `0` drops in its first
sampled window. The journal timeline explains the difference: the first start
took ~7.6 s from process start to `entering event loop` while the ~63 probe
entries were attached one by one; the early probes were already submitting
records at roughly 300/s into the 256 KiB ring (about 760 records at ~345 B
each), but nothing drained it until the loop began. The restart's
attach/setup took ~5.4 s and did not overflow. This is a startup-coverage
defect, not a steady-state capacity limit.

A **post-run supplementary probe** (not part of the pre-registered run, not a
soak, and not a criterion result) re-ran the same artifact against the same
workload with only `[runtime] ring_size_kib = 4096` changed. Its first 10 s
window reported `2800 received, 0 dropped` and the probe journal contains no
`DROPPED` line. Raw evidence is in `warden-rc3-evidence/soak-short/ring-size-probe/`.
This confirms the mechanism and the recommended remediation, but it does not
change the official `soak.ring_drops` `FAIL`: that run used the shipped
256 KiB default and lost 329 events.

Recommended follow-up for the next candidate (not applied here, because it
would change the binary and invalidate the matrix and this soak): raise the
shipped `[runtime] ring_size_kib` default from 256 KiB to 1024–4096 KiB (4 MiB
holds about 12,000 records at ~345 B each, far more than the ~2,300 produced
during a 7.6 s attach window at 300/s, and costs 4 MiB of map memory inside the
existing 768 MiB budget), or drain the ring during probe attachment. Either
change requires a rebuild, a fresh five-row matrix and a fresh soak. Until
then, operators on slow or loaded hosts should raise `ring_size_kib`
explicitly.

The memory reading is a `PASS` under the pre-registered final-growth rule, but
RSS plateaued at 73,736 KB (+31 % over the 10 min baseline) for about two hours
before the planned restart reset it to 56,440 KB; the final value is 62,584 KB.
The last-12 h slope sub-criterion is not evaluable in a 6 h run, and the
printed −595.75 KB/h is a whole-run slope, not that sub-criterion.

The CPU criterion passed here at 14.28 % (rc.2 failed at 18.45 %), but the two
runs are not directly comparable: different kernel, different host, and this
host was shared. The driver runs the agent with `--debug`, so the measured
value includes per-event journal logging that the shipped `info` profile would
not perform. The pre-registered bound is applied to the measured value as-is;
the `PASS` is not a claim that every workload or host will stay under 15 %.

#### Evidence bundle

`warden-rc3-evidence/soak-short/` contains the frozen pre-registration
(`PLAN.md`, `PLAN.sha256`), the environment observations (`ENVIRONMENT.md`),
the exported raw artifacts (`guest/out/`: samples, events, journal, dmesg,
`RESULT.txt`), the analyzer re-run (`guest/RESULT.recheck.txt`, byte-identical
to `RESULT.txt`), guest identity and tool hashes, and the ring-size probe.
`analyze.py` prints a legacy `=== RC.2 SOAK RESULT ===` header; that is a static
string in the shared analyzer, explained in `ENVIRONMENT.md` §4. The pinned
artifact hash in `run.log`, `meta.txt` and every sample is `579f4436…` (rc.3).

### 3.3 RC.6 24-hour soak plan (historical pre-registration; rc.7 24 h soak NOT_RUN)

> **Release Candidate 7 boundary (2026-12-17):** the rc.7 object `5cec550c…`
> (artifact `a5c297e8…`, 2,063,088 bytes) has **not been requalified**. No soak
> has run on rc.7 and its 24 h soak is `NOT_RUN`; `RC6_SOAK_PLAN.md` remains the
> historical rc.6 pre-registration only and does not transfer to rc.7.

The rc.6 artifact `80828fb0…` (object `241dd44b…`) has **not** run a soak.
`docs/release/RC6_SOAK_PLAN.md` pre-registers the run before it starts: the
exact binary and tool SHA-256 values, the 24 h schedule, the unchanged
`RC2_SOAK_PLAN.md` §4 criteria, the resource bounds, and the evidence export.
Nothing in that plan relaxes the rc.2 CPU bound or the rc.3 ring-drop bound.

One deliberate difference from the rc.3 short soak is the ring size: rc.6
ships `[runtime] ring_size_kib = 4096` as the built-in default
(`DEFAULT_RING_KIB`), and the soak config uses the same value. The soak
therefore measures the shipping 4 MiB ring, not a raised probe setting. That
default is the remediation recommended after the rc.3 startup transient; it
does not retroactively pass the rc.3 run, which used the then-shipped 256 KiB
ring and lost 329 startup events.

The 24 h soak remains `NOT_RUN` until the operator executes the plan on a
dedicated server and returns the evidence bundle. This section records the
pre-registration only; it is not a result, and production remains
`NOT QUALIFIED`.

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
is `NOT_RUN` (§3.2). The current Release Candidate 7 object `5cec550c…` has not
been requalified and its 24 h soak is `NOT_RUN`. Production remains
`NOT QUALIFIED`, a production qualification blocker. No performance superiority
or capacity claim is made.

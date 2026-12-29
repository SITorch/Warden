# RC.13 24-hour soak plan (pre-registration)

status=`NOT_RUN — pre-registered before any rc.13 soak start; no rc.13 soak has been started; production NOT QUALIFIED`

This document fixes the workload, duration, acceptance criteria, tool hashes and
resource bounds **before** the rc.13 soak starts, on the candidate artifact and
object that rc.13 carries. It is required because `PRQ_07` says a soak that does
not define those things cannot produce a `PASS`, and because the earlier runs
and plans on other artifacts do not transfer:

- the rc.2 24 h run on `f170751f…` / object `1343ce72…` finished overall `FAIL`
  (`soak.cpu` mean 18.45 %, above the pre-registered 15 % bound);
- the rc.3 short run on `7dcb0d34…` / object `2a5b5dab…` was `PARTIAL` with a
  `soak.ring_drops` `FAIL` (329 startup events lost);
- the rc.5 70-minute smoke on `890af731…` / object `241dd44b…` was `PARTIAL`
  because 70 minutes cannot produce the 12-hour memory tail — and that artifact
  could not attach a cgroup egress hook at all;
- the rc.6, rc.7, rc.8 and rc.9 24 h soaks were `NOT_RUN` on their own
  artifacts (`80828fb0…` / `241dd44b…`, `a5c297e8…` / `5cec550c…`,
  `034c7517…` / `de280808…` and `93456cbe…` / `c050b2e6…`); their plans are
  historical pre-registrations only;
- the rc.12 24 h soak on `c71522d2…` / object `45d1cd2f…` was `NOT_RUN`
  (no rc.12 soak was started; its plan is preserved unchanged as
  `docs/release/RC12_SOAK_PLAN.md`); the rc.12 candidate and every rc.12
  statement apply only to rc.12 and do not transfer to rc.13;
- the rc.11 24 h soak on `aff6aafa…` / object `45d1cd2f…` was `NOT_RUN`
  (no rc.11 soak was started; its plan is preserved unchanged as
  `docs/release/RC11_SOAK_PLAN.md`); the rc.11 candidate and every rc.11
  statement apply only to rc.11 and do not transfer to rc.13;
- the rc.10 24 h soak on `9a08ad49…` / object `c050b2e6…` completed `FAIL`
  solely on `soak.memory` (+27.4 % vs the unchanged ≤25 % bound; the other 14
  criteria `PASS`, 1,441 samples, actual 86,499 s; full record in
  `docs/release/RC10_SOAK_PLAN.md` §11). rc.10 is frozen and that result does
  not transfer to rc.13.

This rc.13 candidate keeps the rc.12 `ProcessIdentityEngine` tombstone-debt
compaction fix for the root cause of the historical rc.10 `soak.memory`
growth (records table bounded under eviction churn; regression test
`records_table_stays_bounded_under_eviction_churn`), adds the professional
one-command installer, and leaves the embedded eBPF object and soak harness
criteria unchanged. **The acceptance criteria are unchanged**: `soak.memory`
keeps the ≤25 % growth bound and the ≤2 MiB/h last-12 h tail-slope bound.

## 1. Artifact under test

| Item | Value |
|---|---|
| Version | `0.1.0-rc.13` |
| Binary | `warden`, 11,535,288 bytes, SHA-256 `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)` |
| Build | Unpublished, unqualified portable candidate built once from the `0.1.0-rc.13` tree with Zig 0.14.1 targeting glibc 2.34 (`zig cc -target x86_64-linux-gnu.2.34`); highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage; not tagged, packaged, published or recorded as a qualification artifact |
| eBPF object | `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, 2,239,312 bytes, FNV-1a `83cad63398ba88b5`, source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`, 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, 30 BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield) / 6 cross-kernel ABI variants / 9 `fentry` trampolines |
| Ring buffer | 4 MiB: kernel `max_entries` 4 × 1024 × 1024 (`bpf/warden.bpf.c`) and `runtime.ring_size_kib = 4096` in the soak config |
| Version string | `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)` |

`run-soak.sh` aborts before starting if the staged binary's SHA-256 is not
`3e90970e…`, so a mistyped path cannot silently soak a different artifact. The
unpublished rc.13 portable candidate binary is the only artifact under this
plan: the historical rc.12 artifact `c71522d2…` / object `45d1cd2f…`, the
frozen rc.10 artifact `9a08ad49…` / object `c050b2e6…`, the frozen rc.9
artifact `93456cbe…` / object `c050b2e6…`, the frozen rc.8 artifact
`034c7517…` / object `de280808…`, and any other intermediate build or object
are excluded and must not be paired with this plan. **The rc.13 24 h soak is
`NOT_RUN`.** No rc.13 qualification campaign or soak has been executed; every
privileged rc.13 qualification row is `NOT_RUN` and production remains
`NOT QUALIFIED`.

## 2. Environment

| Item | Requirement |
|---|---|
| Host | A dedicated, disposable or easily rebuilt Linux server supplied by the operator; **not** an active or shared host and **not** the preserved historical soak VM `w-rc10-closeout-deb13` |
| Kernel | Linux `>= 5.14` (the project's supported floor). Record `uname -r` and `/etc/os-release` in the evidence |
| Userland | glibc `>= 2.34` (highest symbol version required by this portable candidate build); record `ldd --version` |
| Virtual hardware | At least 2 vCPU, 2 GiB RAM, 8 GiB free root disk; no other significant workload |
| Privilege | Root; the driver creates transient `warden-soak.service`, `warden-soak-sink.service` and `soak-workload.service` units and a `soak.slice` cgroup |
| Clock | NTP-synchronised; the analyzer reads absolute timestamps to bound the restart window |
| Network | Only loopback is used by the sink (`127.0.0.1:18080`). No external traffic and no real WardenCloud endpoint |

The soak service runs as root in this harness (no `User=` line), so the
clean-host `warden.service` operator path is not exercised by this in-harness
unit; that path has its own clean-host installer/operator row.

## 3. Tools (fixed before the run)

The staged files must match these SHA-256 values byte for byte. Any edit after
the run starts invalidates the run as a pre-registered soak.

| File | Guest path | SHA-256 |
|---|---|---|
| `scripts/soak/run-soak.sh` | `/usr/local/lib/warden-soak/run-soak.sh` | `4daeb8ee713055589ba92640c6d256dd3cb662c23e41a029044b98fd56fd0ebe` |
| `scripts/soak/analyze.py` | `/usr/local/lib/warden-soak/analyze.py` | `4d585567d232dc205bff438057471002328d39d5507e82ab70851635a8c0dc05` |
| `scripts/soak/workload.sh` | `/usr/local/lib/warden-soak/workload.sh` | `7a85d377a122207b00f0c5b40b3ca74e5e1416c6b9074b5fe7f5efca888e0f2a` |
| `scripts/soak/sink.py` | `/usr/local/lib/warden-soak/sink.py` | `a722d69efd7bba4863cc2f8dceb1d12c4d81cfd1b74e45dbe0c2f021b94ddc82` |
| `scripts/soak/soak.toml` | `/etc/warden-soak/soak.toml` | `349da53ef8232f2d27f8a8bcb8d2b8d916480266491385d74efdd1cdfbdd15de` |
| artifact | `/usr/local/bin/warden-soak` | `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a` |

`analyze.py` is post-run analysis only; it does not touch the running agent, the
workload or the raw samples. It is the rc.12 analyzer with only the rc.13
plan-reference comment updated (evaluation criteria unchanged). `run-soak.sh` is
the rc.12 driver repinned to the rc.13 artifact hash with updated comments; the
schedule and criteria are unchanged. The workload, sink and `soak.toml` are
byte-identical to the rc.6 pre-registration. No revision is expected during the
run. If a defect is found after the run, it must be recorded as a dated
deviation with the raw verdict preserved, exactly as `RC2_SOAK_PLAN.md` §7–8
records the rc.2 correction; thresholds are never changed to fit the data.

`soak.toml` is staged byte-identical: `mode = "observe"`, `arm = false`,
`[app] cgroup_contains = ["soak.slice"]`, all four `respond.kill_*` false,
`network_snapshot` and `net_volume` enabled, local cleartext bridge sink with a
64 MiB spool cap. Its `bridge.host` field is a label only and does not affect
any criterion.

## 4. Duration and schedule

| Item | Value |
|---|---|
| Planned duration | 24 h (86,400 s) |
| Sampling | every 60 s |
| Warm-up excluded from the memory baseline | 600 s |
| Sink outage | at 21,600 s (6 h), 300 s; sink stopped, then restarted |
| `SIGHUP` | at 43,200 s (12 h) |
| Planned graceful restart | at 43,320 s (12 h + 120 s) |
| End | graceful `SIGTERM`, then evidence export |

One 24 h run on one kernel yields one data point. It cannot prove absence of
slow leaks on other kernels or under other workloads.

## 5. Workload

Inside the throwaway `soak.slice` cgroup, for the whole run, approximately:

- 5 short shell execs per second (`bash -c 'exit 0'`);
- 20 file create/rename/chmod/delete operations per second;
- 10 loopback TCP connections per second (connect, close, port 22);
- 0.2 s pacing between loop iterations.

No privilege escalation, no external network traffic and no real malware. The
workload is the same `scripts/soak/workload.sh` used by the rc.2/rc.3 runs.

## 6. Acceptance criteria

Identical to `RC2_SOAK_PLAN.md` §4 — **no threshold is relaxed, added or
removed for rc.13**. `soak.cpu` keeps the 15 % mean / 40 % p95 bounds that the
rc.2 run failed, `soak.ring_drops` keeps the zero-drop bound that the rc.3 run
failed, and `soak.memory` keeps the ≤25 % growth / 2 MiB/h tail-slope bounds
that the rc.10 run failed. A repeat failure is a real `FAIL`, not a reason to
edit the plan.

Every criterion is evaluated from raw samples, journal lines and event records.
`PASS` requires the property to hold; missing evidence is `UNKNOWN`, never a
pass.

| ID | Criterion |
|---|---|
| `soak.samples` | at least 99% of the planned 1,440 samples exist, with no gap > 180 s |
| `soak.availability` | no sample shows the agent down outside the planned restart window (restart stop + 120 s) |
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

One recorded analyzer detail applies to `soak.availability`: `analyze.py` treats
the planned restart as tolerated from 10 s before the stop through 180 s after
the restart start, while this plan (like `RC2_SOAK_PLAN.md` §4) writes the bound
as stop + 120 s. The wider analyzer window is not a relaxation of the
pre-registered criterion: before the run is signed `PASS`, the operator must
confirm from `samples.csv` and `events.log` that no down sample lies between
120 s and 180 s after the restart start. If one does, `soak.availability` is
`FAIL` and the analyzer's `PASS` is not accepted.

## 7. Resource bounds

| Resource | Bound |
|---|---|
| Agent RSS | ≤ 256 MiB |
| Agent CPU | ≤ 15% of one vCPU on average |
| Spool | ≤ 64 MiB (configured cap); expected < 16 MiB during the 5 min outage |
| Disk growth | ≤ 1.5 GiB total (journal + spool) |
| Guest free space | ≥ 2 GiB remaining |

## 8. Deployment and run on the operator's server

Run as root on the dedicated server. Do not change any staged file or the plan
after the run starts.

1. Verify the artifact: `sha256sum /usr/local/bin/warden-soak` must print
   `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, and
   `/usr/local/bin/warden-soak --version` must print
   `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.
2. Stage the five tools from `scripts/soak/` at the paths in §3 and confirm
   their SHA-256 values.
3. Validate the config:
   `/usr/local/bin/warden-soak --check --strict --config /etc/warden-soak/soak.toml`
   must exit 0.
4. Start the driver:
   `nohup bash /usr/local/lib/warden-soak/run-soak.sh --duration 86400 >/root/rc13-soak-nohup.log 2>&1 &`
   (defaults already encode the schedule in §4; pass no other flags).
5. Let it run the full 24 h. Do not restart it, do not edit `soak.toml`, and do
   not delete `/var/lib/warden-soak/out`.
6. When `RESULT.txt` appears, export the evidence:
   `tar -C /var/lib/warden-soak/out -czf /root/rc13-soak-evidence.tgz .` plus
   `sha256sum /root/rc13-soak-evidence.tgz`, `uname -a`, `/etc/os-release`,
   `/usr/local/bin/warden-soak --version`, and the staged tool hashes.

The driver writes `samples.csv`, `events.log`, `run.log`, `warden-journal.log`,
`dmesg.log`, `df.txt`, `free.txt` and `RESULT.txt` under
`/var/lib/warden-soak/out`. A previous `out/` is moved aside, never merged.

## 9. Reporting

The result is reported per criterion and overall as `PASS`, `PARTIAL` or
`FAIL`. A run that is cut short, loses its samples, or cannot produce a
criterion's evidence is `PARTIAL` or `UNKNOWN`, never `PASS`. The report must
name the single kernel, the single host, the tool hashes in §3 and the synthetic
local sink. This plan pre-registers the rc.13 soak only: a `PASS` would qualify
the soak row for this candidate binary and object only, not any other
qualification row. Production remains `NOT QUALIFIED` regardless of the
outcome.

## 10. What this run cannot prove

- It is one kernel on one virtual host, in `observe` mode with `arm = false`;
  it does not qualify armed enforcement, containment, the kill responder, the
  clean-host service unit, the Phase 1c broker modes or the real WardenCloud
  path.
- The sink accepts every POST without validation; it is a test double, not a
  WardenCloud endpoint.
- Loopback traffic only; no host firewall or real external egress.
- It does not replace the 24 h real-environment false-positive measurement and
  the operational sign-off, which remain the operator's.
- The candidate binary is unpublished and unqualified, requires glibc `>= 2.34`,
  and a single-server soak does not transfer to any other artifact or object.

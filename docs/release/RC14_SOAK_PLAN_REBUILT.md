# RC.14 24-hour soak plan (rebuilt artifact pre-registration)

status=`PRE-REGISTERED — no rebuilt rc.14 qualification soak had been started when this plan was written; production NOT QUALIFIED`

This document fixes the workload, duration, acceptance criteria, tool hashes and
resource bounds **before** the rebuilt rc.14 artifact's 24-hour soak starts. It
re-registers the criteria for a new binary after a code fix changed the artifact
SHA-256, so the original `docs/release/RC14_SOAK_PLAN.md` remains historical and
applies only to artifact `8d7a2ddc…`. It is required because `PRQ_07` says a soak
that does not define those things cannot produce a `PASS`, and because earlier
runs and plans on other artifacts do not transfer:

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
- the rc.11, rc.12 and rc.13 24 h soaks were `NOT_RUN` on their own artifacts
  (`aff6aafa…`, `c71522d2…` and `3e90970e…`, all with object `45d1cd2f…`);
  their plans are preserved unchanged as `docs/release/RC11_SOAK_PLAN.md`,
  `docs/release/RC12_SOAK_PLAN.md` and `docs/release/RC13_SOAK_PLAN.md`; those
  candidates and every statement about them apply only to those releases and do
  not transfer to rc.14;
- the rc.10 24 h soak on `9a08ad49…` / object `c050b2e6…` completed `FAIL`
  solely on `soak.memory` (+27.4 % vs the unchanged ≤25 % bound; the other 14
  criteria `PASS`, 1,441 samples, actual 86,499 s; full record in
  `docs/release/RC10_SOAK_PLAN.md` §11). rc.10 is frozen and that result does
  not transfer to rc.14.

## 0. Why this artifact was rebuilt

The original rc.14 candidate (`8d7a2ddc…`) was pre-registered in
`docs/release/RC14_SOAK_PLAN.md` and its 24 h soak was started on a disposable
guest. That run was **ABORTED before completion** because the pre-registered
`soak.memory` bound (≤25 % growth after the 10 min warm-up) was already
violated: baseline 43,640 KB at 600 s and 65,472 KB final (+50.0 %), 706
samples, actual 42,300 s. Its raw partial evidence is preserved in
`evidence/rc14-soak-24h-aborted/` (untracked working evidence, not a
qualification record; no `RESULT.txt` was fabricated). The criteria, analyzer
logic, thresholds,
warm-up and workload were not changed.

Root-cause probes (short, non-qualification diagnostics only) showed two
contributors to the memory growth:

1. glibc dynamically raises its `M_MMAP_THRESHOLD` when a large `mmap`-backed
   block is freed. Process-identity hash tables and delivery bursts that were
   `mmap`-backed on first growth could then be allocated from the `brk` heap on
   later resizes and remain resident after replacement, so RSS stepped up even
   with flat live memory.
2. During the synthetic bridge outage the spool keeps queued `Record` bodies in
   memory (`Spool.queued`), and each serialized envelope `Vec<u8>` retained
   geometric capacity slack beyond its exact JSON length, adding several MiB of
   avoidable live heap at the outage peak.

The rebuilt candidate therefore adds:

- `tune_glibc_allocator()` at daemon startup: on `target_env = "gnu"`, pin
  `M_MMAP_THRESHOLD` and `M_TRIM_THRESHOLD` to 128 KiB so glibc does not raise
  the mmap threshold and large transient allocations are unmapped when freed;
- `trim_allocator()` / `libc::malloc_trim(0)` every 10 s in the event loop and
  on `SIGHUP`, returning free heap pages to the kernel;
- exact-sized spool record bodies (`Vec::shrink_to_fit` at enqueue/replay and
  when a record enters the spool queue), so queued outage bodies retain no
  capacity slack;
- regression tests `allocator_return_policy_is_configured_for_long_running_daemon`
  and `spooled_bodies_are_right_sized_for_bounded_outage_memory`.

The embedded eBPF object is unchanged (`78e64fe5…` / FNV-1a
`7cc7028511f5bce3`, 2,190,632 bytes). The rebuild changes the binary SHA-256, so
the earlier matrix evidence taken on `8d7a2ddc…` is historical for the rebuilt
artifact. The acceptance criteria are **unchanged**: `soak.memory` keeps the
≤25 % growth bound and the ≤2 MiB/h last-12 h tail-slope bound.

Short diagnostic probe runs (including any with `--duration 1500`) are not
qualification runs and cannot qualify the soak row. Only a complete run started
against this plan and this exact artifact produces the rc.14 soak result.

## 1. Artifact under test

| Item | Value |
|---|---|
| Version | `0.1.0-rc.14` |
| Binary | `warden`, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)` |
| Build | Unpublished, unqualified portable candidate built once from the `0.1.0-rc.14` tree with Zig 0.14.1 targeting glibc 2.34 (`zig cc -target x86_64-linux-gnu.2.34`); highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage; not tagged, packaged, published or recorded as a qualification artifact |
| eBPF object | `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, 2,190,632 bytes, FNV-1a `7cc7028511f5bce3`, source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`, 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, 30 BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield) / 6 cross-kernel ABI variants / 9 `fentry` trampolines / 42 maps including per-CPU array `egress_pkt_scratch` |
| Ring buffer | 4 MiB: kernel `max_entries` 4 × 1024 × 1024 (`bpf/warden.bpf.c`) and `runtime.ring_size_kib = 4096` in the soak config |
| Version string | `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)` |

`run-soak.sh` aborts before starting if the staged binary's SHA-256 is not
`71248152…`, so a mistyped path cannot silently soak a different artifact. The
unpublished rebuilt rc.14 portable candidate binary is the only artifact under
this plan: the aborted original artifact `8d7a2ddc…`, the superseded rc.14
artifact `25208d21…` / object `aa3449fd…`, the historical rc.13 artifact
`3e90970e…` / object `45d1cd2f…`, the frozen rc.10 artifact `9a08ad49…` /
object `c050b2e6…`, and any other intermediate build or object are excluded and
must not be paired with this plan. **At the time this plan is committed the
rebuilt rc.14 24 h soak is `NOT_RUN`.** Production remains `NOT QUALIFIED`
regardless of the outcome.

## 2. Environment

| Item | Requirement |
|---|---|
| Host | A fresh, disposable Linux guest (VM) created for this run and deleted after evidence export; **not** the working host, **not** an active or shared host, and **not** any protected VM (`w-rc10-closeout-deb13`, `w-build-rc3`, `wk-test-deb13`, `wk-test-2-deb13`, `w-rc11-qual-deb13`) |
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
| `scripts/soak/run-soak.sh` | `/usr/local/lib/warden-soak/run-soak.sh` | `58222ef97f0cd021b84e6773b5e161e8093b92b29b04194969bb7736d62904cd` |
| `scripts/soak/analyze.py` | `/usr/local/lib/warden-soak/analyze.py` | `b7fbc2c84091806f0efe86ae66ca0239f4b9f22e38b117dad524d5501816c251` |
| `scripts/soak/workload.sh` | `/usr/local/lib/warden-soak/workload.sh` | `7a85d377a122207b00f0c5b40b3ca74e5e1416c6b9074b5fe7f5efca888e0f2a` |
| `scripts/soak/sink.py` | `/usr/local/lib/warden-soak/sink.py` | `a722d69efd7bba4863cc2f8dceb1d12c4d81cfd1b74e45dbe0c2f021b94ddc82` |
| `scripts/soak/soak.toml` | `/etc/warden-soak/soak.toml` | `349da53ef8232f2d27f8a8bcb8d2b8d916480266491385d74efdd1cdfbdd15de` |
| artifact | `/usr/local/bin/warden-soak` | `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` |

`analyze.py` is post-run analysis only; it does not touch the running agent, the
workload or the raw samples. It is the historical analyzer with only the plan
reference in its docstring updated to this rebuilt pre-registration (evaluation
criteria and logic unchanged). `run-soak.sh` is the historical driver repinned
to the rebuilt rc.14 artifact hash with updated comments; the schedule and
criteria are unchanged. The workload, sink and `soak.toml` are byte-identical to
the rc.6 pre-registration. No revision is expected during the run. If a defect
is found after the run, it must be recorded as a dated deviation with the raw
verdict preserved, exactly as `RC2_SOAK_PLAN.md` §7–8 records the rc.2
correction; thresholds are never changed to fit the data.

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

Identical to `RC2_SOAK_PLAN.md` §4 and the original `RC14_SOAK_PLAN.md` §6 —
**no threshold is relaxed, added or removed for the rebuilt rc.14 artifact**.
`soak.cpu` keeps the 15 % mean / 40 % p95 bounds that the rc.2 run failed,
`soak.ring_drops` keeps the zero-drop bound that the rc.3 run failed, and
`soak.memory` keeps the ≤25 % growth / 2 MiB/h tail-slope bounds that the rc.10
and aborted original rc.14 runs failed. A repeat failure is a real `FAIL`, not a
reason to edit the plan.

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

## 8. Deployment and run on the disposable guest

Run as root on the fresh disposable guest. Do not change any staged file or the
plan after the run starts.

1. Verify the artifact: `sha256sum /usr/local/bin/warden-soak` must print
   `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, and
   `/usr/local/bin/warden-soak --version` must print
   `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`.
2. Stage the five tools from `scripts/soak/` at the paths in §3 and confirm
   their SHA-256 values.
3. Validate the config:
   `/usr/local/bin/warden-soak --check --strict --config /etc/warden-soak/soak.toml`
   must exit 0.
4. Start the driver:
   `nohup bash /usr/local/lib/warden-soak/run-soak.sh --duration 86400 >/root/rc14-soak-nohup.log 2>&1 &`
   (defaults already encode the schedule in §4; pass no other flags).
5. Let it run the full 24 h. Do not restart it, do not edit `soak.toml`, and do
   not delete `/var/lib/warden-soak/out`.
6. When `RESULT.txt` appears, export the evidence:
   `tar -C /var/lib/warden-soak/out -czf /root/rc14-soak-evidence.tgz .` plus
   `sha256sum /root/rc14-soak-evidence.tgz`, `uname -a`, `/etc/os-release`,
   `/usr/local/bin/warden-soak --version`, and the staged tool hashes.
7. Copy the evidence off the guest, then delete the disposable VM. Never modify
   frozen rc.10/rc.13 evidence directories.

The driver writes `samples.csv`, `events.log`, `run.log`, `warden-journal.log`,
`dmesg.log`, `df.txt`, `free.txt` and `RESULT.txt` under
`/var/lib/warden-soak/out`. A previous `out/` is moved aside, never merged.

## 9. Reporting

The result is reported per criterion and overall as `PASS`, `PARTIAL` or `FAIL`.
A run that is cut short, loses its samples, or cannot produce a criterion's
evidence is `PARTIAL` or `UNKNOWN`, never `PASS`. The report must name the
single kernel, the single host, the tool hashes in §3 and the synthetic local
sink. This plan pre-registers the rebuilt rc.14 soak only: a `PASS` would qualify
the soak row for this candidate binary and object only, not any other
qualification row. Production remains `NOT QUALIFIED` regardless of the outcome.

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

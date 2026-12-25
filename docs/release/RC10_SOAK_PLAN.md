# RC.10 24-hour soak plan (pre-registration)

status=`COMPLETED — FAIL (soak.memory only); pre-registration unchanged; soak ran 2026-12-23T22:43:37Z (UTC sampling epoch 2026-12-23T22:44:14Z) to planned end 2026-12-24T22:44:14Z (actual 86,499 s, 1,441 samples); 14 of 15 criteria PASS, 1 FAIL; raw evidence exported under evidence/rc10-qualification-campaign/rc10-soak-24h/result/; rc.10 frozen, unqualified; production NOT QUALIFIED`

> **Run status (UTC 2026-12-25):** the pre-registered run started on the
> staged artifact/tools below inside the disposable Debian 13 VM
> `w-rc10-closeout-deb13` at `2026-12-23T22:43:37Z` (sampling epoch 0
> `2026-12-23T22:44:14Z`, planned 86,400 s end `2026-12-24T22:44:14Z`).
> All six SHA-256 values in §3 matched byte for byte and
> `warden-soak --config /etc/warden-soak/soak.toml --check --strict` exited 0.
> Start evidence is archived under
> `evidence/rc10-qualification-campaign/rc10-soak-24h/start/`; the progress-only
> snapshot at `2026-12-23T22:53Z` is not a result.
>
> The run completed and the raw output was exported read-only to
> `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`
> (`SHA256SUMS.txt` verified; `RESULT.txt` SHA-256
> `972df9b48a65a25e3c1266a108cbb13f31e36f76145dc2f1076c999902a67f3a`,
> `samples.csv` `270e6ebc1b8c1411952746a07db52c39c264eaa927566249a839158713fd9f29`).
> Analyzer verdict: **`OVERALL: FAIL`**, solely because **`soak.memory` grew
> +27.4%** (baseline 56,484 KB → final 71,964 KB; max 73,184 KB; tail slope
> 478.28 KB/h) against the unchanged **≤25%** bound; the other **14 criteria
> PASS**. The raw `RESULT.txt` still prints the shared analyzer's legacy
> `=== RC.2 SOAK RESULT ===` header; that is a cosmetic label only and the raw
> file was not edited. The pre-registration criteria below were not changed
> after the run started, no threshold was relaxed, and no result is promoted.
> See §11 for the full per-criterion result and freeze statement.

This document fixes the workload, duration, acceptance criteria, tool hashes and
resource bounds **before** the rc.10 soak starts, on the candidate artifact and
object that rc.10 carries. It is required because `PRQ_07` says a soak that does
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
  historical pre-registrations only. The rc.8 guest-kernel rows and the rc.9
  campaign evidence do not include or imply any soak result and do not transfer
  to rc.10.

## 1. Artifact under test

| Item | Value |
|---|---|
| Version | `0.1.0-rc.10` |
| Binary | `warden`, 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)` |
| Build | Unpublished, unqualified portable candidate built once from the `0.1.0-rc.10` tree with Zig targeting glibc 2.34 (`zig cc -target x86_64-linux-gnu.2.34`); highest required symbol `GLIBC_2.34`; no `libssl`/`libcrypto` linkage; not tagged, packaged, published or recorded as a qualification artifact |
| eBPF object | `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, 2,249,120 bytes, FNV-1a `c05189a4cf75ef6d`, source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`, 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, 30 BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield) / 6 cross-kernel ABI variants / 9 `fentry` trampolines |
| Ring buffer | 4 MiB: kernel `max_entries` 4 × 1024 × 1024 (`bpf/warden.bpf.c`) and `runtime.ring_size_kib = 4096` in the soak config |
| Version string | `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)` |

`run-soak.sh` aborts before starting if the staged binary's SHA-256 is not
`9a08ad49…`, so a mistyped path cannot silently soak a different artifact. The
unpublished rc.10 portable candidate binary is the only artifact under this
plan: the frozen rc.9 artifact `93456cbe…` / object `c050b2e6…`, the frozen rc.8
artifact `034c7517…` / object `de280808…`, the rc.10 host build requiring
`GLIBC_2.39` (not an acceptable portable artifact), and any other intermediate
build or object are excluded and must not be paired with this plan. **At
pre-registration the rc.10 24 h soak was `NOT_RUN`.** It ran from
2026-12-23T22:43:37Z to the planned 2026-12-24T22:44:14Z end and completed
**`FAIL`** solely on `soak.memory` (§11); production remains `NOT QUALIFIED`.

## 2. Environment

| Item | Requirement |
|---|---|
| Host | A dedicated, disposable or easily rebuilt Linux server supplied by the operator; **not** an active or shared host |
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
| `scripts/soak/run-soak.sh` | `/usr/local/lib/warden-soak/run-soak.sh` | `1dc3dc150216e738b3c666eac47ac7b0a4608697f2043f53c734ac2ff029cf9e` |
| `scripts/soak/analyze.py` | `/usr/local/lib/warden-soak/analyze.py` | `3a4475ebab894b9f4211dcf5eef722ff966a743be975e5084be8ad14417747e4` |
| `scripts/soak/workload.sh` | `/usr/local/lib/warden-soak/workload.sh` | `7a85d377a122207b00f0c5b40b3ca74e5e1416c6b9074b5fe7f5efca888e0f2a` |
| `scripts/soak/sink.py` | `/usr/local/lib/warden-soak/sink.py` | `a722d69efd7bba4863cc2f8dceb1d12c4d81cfd1b74e45dbe0c2f021b94ddc82` |
| `scripts/soak/soak.toml` | `/etc/warden-soak/soak.toml` | `349da53ef8232f2d27f8a8bcb8d2b8d916480266491385d74efdd1cdfbdd15de` |
| artifact | `/usr/local/bin/warden-soak` | `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` |

`analyze.py` is post-run analysis only; it does not touch the running agent, the
workload or the raw samples. It is the rc.9 analyzer with only the rc.10
plan-reference comment updated (evaluation criteria unchanged). `run-soak.sh` is
the rc.9 driver repinned to the rc.10 artifact hash with updated comments; the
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
removed for rc.10**. `soak.cpu` keeps the 15 % mean / 40 % p95 bounds that the
rc.2 run failed, and `soak.ring_drops` keeps the zero-drop bound that the rc.3
run failed. A repeat failure is a real `FAIL`, not a reason to edit the plan.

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
   `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, and
   `/usr/local/bin/warden-soak --version` must print
   `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`.
2. Stage the five tools from `scripts/soak/` at the paths in §3 and confirm
   their SHA-256 values.
3. Validate the config:
   `/usr/local/bin/warden-soak --check --strict --config /etc/warden-soak/soak.toml`
   must exit 0.
4. Start the driver:
   `nohup bash /usr/local/lib/warden-soak/run-soak.sh --duration 86400 >/root/rc10-soak-nohup.log 2>&1 &`
   (defaults already encode the schedule in §4; pass no other flags).
5. Let it run the full 24 h. Do not restart it, do not edit `soak.toml`, and do
   not delete `/var/lib/warden-soak/out`.
6. When `RESULT.txt` appears, export the evidence:
   `tar -C /var/lib/warden-soak/out -czf /root/rc10-soak-evidence.tgz .` plus
   `sha256sum /root/rc10-soak-evidence.tgz`, `uname -a`, `/etc/os-release`,
   `/usr/local/bin/warden-soak --version`, and the staged tool hashes.

The driver writes `samples.csv`, `events.log`, `run.log`, `warden-journal.log`,
`dmesg.log`, `df.txt`, `free.txt` and `RESULT.txt` under
`/var/lib/warden-soak/out`. A previous `out/` is moved aside, never merged.

## 9. Reporting

The result is reported per criterion and overall as `PASS`, `PARTIAL` or
`FAIL`. A run that is cut short, loses its samples, or cannot produce a
criterion's evidence is `PARTIAL` or `UNKNOWN`, never `PASS`. The report must
name the single kernel, the single host, the tool hashes in §3 and the synthetic
local sink. This plan pre-registers the rc.10 soak only: a `PASS` would qualify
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

## 11. Post-run result and rc.10 freeze statement (2026-12-25)

**Result: `OVERALL: FAIL` on this exact rc.10 artifact/object.** The
pre-registered run completed on one Debian 13 disposable VM guest
(`w-rc10-closeout-deb13`, kernel `6.12.122+deb13-amd64`, Debian 13.8) with the
staged tool hashes unchanged: planned duration 86,400 s, actual
`actual_duration_s=86499`, sample interval 60 s, 1,441 samples, 600 s warm-up,
final free disk 7,332 MiB. Analyzer verdict `OVERALL: FAIL`; raw evidence under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/` (16 files,
`SHA256SUMS.txt` verified, 464 KiB; full 398,470,157-byte journal not
committed, SHA-256 `a7e4f089f5017fc7733986900ccdf16248e9ef9dc33f419447b6f441bec1dac7`
recorded in `export-environment.txt`).

| ID | Classification | Observed |
|---|---|---|
| `soak.samples` | `PASS` | 1,441 samples of ~1,440; max gap 61 s |
| `soak.availability` | `PASS` | no unplanned downtime samples |
| `soak.memory` | **`FAIL`** | baseline 56,484 KB → final 71,964 KB (**+27.4%** vs unchanged ≤25% bound), max 73,184 KB, tail slope 478.28 KB/h (vs ≤2,048 KB/h) |
| `soak.fds` | `PASS` | baseline 181, max 182, final 180 |
| `soak.threads` | `PASS` | baseline 4, max 4 |
| `soak.cpu` | `PASS` | mean 10.53% of one vCPU, p95 14.48% |
| `soak.ring_drops` | `PASS` | max dropped since start 0; `DROPPED` line False |
| `soak.bridge_lost` | `PASS` | no loss line and 0 `LOST` in every shutdown summary |
| `soak.delivery` | `PASS` | 375,160 delivered of 375,160 (100.00%), `pending_on_disk 0`, final spool 0 B, exit status 0 |
| `soak.outage_recovery` | `PASS` | spool peak 3,341,581 B; drained and delivery resumed 59 s after the sink returned |
| `soak.restart` | `PASS` | stop 21.96 s, startup 10.08 s, PID 3204 → 1220561, spool drained=True |
| `soak.sighup` | `PASS` | PID 3204 → 3204, up for 115 s after (1 sample) |
| `soak.disk` | `PASS` | free 7,332 MiB, journal 389,131 KiB, peak spool 3,263 KiB |
| `soak.kernel` | `PASS` | no OOM/verifier/lockup line in 2 captured kernel-log lines |
| `soak.liveness` | `PASS` | accepted 357,718 → 373,554 in the final hour |

The 14 other criteria `PASS`; **`soak.memory` is the sole `FAIL`** and makes the
overall soak `FAIL` under the pre-registered criteria. No threshold, criterion,
analyzer, tool, artifact, object or SBOM byte was changed after the run
started. The raw `RESULT.txt` retains the shared analyzer's legacy
`=== RC.2 SOAK RESULT ===` header; this stale static label is cosmetic and was
not edited. The soak is one kernel, one virtual host and one local synthetic
sink; it does not qualify production, armed enforcement, real-environment
false-positive/availability or any other row.

**rc.10 freeze statement.** `v0.1.0-rc.10` is frozen with its 24 h soak result
`FAIL` and remains unpublished, untagged and **`NOT QUALIFIED`**: artifact
SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`,
embedded object SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, SBOM
SHA-256 `dbdea939e37899cebb16cca7c1093d6e2114e01fa2ac475d4eae7610df3d5b1b`.
Do not rebuild, retag or publish rc.10; any memory-growth remediation belongs
to a separately scoped successor candidate with fresh pre-registration and
requalification.

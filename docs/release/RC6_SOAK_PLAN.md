# RC.6 24-hour soak plan (pre-registration)

status=`PLANNED — criteria fixed before the run; results appended only after the run`

This document fixes the workload, duration, acceptance criteria, tool hashes and
resource bounds **before** the rc.6 soak starts, on the artifact that rc.6
actually ships. It is required because `PRQ_07` says a soak that does not define
those things cannot produce a `PASS`, and because the earlier runs on other
artifacts do not transfer:

- the rc.2 24 h run on `f170751f…` / object `1343ce72…` finished overall `FAIL`
  (`soak.cpu` mean 18.45 %, above the pre-registered 15 % bound);
- the rc.3 short run on `7dcb0d34…` / object `2a5b5dab…` was `PARTIAL` with a
  `soak.ring_drops` `FAIL` (329 startup events lost);
- the rc.5 70-minute smoke on `890af731…` / object `241dd44b…` was `PARTIAL`
  because 70 minutes cannot produce the 12-hour memory tail — and that artifact
  could not attach a cgroup egress hook at all.

## 1. Artifact under test

| Item | Value |
|---|---|
| Version | `0.1.0-rc.6` |
| Binary | `warden`, 8,731,536 bytes, SHA-256 `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b` |
| ABI floor | `GLIBC_2.34`, built from commit `97e8c6c` in an Ubuntu 22.04.5 container |
| eBPF object | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0`, 1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries |
| Ring buffer | 4 MiB: kernel `max_entries` 4 × 1024 × 1024 (`bpf/warden.bpf.c`) and `runtime.ring_size_kib = 4096` in the soak config |
| Version string | `warden 0.1.0-rc.6 — eBPF object 1744440 bytes (fnv-1a 242f69259ab6f9b3)` |

`run-soak.sh` aborts before starting if the staged binary's SHA-256 is not
`80828fb0…`, so a mistyped path cannot silently soak a different artifact.

## 2. Environment

| Item | Requirement |
|---|---|
| Host | A dedicated, disposable or easily rebuilt Linux server supplied by the operator; **not** an active or shared host and **not** the 26.04.1 bare host that already ran the compatibility row (`7.0.0-15-generic`) |
| Kernel | Linux `>= 5.14` (the project's supported floor). Record `uname -r` and `/etc/os-release` in the evidence |
| Virtual hardware | At least 2 vCPU, 2 GiB RAM, 8 GiB free root disk; no other significant workload |
| Privilege | Root; the driver creates transient `warden-soak.service`, `warden-soak-sink.service` and `soak-workload.service` units and a `soak.slice` cgroup |
| Clock | NTP-synchronised; the analyzer reads absolute timestamps to bound the restart window |
| Network | Only loopback is used by the sink (`127.0.0.1:18080`). No external traffic and no real WardenCloud endpoint |

The soak service runs as root in this harness (no `User=` line), so the separate
clean-host `tracefs` failure recorded in `PRQ_08` §9 does not block this run;
that failure is about the shipped `User=warden` unit and remains a release
blocker in its own row.

## 3. Tools (fixed before the run)

The staged files must match these SHA-256 values byte for byte. Any edit after
the run starts invalidates the run as a pre-registered soaks.

| File | Guest path | SHA-256 |
|---|---|---|
| `scripts/soak/run-soak.sh` | `/usr/local/lib/warden-soak/run-soak.sh` | `3ec1b9954f746fd186d81eb2e85af261e5a39ef1cdc913e923abdb72a9d24e1d` |
| `scripts/soak/analyze.py` | `/usr/local/lib/warden-soak/analyze.py` | `2ddc650dbb5beeacfa073733738eb4c9b6eabc871efa4f140e73f42979c213bd` |
| `scripts/soak/workload.sh` | `/usr/local/lib/warden-soak/workload.sh` | `7a85d377a122207b00f0c5b40b3ca74e5e1416c6b9074b5fe7f5efca888e0f2a` |
| `scripts/soak/sink.py` | `/usr/local/lib/warden-soak/sink.py` | `a722d69efd7bba4863cc2f8dceb1d12c4d81cfd1b74e45dbe0c2f021b94ddc82` |
| `scripts/soak/soak.toml` | `/etc/warden-soak/soak.toml` | `349da53ef8232f2d27f8a8bcb8d2b8d916480266491385d74efdd1cdfbdd15de` |
| artifact | `/usr/local/bin/warden-soak` | `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b` |

`analyze.py` is post-run analysis only; it does not touch the running agent, the
workload or the raw samples. It is the corrected rc.2 analyzer
(`2cc11d32…` content) plus comment-only changes; it drops impossible CPU
samples, treats an empty kernel-log capture as `UNKNOWN`, and anchors the
shutdown-summary search on the `bridge:` total. No revision is expected during
the run. If a defect is found after the run, it must be recorded as a dated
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
removed for rc.6**. `soak.cpu` keeps the 15 % mean / 40 % p95 bounds that the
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
   `80828fb0…`, and `/usr/local/bin/warden-soak --version` must print
   `0.1.0-rc.6` with object `1744440 bytes (fnv-1a 242f69259ab6f9b3)`.
2. Stage the five tools from `scripts/soak/` at the paths in §3 and confirm
   their SHA-256 values.
3. Validate the config:
   `/usr/local/bin/warden-soak --check --strict --config /etc/warden-soak/soak.toml`
   must exit 0.
4. Start the driver:
   `nohup bash /usr/local/lib/warden-soak/run-soak.sh --duration 86400 >/root/rc6-soak-nohup.log 2>&1 &`
   (defaults already encode the schedule in §4; pass no other flags).
5. Let it run the full 24 h. Do not restart it, do not edit `soak.toml`, and do
   not delete `/var/lib/warden-soak/out`.
6. When `RESULT.txt` appears, export the evidence:
   `tar -C /var/lib/warden-soak/out -czf /root/rc6-soak-evidence.tgz .` plus
   `sha256sum /root/rc6-soak-evidence.tgz`, `uname -a`, `/etc/os-release`,
   `/usr/local/bin/warden-soak --version`, and the staged tool hashes.

The driver writes `samples.csv`, `events.log`, `run.log`, `warden-journal.log`,
`dmesg.log`, `df.txt`, `free.txt` and `RESULT.txt` under
`/var/lib/warden-soak/out`. A previous `out/` is moved aside, never merged.

## 9. Reporting

The result is reported per criterion and overall as `PASS`, `PARTIAL` or
`FAIL`. A run that is cut short, loses its samples, or cannot produce a
criterion's evidence is `PARTIAL` or `UNKNOWN`, never `PASS`. The report must
name the single kernel, the single host, the tool hashes in §3 and the synthetic
local sink. Production remains `NOT QUALIFIED` regardless of the outcome.

## 10. What this run cannot prove

- It is one kernel on one virtual host, in `observe` mode with `arm = false`;
  it does not qualify armed enforcement, containment, the kill responder, the
  clean-host service unit or the real WardenCloud path.
- The sink accepts every POST without validation; it is a test double, not a
  WardenCloud endpoint.
- Loopback traffic only; no host firewall or real external egress.
- It does not replace the 24 h real-environment false-positive measurement and
  the operational sign-off, which remain the operator's.

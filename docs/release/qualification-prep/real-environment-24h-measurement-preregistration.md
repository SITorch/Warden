# Preparation — 24 h real-environment false-positive and availability measurement (pre-registration)

status=`NOT_RUN — pre-registration draft; no authorized real host, baseline or window; no measurement started`

> **Authorization gate.** This measurement is independent of the synthetic
> 24 h soak (which completed `PASS` 15/15 on the current artifact on a
> disposable VM, synthetic only) and of the WardenCloud/SENTINEL delivery test.
> It may start only on
> an explicitly authorized real host after every mandatory pre-start field in §3
> is filled and signed. Do not touch historical soak VM `w-rc10-closeout-deb13`.
> If access becomes available, start this measurement in parallel on its own
> authorized host; the row stays `NOT_RUN` until the full 24 h window completes
> and is analyzed.

## 1. Objective and non-claims

Measure, on one authorized real host under its normal workload for a continuous
24 h (86,400 s) window:

1. the rate of **confirmed false-positive findings** emitted by Warden in
   safe/observe posture against real benign activity; and
2. **availability and telemetry completeness** of the Warden agent/sensor
   (process up-time, sensor attachment, one-minute health samples, drop counters).

This is **not** the synthetic soak (which completed `PASS` 15/15 on the current
artifact on a disposable VM; synthetic only, see
[`RC14_SOAK_RESULT.md`](../RC14_SOAK_RESULT.md)),
**not** a live attack-detection/recall test, **not** a production
WardenCloud/SENTINEL delivery run, and **not** an official Phase 4
TP/FN/TN/FP adjudication. Real-environment results do not transfer to another
artifact/object or host class. No real-environment false-positive or
availability claim exists today, and the completed synthetic soak does not
provide one.

## 2. Candidate identity (must be verified before start and after stop)

| Item | Required value |
|---|---|
| Candidate | `0.1.0-rc.14` (unpublished, unqualified source candidate) |
| Binary | 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` (portable build with Zig 0.14.1 targeting glibc 2.34; highest required symbol `GLIBC_2.34`) |
| eBPF object | 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3` |
| Source digest | `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` |
| SBOM | SHA-256 `ead2d1b8ba301198fdcbde031dd796f987b37f1e9c98430437b9d9f89a65d01b` |
| Version output | `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)` |

Do not rebuild, run `make bpf`, or run `scripts/sync_provenance.py`; preserve
artifact/object/SBOM bytes. Any identity difference invalidates the run.

## 3. Mandatory pre-start fields (complete and sign before epoch 0)

A blank field blocks the run. Fields marked **threshold** must be fixed before
the first sample and never tuned after seeing data.

| ID | Field | Value (write before start) |
|---|---|---|
| R1 | Written host-owner authorization: host, purpose, observation-only scope, approved window, permitted log access | |
| R2 | Host identity and role: hostname/asset label (public evidence redacted), owner, why it is non-critical or has out-of-band recovery, OS/kernel/`ldd --version`, CPU/RAM/disk | |
| R3 | Exposure window: planned UTC start (epoch 0) and end (epoch 0 + 86,400 s) | |
| R4 | Expected normal workload and baseline: running services/apps/cgroups, users, expected network activity, any scheduled maintenance/reboots inside the window | |
| R5 | Baseline snapshot method: package list, systemd units, `ss`/conntrack baseline, host change log owner | |
| R6 | Config approval: exact config hash and redacted config; `mode = "observe"`, `arm = false`, no responders/containment, external `[bridge]`/`[heartbeat]`/`[cloud_control]` disabled unless separately authorized | |
| R7 | Independent measurement channel: how health/one-minute samples, journal findings and resource data are collected off the Warden process (pull script/systemd/journald/syslog); sampling interval fixed at 60 s | |
| R8 | Alert adjudication owner: named host owner/reviewer who will classify every emitted finding against the change log; independence/conflict statement | |
| R9 | Data-handling: classification, storage location, retention/deletion date, who may view raw logs, public redaction rules | |
| R10 | Stop/rollback: safe stop, removal/revert, out-of-band access path, emergency contact | |
| R11 | **Threshold:** maximum confirmed false-positive findings in 24 h for PASS, or explicit `MEASUREMENT_ONLY` (no PASS gate) — choose before start | |
| R12 | **Threshold:** minimum daemon availability % and minimum 60 s sample completeness %, maximum unplanned restarts (proposed defaults pending approval: ≥ 99.5 % availability, ≥ 99.0 % sample completeness, 0 unplanned restarts) | |
| R13 | First-sample and end-sample timestamps, operator name, signature/date (UTC) | |

## 4. Measurement definitions (fixed before start)

- **Scheduled exposure:** exactly 86,400 s from the recorded epoch 0, sampled
  every 60 s (1,440 expected nominal sample slots). Warm-up is not discarded for
  availability; if startup is excluded from a secondary metric it must be
  reported separately with the full-period value retained.
- **Daemon availability:** seconds the Warden service process is active and
  able to run during scheduled exposure ÷ 86,400 s. Any unplanned exit,
  restart, wedge or inability to attach required sensors is counted as
  unavailability and logged with timestamps and cause. Planned maintenance
  declared in R4 is reported separately, not hidden.
- **Telemetry completeness:** received valid 60 s samples ÷ 1,440 expected
  slots; also report gaps, ring/event drop counters, sensor attachment state
  and startup drops separately from downtime.
- **False-positive finding:** an emitted finding in the window that the R8
  reviewer confirms does not correspond to malicious/unauthorized activity in
  the host change log, using the host's normal workload and R4 as benign ground
  truth. Report:
  - every emitted finding and severity (`event_type`, `reason`, `action`);
  - alert-level confirmed FP count and per-hour rate;
  - episode-level count using the fixed grouping rule: same
    `(event_type, reason, actor identity)` within 300 s = one episode;
  - proportion of emitted findings adjudicated FP with exact numerator and
    denominator (Wilson 95 % interval when denominator > 0);
  - any finding whose classification is disputed or unknown as **unresolved**,
    not silently as TP or FP.
- **False-negative/attack detection:** not measured; no attack traffic is
  injected in this real-environment run. Real benign activity that resembles an
  attack is adjudicated by the host owner with evidence; no synthetic attack is
  added to inflate exposure.

## 5. Procedure

1. **Authorize and freeze (before epoch 0):** complete §3, record artifact and
   config hashes, confirm the frozen bytes and the soak VM is untouched, create
   a controlled evidence directory, and start an independent clock/timestamp
   log. Agree the change log (R5).
2. **Install safely on the authorized host:** install the candidate binary and
   configuration through the approved mechanism; run `warden --config <file>
   --check --strict`, then start under the normal service manager. Record
   startup output and confirm `observe`/unarmed posture and which sensors
   attached.
3. **Start exposure at epoch 0:** begin independent 60 s sampling (health,
   process state, sensor/map state, drop counters) and journal/alert capture.
   Record every operator action and host change in the change log with UTC time.
4. **Monitor without intervening:** do not tune policy, restart, or alter the
   host unless reacting to an emergency under R10; any unplanned intervention is
   recorded and handled by the validity rules. Do not test attacks or use
   production WardenCloud/SENTINEL unless separately authorized under the
   [production delivery runbook](./production-wardencloud-sentinel-delivery.md).
5. **End at epoch 0 + 86,400 s:** stop sampling at the fixed end, export all
   evidence, verify artifact/object/config hashes and host state, and capture
   the final service/drop/health summary before cleanup or retention per R9/R10.
6. **Adjudicate and report:** R8 reviews every emitted finding with the change
   log without editing raw data; compute the metrics in §4, state all
   limitations, deviations and missing samples, and record a disposition in a
   separate signed measurement report. Do not publish raw host data.

## 6. Pass, fail, partial and invalid-run rules

- **PASS (measurement disposition only):** full 86,400 s exposure executed
  inside the authorized window on the pinned artifact/object; all §3 fields
  completed pre-start; thresholds R11/R12 met (if R11 is `MEASUREMENT_ONLY`, the
  result is **no PASS disposition** and is reported as measurements only);
  identity verified; no unresolved validity defect; every emitted finding
  adjudicated or explicitly listed as unresolved with reason.
- **FAIL:** full window completed but a pre-registered threshold R11 or R12 is
  breached, or required sensor/telemetry function failed while the process was
  expected to be available.
- **PARTIAL / INSUFFICIENT:** exposure shorter than 86,400 s without a valid
  reason, significant sample loss, or unclassifiable findings that prevent the
  pre-registered metric from being computed. Never round `PARTIAL` up to `PASS`.
- **INVALID RUN:** wrong artifact/object or config, unauthorized host or
  telemetry access, unrecorded workload/config changes, clock manipulation,
  evidence tampering, privacy/credential exposure, or any touch of the soak VM.
  Preserve raw evidence, mark invalid, rerun a fresh pre-registered 24 h window.
- If the host reboots or Warden crashes, let the pre-registered measurement
  rules decide the outcome; do not silently restart the 24 h clock or discard
  the failed interval. A rerun requires a new pre-registered window and must
  retain the earlier failed/partial record.

## 7. Evidence and privacy requirements

Store raw findings/journal/health data and the change log in the approved
controlled location (R9); raw logs contain command lines and paths and are
sensitive. Record authorization, hashes, commands, timestamps, event counts,
per-finding adjudication table and metric calculations. Public reporting is a
redacted summary only: no hostnames/IPs/user names/sensitive paths/command lines,
no credentials, no raw logs; retain an evidence index with SHA-256 and
retention date. Never commit raw generated evidence or permission-denied files.

## 8. Status boundary

This is a **pre-registration draft**, not an executed measurement. No
authorized real host, baseline, threshold or exposure window has been supplied;
the **24 h real-environment false-positive/availability measurement** row
remains `NOT_RUN`, and production remains **`NOT QUALIFIED`**.

# WARDEN `v0.1.0-rc.10` — Test & Qualification Evidence

status=`NOT_QUALIFIED — bounded test and qualification evidence only; production qualification not achieved`

This document summarizes the test, qualification, and soak evidence recorded for
the frozen `v0.1.0-rc.10` candidate. It is a navigational summary, not a new
qualification authority: the controlling matrices, raw records, and limitation
statements remain in the linked source documents and raw evidence directories.

**The rc.10 object has not been requalified as a whole. Production qualification
remains `NOT QUALIFIED`.**

## 1. Candidate identity

| Item | Value |
| :--- | :--- |
| Version | `0.1.0-rc.10` — unpublished, untagged, unqualified source candidate; no rc.10 tag, package, or qualification record is claimed |
| Portable candidate binary | `target/release/warden` — 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`; built once with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`), no `libssl`/`libcrypto` linkage; reports `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)` |
| Embedded eBPF object | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; 84 program sections / 90 program entries / 75 logical programs (32 observational, 6 `fexit` counters, 30 BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield), plus 6 cross-kernel ABI variants and 9 `fentry` trampolines |
| Provenance stamp | `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; object bytes unchanged from rc.9 |
| Disposition | Frozen and unqualified; production remains **`NOT QUALIFIED`** |

## 2. Executed evidence

All rows below were executed on the exact rc.10 artifact/object identified
above, unless a row explicitly records a preserved failed attempt or a bounded
condition. `NOT_RUN`, `BLOCKED`, `SKIPPED`, and `PARTIAL` are never counted as
`PASS`.

| Row | Result | Bounds and evidence |
| :--- | :--- | :--- |
| Five guest-kernel rows (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04) | **`PASS`** — 253 PASS / 0 FAIL / 0 BLOCKED per guest; 1,265 PASS total | All 30 BPF-LSM hooks attached on each kernel. One explicit containment-armed `lsm/socket_create` check per guest is `NOT_RUN` and not counted as `PASS`. Evidence: `evidence/rc10-kernel-matrix/w-rc10v1-deb12`, `w-rc10v1-deb13`, `w-rc10v1-rocky9`, `w-rc10v1-ubu22`, `w-rc10v1-ubu24`; total in [`TOTALS.txt`](../../evidence/rc10-kernel-matrix/TOTALS.txt) |
| Standalone exhaustive egress matrix | **`PASS`** — 96/96 | Debian 13 guest; bounded to cgroup egress hooks. Evidence: `evidence/rc10-kernel-matrix/standalone-egress-deb13/` |
| Standalone kill-responder edge matrix | **`PASS`** — 49/49 | Debian 13 guest; bounded to the userspace responder. Evidence: `evidence/rc10-kernel-matrix/standalone-kill-responder-deb13/` |
| Bare-host qualification row | **`PASS`** — 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED | Debian 13 VM kernel `6.12.122+deb13-amd64`; host config unchanged. Evidence: `evidence/rc10-kernel-matrix/bare-host-rc10/` |
| Clean-host installer/operator row | **`PASS`** — 84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED | Fresh Debian 13 VM; preboot 61 + postboot 23 across reboot boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`. Evidence: `evidence/rc10-kernel-matrix/clean-host-rc10/` |
| Qualification campaign Phase 1 — live WardenCloud E2E | **`PASS`** — 3/3 runtime tests, rc=0 | One disposable Debian 13 VM (`w-rc10v1-deb13`); qualification-harness evidence against the local WardenCloud binary, not production delivery. Evidence: `evidence/rc10-qualification-campaign/phase1-e2e/` |
| Qualification campaign Phase 2 — containment | Final **`PASS`** — 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note | Original `PARTIAL` (156 PASS / 0 FAIL / 4 BLOCKED) retained. Harness-only [`AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md`](../../evidence/rc10-qualification-campaign/AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md); retained note: cloud `contained` flag remains true after local deadline auto-lift until `lift_containment`. Bounded to one disposable Debian 13 VM and local loopback fixture. Evidence: `evidence/rc10-qualification-campaign/phase2-containment/` and `phase2-containment-closeout/` |
| Qualification campaign Phase 3 — remote actions | Final **`PASS`** — 51 PASS / 0 FAIL, cleanup PASS | Original `PARTIAL` (50 PASS / 0 FAIL / 1 BLOCKED) retained. Harness-only [`AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`](../../evidence/rc10-qualification-campaign/AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md); live symlink-component refusal ran in a private mount namespace without touching host `/sys/fs/cgroup`. Bounded to one Debian 13 VM and local loopback fixture. Evidence: `evidence/rc10-qualification-campaign/phase3-remote-actions/` and `phase3-remote-actions-closeout/` |
| Focused Phase 2 posture upload / CIS audit live | **`PASS`** — 5/5, cleanup PASS | Attempt 1 timing failure (4 PASS / 1 FAIL) preserved. Verifies 283 real dpkg packages, CIS score 70 / 18 checks, `os_hardening` baseline upload, full/delta scans, `CIS-AGENT-1` drift, invalid-profile HTTP 400 refusal, restore Observe. Harness-only [`AMENDMENT_6_POSTURE_CIS_LIVE.md`](../../evidence/rc10-qualification-campaign/AMENDMENT_6_POSTURE_CIS_LIVE.md); one disposable Debian 13 VM and loopback fixture. Evidence: `evidence/rc10-qualification-campaign/phase2-posture-cis-closeout/` |
| Wave-5 OS hardening and tracefs grant lifecycle live | **`PASS`** — 27/27, cleanup PASS | One disposable UEFI Debian 13 VM; Secure Boot enabled, lockdown integrity, IMA count 81 / 0 violations with weak `sha1` medium issue, dm-verity unsupported; temporary user/group/helper removed and tracefs restored. Harness-only [`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`](../../evidence/rc10-qualification-campaign/AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md). Evidence: `evidence/rc10-qualification-campaign/wave5-os-hardening-tracefs-closeout/` |
| Qualification campaign Phase 4 — FPFN metrics | Executed 141/141 units; 0 blocked; 0 mismatch; cleanup OK | Detection raw attack TP 90 / FN 0; enforcement raw attack TP 48 / FN 0; benign raw 39 units / adjudicated 33; informational A13 12 units. Bounded harness execution evidence only — **not official Phase 4 TP/FN/TN/FP evidence**. Evidence: [`metrics.json`](../../evidence/rc10-qualification-campaign/phase4-fpfn/custom/metrics.json) |
| 24 h synthetic soak | **`FAIL`** — `soak.memory` only; other 14 criteria `PASS` | Pre-registered unchanged in [`RC10_SOAK_PLAN.md`](RC10_SOAK_PLAN.md); details in §3 below |

## 3. 24 h synthetic soak result

The pre-registered soak criteria and tools in [`RC10_SOAK_PLAN.md`](RC10_SOAK_PLAN.md)
were unchanged. The run used one disposable Debian 13 VM (`w-rc10-closeout-deb13`,
kernel `6.12.122+deb13-amd64`) and one synthetic local sink.

| Field | Recorded value |
| :--- | :--- |
| Run window | Started `2026-12-23T22:43:37Z` (sampling epoch 0 `2026-12-23T22:44:14Z`), planned end `2026-12-24T22:44:14Z` |
| Duration / samples | Actual 86,499 s; 1,441 samples |
| Memory failure | `soak.memory` baseline 56,484 KB → final 71,964 KB (**+27.4%** vs unchanged ≤25% bound); max 73,184 KB; tail slope 478.28 KB/h |
| Other 14 criteria | **`PASS`** — availability, fds, threads, CPU, ring drops, bridge loss, delivery, outage recovery, restart, SIGHUP, disk, kernel, liveness, samples |
| Verdict | Analyzer `OVERALL: FAIL`; no threshold changed; rc.10 frozen and unqualified |
| Raw evidence | 16 files under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; [`SHA256SUMS.txt`](../../evidence/rc10-qualification-campaign/rc10-soak-24h/result/SHA256SUMS.txt) verified |
| Raw `RESULT.txt` caveat | SHA-256 `972df9b48a65a25e3c1266a108cbb13f31e36f76145dc2f1076c999902a67f3a`; retains the shared analyzer's cosmetic legacy `=== RC.2 SOAK RESULT ===` header, unedited |
| Full journal | Not committed; SHA-256 `a7e4f089f5017fc7733986900ccdf16248e9ef9dc33f419447b6f441bec1dac7` recorded in [`export-environment.txt`](../../evidence/rc10-qualification-campaign/rc10-soak-24h/result/export-environment.txt) |

The sink accepted every request and never validated a finding; this was not a
production WardenCloud deployment, not a multi-kernel soak, and not a
qualification.

## 4. Remaining `NOT_RUN` items

These items remain `NOT_RUN` on the rc.10 object and prevent production
qualification:

- Live production WardenCloud/SENTINEL delivery.
- E-09 forced `map_full` live insert refusal.
- Official Phase 4 TP/FN/TN/FP adjudication.
- 24 h real-environment false-positive/availability measurement.

Preparation packages and authorization gates for these items are in
[`docs/release/qualification-prep/README.md`](qualification-prep/README.md).
None of them is authorized or satisfied by this evidence summary.

## 5. Exclusions, historical records, and boundaries

- Preserved raw failed intermediate attempts are excluded from PASS totals and
  documented in [`EXCLUDED-ATTEMPTS.md`](../../evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md)
  with harness-only `AMENDMENT-001` and `AMENDMENT-002`.
- Qualification-campaign amendments 4–7 are harness-only; no artifact or object
  byte changed. Original `PARTIAL` and failed attempts remain preserved in the
  raw evidence records.
- Bounded rows apply only to their recorded disposable VM(s), local loopback
  fixtures, kernel versions, and test surfaces; they are not bare-host, physical
  hardware, multi-kernel, or production-endpoint qualification.
- Historical rc.9 (`93456cbe…` / `c050b2e6…`), rc.8 (`034c7517…` / `de280808…`),
  rc.6 (`80828fb0…` / `241dd44b…`), and earlier evidence apply only to those
  historical artifacts/objects and do not transfer to rc.10. See
  [`PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`](PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md)
  for complete historical rows and exact kernel versions.

## 6. Authoritative references

| Document | Purpose |
| :--- | :--- |
| [`PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`](PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md) | Detailed kernel/distribution qualification matrix, evidence paths, harness pins, and historical records |
| [`RC10_SOAK_PLAN.md`](RC10_SOAK_PLAN.md) | Pre-registered rc.10 soak criteria, tool hashes, and §11 result/freeze record |
| [`WARDEN_FINAL_KNOWN_LIMITATIONS.md`](WARDEN_FINAL_KNOWN_LIMITATIONS.md) | Authoritative limitations and proof boundaries for rc.10 |
| [`RELEASE_LEDGER.md`](RELEASE_LEDGER.md) | Build, artifact, and evidence ledger |
| [`EVIDENCE_MANIFEST.md`](EVIDENCE_MANIFEST.md) | Generated build/integrity manifest |
| [`PRQ_07_TEST_AND_PERFORMANCE_REPORT.md`](PRQ_07_TEST_AND_PERFORMANCE_REPORT.md) | Test coverage, performance, and soak report |
| [`PRQ_06_ENFORCEMENT_QUALIFICATION.md`](PRQ_06_ENFORCEMENT_QUALIFICATION.md) | Enforcement qualification record |
| [`PRQ_08_INSTALLER_OPERATOR_REPORT.md`](PRQ_08_INSTALLER_OPERATOR_REPORT.md) | Installer and operator qualification record |
| [`qualification-prep/README.md`](qualification-prep/README.md) | Preparation package for the four remaining `NOT_RUN` items |
| [`WARDEN_PUBLIC_LIVE_RUNBOOK.md`](WARDEN_PUBLIC_LIVE_RUNBOOK.md) | Public live evaluation runbook and safety boundaries |

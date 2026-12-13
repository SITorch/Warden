# WARDEN-PRQ-01 — Phase 5 Kernel / Distribution Compatibility Matrix

status=`NOT_QUALIFIED — RC.3 source candidate; five-kernel matrix and 24 h soak are both NOT_RUN on the current object`

The current candidate is `warden 0.1.0-rc.3`, an **unpublished** source
candidate. Its embedded eBPF object is 1,803,232 bytes, SHA-256
`69442fb36c4b60654d4558a6bca3f3f37875bc2fe94cb1ca300068468145e489`,
FNV-1a `1dbeac2d8939fcdc` (63 entries). No kernel row, soak, or privileged
enforcement run exists for this object, so it is explicitly **not qualified**.
§1 records that state; §2 and §3 preserve the rc.2 and rc.1 matrices as
historical evidence for *their* objects only.

```
candidate-build  9f3fe4a1075349c50448c4154555424cb872925b02e3c76e1224ce4a3b63c1d1
version          warden 0.1.0-rc.3
```

`9f3fe4a1…` is a local 8,495,296-byte release build of this working tree
(`--version` = `warden 0.1.0-rc.3 — eBPF object 1803232 bytes (fnv-1a
1dbeac2d8939fcdc)`). It is not a published artifact, and the SBOM/manifest
record it only as the build of this source candidate.

## 1. Release Candidate 3 source candidate (not qualified)

Current object `69442fb36c4b60654d4558a6bca3f3f37875bc2fe94cb1ca300068468145e489`
(1,803,232 bytes, FNV-1a `1dbeac2d8939fcdc`).

| Qualification check | Status | Boundary |
|---|---|---|
| Five-kernel compatibility matrix on this object | `NOT_RUN` | No harness row has executed against `69442fb3…`. The rc.2 seven-kernel matrix in §2 and the rc.1 five-kernel matrix in §3 belong to previous objects |
| 24 h soak on this object | `NOT_RUN` | The only completed soak belongs to the rc.2 object and **FAILED** `soak.cpu` at mean 18.45 % / p95 20.18 % against a 15 % bound (`PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1) |
| Armed-enforcement qualification on this object | `NOT_RUN` | All FINAL-02, rc.1, and rc.2 enforcement evidence belongs to earlier objects |
| Live SENTINEL / WARDEN Cloud delivery | `BLOCKED / NOT_RUN` | No authorized endpoint, tenant, credential, or permission; none invented |

A `SKIP`, `BLOCKED`, or `NOT_RUN` is never reported as a `PASS`. Until the
five-kernel matrix and a fresh 24 h soak complete against `69442fb3…`, this
object must not be presented as compatibility-qualified, soak-qualified, or
production-qualified.

## 2. Release Candidate 2 portable artifact (historical qualification)


Portable artifact `f170751f…`; embedded eBPF object
`1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e`
(1,672,728 bytes, FNV-1a `e11c42ed061bc706`).

| Kernel / distribution | PASS | FAIL | SKIP | Notes |
|---|---|---|---|---|
| Debian 12, `6.1.0-57-amd64` | 17 | 0 | 0 | full harness, incl. `io_uring`, LSM guard, XDP DRV + cgroup_skb |
| Debian 13, `6.12.118+deb13-amd64` | 17 | 0 | 0 | full harness |
| Rocky Linux 9.9, `5.14.0-741.29.1.el9_9.x86_64` | 15 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel sets `io_uring_disabled=2`; a SKIP is never reported as PASS |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 17 | 0 | 0 | full harness; the build host, artifact executed as built |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 17 | 0 | 0 | full harness after enabling `bpf` in the guest LSM list (see below) |
| Rocky Linux 10.3, `6.12.0-264.16.1.el10_3.x86_64` | 15 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel sets `io_uring_disabled=2`; SELinux Enforcing; official GenericCloud image booted on a rented AVX2 host (see below) |
| Ubuntu 26.04.1, `7.0.0-15-generic` (host) | 17 | 0 | 0 | privileged run on the real host (`anonymous-System-Product-Name`), glibc 2.43, `bpf` active; multicall `sleep` fallback to a copied Perl victim |

Totals for the seven executed rows: **119 checks, 115 PASS, 0 FAIL, 4 SKIP**.
Every executed row is recorded in `warden-rc2-evidence/<row>/RESULT.txt` with
`check.log`, `doctor.log`, `observe.log`, `enforce.log`, `kill.log`,
`preopened.out`, `xdp.out`, `rc2_net.out`, `io_uring.out`, plus the run log.

Four honesty notes:

- **Ubuntu 24.04 LSM enablement.** The stock image has `CONFIG_BPF_LSM=y` but
  `CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"`, so `bpf` is absent
  from `/sys/kernel/security/lsm`. The first run therefore recorded
  `guard.deny` FAIL and `privileged.preopened_fd` SKIP. That state was
  reproduced deliberately after the fact and its raw logs are kept in
  `warden-rc2-evidence/ubu24-pre-lsm/` (15 PASS / 1 FAIL / 1 SKIP), so the
  history is evidenced rather than overwritten. The guest was then rebooted
  with `lsm=lockdown,capability,landlock,yama,apparmor,bpf`; the row above is
  the second run, where `bpf` is active. This is guest configuration, not a
  Warden code change.
- **Exec-probe determinism.** A single sub-millisecond `bash -c 'exit 0'` can
  exit before userspace reads `/proc/<pid>/cgroup`, so the first Debian 13
  attempt recorded `sensor.exec` FAIL while the in-kernel ringbuf counter showed
  the event was submitted. The harness now performs three shell execs (two
  exited, one `sleep 0.2`) and records
  `exec_probe_findings=N of 3`; every final VM row recorded 3 of 3. The original
  failure is not counted as a pass.
- **Host row specifics.** Ubuntu 26.04's `/bin/sleep` is a renamed uutils
  multicall, so the victim launcher probe fell back to a copied Perl
  interpreter while keeping `comm`/`exe` = `wtest-victim`, exactly as in the
  rc.1 host row. The raw `exec_probe_findings` grep read `6` on this busy host
  because other shell execs in the same window were also detected; the check
  only requires the sensor to emit, and `sensor.exec` is PASS on the raw
  `observe.log` evidence. The "N of 3" label is a log-window grep, not a cap.

- **Rocky Linux 10 host substitution.** Rocky Linux 10 cannot boot on the lab
  host. Its Intel Pentium G2020 (Ivy Bridge) has no AVX2, and the Rocky/RHEL 10
  user space requires x86-64-v3, so the UEFI bootloader raises `#UD` on that
  CPU. The row above was therefore executed on an explicitly different host: a
  rented Intel Xeon E5-2673 v3 (Haswell; AVX2/FMA/BMI2) running Ubuntu 24.04
  with KVM and nested virtualization, using the official
  `Rocky-10-GenericCloud.latest.x86_64.qcow2` (Rocky Linux 10.3) in an LXD VM.
  The artifact bytes and SHA-256 are the same `f170751f…`, re-checked inside the
  guest. This is recorded as host substitution, not as a pass on the lab host;
  the lab host still cannot boot Rocky Linux 10.

`privileged.udp6_liveness` is a liveness check only: an IPv6 `::1` datagram
round-trip proves the guest network stack works, **not** that Warden's hooks
fired. It is not kernel qualification.

## 3. Published rc.1 artifact matrix (2026-12-09, superseded object)

A single portable binary was built in Ubuntu 22.04 (glibc 2.35) with
`rustc 1.95.0`, its SHA-256 confirmed identical on every target before testing,
and the same bytes were used for every row below. The embedded eBPF object is
fixed at 1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`, object SHA-256
`253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5`.

| Artifact | SHA-256 | Size |
| :--- | :--- | ---: |
| `warden-0.1.0-rc.1-linux-x86_64` | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | 7,715,776 B |
| version | `warden 0.1.0-rc.1` | — |

The artifact is 7,715,776 bytes and requires no symbol newer than
`GLIBC_2.34` / `OPENSSL_3.0.0`, so the same bytes run on every row (including
the glibc 2.34 Rocky 9.9 target). A binary built on the Ubuntu 26.04 host would
require `GLIBC_2.39` and is not portable; that host built no artifact and only
executed the shared one.

| Kernel / distribution | PASS | FAIL | SKIP | Notes |
|---|---|---|---|---|
| Debian 12, `6.1.0-57-amd64` | 16 | 0 | 0 | full harness, incl. `io_uring`, LSM guard, XDP DRV + cgroup_skb |
| Debian 13, `6.12.118+deb13-amd64` | 16 | 0 | 0 | full harness |
| Rocky Linux 9.9, `5.14.0-741.29.1.el9_9.x86_64` | 14 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel `io_uring_disabled=2`; a SKIP is never reported as PASS |
| Ubuntu 22.04, `5.15.0-208-generic` | 16 | 0 | 0 | full harness; the build host, artifact executed as built |
| Ubuntu 26.04, `7.0.0-15-generic` | 16 | 0 | 0 | privileged run on the Ubuntu 26.04 host (kernel 7.0 LSM `mmap_file` hook takes a nullable `file`; null-check added in `bpf/warden.bpf.c`). Host `/bin/sleep` is a renamed uutils multicoreutils multicall, so the victim launcher falls back to a copied interpreter that still exposes `comm`/`exe` as `wtest-victim` |

Totals: **80 checks, 78 PASS, 0 FAIL, 2 SKIP**, every row on artifact
`d2dde3fd…`.

Harness rows per kernel: `config.check`, `config.doctor`, `load.observe`,
`env.io_uring`, `attach.ebpf_sensors`, `attach.bpf_lsm`, `attach.io_uring`,
`sensor.io_uring`, `sensor.exec`, `sensor.network`, `load.enforce`, `guard.deny`,
`load.kill`, `respond.takedown`, `privileged.preopened_fd`,
`privileged.xdp_cgroup`.

### Harness fix during this run

The first Ubuntu 26.04 attempt failed `respond.takedown`, not because Warden
failed to kill the offender but because the throwaway victim never started: that
host ships `sleep` as a renamed uutils multicoreutils multicall, which exits
`coreutils: unknown program 'wtest-victim'` when invoked under a renamed copy.
The harness now probes the copied launcher and, when it cannot run, falls back
to a copied Perl interpreter while keeping `comm`/`exe` = `wtest-victim`, so the
protect identity still anchors. All five rows above were produced with that
corrected harness. The earlier failed host attempt is not counted as a pass and
is not part of the matrix.

Raw evidence (per-kernel `RESULT.txt`, `check.log`, `doctor.log`, `kill.log`,
`enforce.log`, `observe.log`, `artifact-sha256.txt`, plus the harness copies) is
kept in the release evidence directory `warden-rc1-evidence/` alongside the
qualification workspace (`deb12/`, `deb13/`, `rocky9/`, `ubu22/`, `ubu26/`, plus
`harness/` and `host-src/`). Directory names are stable evidence IDs: `deb12` = Debian 12,
`deb13` = Debian 13, `rocky9` = Rocky Linux 9.9, `ubu22` = Ubuntu 22.04,
`ubu26` = Ubuntu 26.04. The eBPF object was not rebuilt for this run; it is the
same object recorded above.

## 4. Historical matrix (pre-fix object)

| Kernel / distribution | Evidence level | Load & attach | Detection | Enforcement | Status |
|---|---|---|---|---|---|
| Debian 13, `6.12.107+deb13-amd64` (disposable VM, M15/M16) | Raw privileged evidence: BTF preflight, verifier accept, 6 program attaches on M15; `[::1]` +4/+4 2800 B; 60 s workload. M16 used a schema-v1 **observe-only, no-egress** config and is evidence for volume accounting and the unchanged installed service — **not** armed egress | `PASS` (historical object) | `PASS` (historical object) | Armed kill `NOT_RUN`; BPF-LSM denial `NOT_RUN` in M16; cgroup armed `-EPERM` evidence comes from an earlier **Phase 6** isolated-VM run (13/13 executed, historical/environment-specific), not from M16 | `LAB_VALIDATED` (historical) |
| Ubuntu 26.04 dev kernel `7.0.0-15-generic` (unprivileged) | Capability read only: `btf=VERIFIED`, `cgroup_v2=VERIFIED`, `bpffs=VERIFIED`, `bpf_lsm=VERIFIED`, `perf_gate=UNAVAILABLE`, `bpf_syscall=UNKNOWN`, six hook capabilities `VERIFIED` in `--config-validate` output | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | superseded by §3 Ubuntu 26.04 row |

These rows describe earlier objects; they are kept for lineage only. The §3
matrix supersedes them for the published rc.1 artifact.

## 5. Important boundaries

- A `PASS` row means the harness step produced its expected observable effect with
  raw evidence. A `SKIP` row means the path could not run in that environment for a
  stated reason (here, the Rocky kernel disables `io_uring`); it is not a pass.
- `bpf_lsm=VERIFIED` means `bpf` appears in `/sys/kernel/security/lsm`
  (`src/config_engine.rs:335-359`). It does **not** by itself mean a program
  attached, a map was populated, or a syscall was denied — those are the separate
  `attach.bpf_lsm` / `guard.deny` rows.
- CO-RE/BTF compatibility is about compiled field relocations. It does **not**
  guarantee the internal kprobe symbols `__inet_stream_connect` and
  `inet_accept` exist or are attachable; those attach paths fail closed.
- The qualification harness is not a soak test. A 60 s measured workload is **not**
  a soak run.

## 6. Blockers to broader qualification

None of the completed results below applies to the current `0.1.0-rc.3` source
candidate: each corresponding check is `NOT_RUN` on object `69442fb3…`. The
table records the last completed results, which belong to the rc.2 artifact and
do not transfer.

| Blocker | Status |
|---|---|
| Rocky Linux 10 row | `RESOLVED BY HOST SUBSTITUTION` — booted on a rented AVX2 host; the lab host still cannot boot it |
| Additional kernel/distribution coverage beyond the seven rows | `OPEN` — add rows with the same artifact |
| Soak / long-duration run (hours, memory + fd + map growth) | `FAIL` — 24 h run completed 2026-12-13 on Rocky Linux 10.3; `soak.cpu` mean 18.45 % exceeded the pre-registered 15 % bound (the raw analyzer's PASS included one impossible sample) |
| Production certification | `BLOCKED` pending soak + operational sign-off |

## 7. Decision (Release Candidate 2, historical)

The `0.1.0-rc.2` portable artifact `f170751f…` is **qualified on seven of the
seven planned rows** (Debian 12, Debian 13, Rocky Linux 9.9, Rocky Linux 10.3,
Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 host) with 115 PASS / 0 FAIL / 4 SKIP.
The Rocky Linux 10.3 row ran on a rented AVX2 host because the lab host's CPU
cannot boot that distribution; the substitution is stated above and is not
counted as a lab-host pass. This decision applies to the rc.2 artifact only.
The current `0.1.0-rc.3` candidate has no matrix and no soak, so its decision is
`NOT_QUALIFIED` (§1). The rc.2 result is **not** a production qualification:
the harness is not a soak, the 24 h soak completed with a `soak.cpu` **FAIL**
(mean 18.45 % > 15 %), and operational sign-off has not happened. See
`PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1 and
`WARDEN_PRODUCTION_QUALIFICATION.md` for the production gate.

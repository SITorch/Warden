# WARDEN-PRQ-01 — Phase 5 Kernel / Distribution Compatibility Matrix

status=`QUALIFIED — 5 kernels, one artifact` (2026-12-07). One portable artifact was
run on five kernels and passed the full qualification harness on all of them.
This is **release-candidate** evidence, not a production stability claim: no soak
run was executed. See §5.

## 1. Final-artifact matrix (2026-12-07)

A single portable binary was built, its SHA-256 confirmed identical on every target
before testing, and the same bytes were used for every row below. The embedded eBPF
object is fixed at 1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`, object SHA-256
`253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5`.

```
artifact  1e19c81b717cff505abdf4766f2096f3153482879603dcc3002ececd5f14e144
version   warden 0.1.0-beta.2
```

| Kernel / distribution | PASS | FAIL | SKIP | Notes |
|---|---|---|---|---|
| Debian 12, `6.1.0-57-amd64` | 16 | 0 | 0 | full harness, incl. `io_uring`, LSM guard, XDP DRV + cgroup_skb |
| Rocky Linux 9.9, `5.14.0-741.29.1.el9_9.x86_64` | 14 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel `io_uring_disabled=2`; a SKIP is never reported as PASS |
| Ubuntu 22.04, `5.15.0-208-generic` | 16 | 0 | 0 | full harness |
| Debian 13, `6.12.118+deb13-amd64` | 16 | 0 | 0 | full harness |
| Ubuntu 26.04, `7.0.0-15-generic` | 16 | 0 | 0 | privileged run on the Ubuntu 26.04 host (kernel 7.0 LSM `mmap_file` hook takes a nullable `file`; null-check added in `bpf/warden.bpf.c`) |

Harness rows per kernel: `config.check`, `config.doctor`, `load.observe`,
`env.io_uring`, `attach.ebpf_sensors`, `attach.bpf_lsm`, `attach.io_uring`,
`sensor.io_uring`, `sensor.exec`, `sensor.network`, `load.enforce`, `guard.deny`,
`load.kill`, `respond.takedown`, `privileged.preopened_fd`, `privileged.xdp_cgroup`.

Raw evidence (per-kernel `RESULT.txt`, `check.log`, `doctor.log`, host run logs):
`/home/anonymous/Default Project/warden-merge-evidence-final/`
(`deb12/`, `rocky9/`, `ubu22/`, `deb13/`, `ubu26/`, plus `ARTIFACT.txt`).
Directory names are stable evidence IDs: `deb12` = Debian 12, `rocky9` = Rocky
Linux 9.9, `ubu22` = Ubuntu 22.04, `deb13` = Debian 13, `ubu26` = Ubuntu 26.04.

## 2. Historical matrix (pre-fix object)

| Kernel / distribution | Evidence level | Load & attach | Detection | Enforcement | Status |
|---|---|---|---|---|---|
| Debian 13, `6.12.107+deb13-amd64` (disposable VM, M15/M16) | Raw privileged evidence: BTF preflight, verifier accept, 6 program attaches on M15; `[::1]` +4/+4 2800 B; 60 s workload. M16 used a schema-v1 **observe-only, no-egress** config and is evidence for volume accounting and the unchanged installed service — **not** armed egress | `PASS` (historical object) | `PASS` (historical object) | Armed kill `NOT_RUN`; BPF-LSM denial `NOT_RUN` in M16; cgroup armed `-EPERM` evidence comes from an earlier **Phase 6** isolated-VM run (13/13 executed, historical/environment-specific), not from M16 | `LAB_VALIDATED` (historical) |
| Ubuntu 26.04 dev kernel `7.0.0-15-generic` (unprivileged) | Capability read only: `btf=VERIFIED`, `cgroup_v2=VERIFIED`, `bpffs=VERIFIED`, `bpf_lsm=VERIFIED`, `perf_gate=UNAVAILABLE`, `bpf_syscall=UNKNOWN`, six hook capabilities `VERIFIED` in `--config-validate` output | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | superseded by §1 Ubuntu 26.04 row |

These rows describe earlier objects; they are kept for lineage only. The §1 matrix
supersedes them for the current artifact.

## 3. Important boundaries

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

## 4. Blockers to broader qualification

| Blocker | Status |
|---|---|
| Additional kernel/distribution coverage beyond the five rows | `OPEN` — add rows with the same artifact |
| Soak / long-duration run (hours, memory + fd + map growth) | `NOT_RUN` |
| Production certification | `BLOCKED` pending soak + operational sign-off |

## 5. Decision

Kernel compatibility is `QUALIFIED` for the five listed kernels with artifact
`1e19c81b…`, at release-candidate (`0.1.0-beta.2`) quality. It is **not** labelled
stable: the soak run required for a stability claim has not been executed. See
`WARDEN_PRODUCTION_QUALIFICATION.md` for the production gate.

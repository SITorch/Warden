# WARDEN-PRQ-01 — Phase 5 Kernel / Distribution Compatibility Matrix

status=`NOT_QUALIFIED — current Release Candidate 2 candidate has no qualification run`

The current working-tree eBPF object (`0.1.0-rc.2` / `warden_v9.1`) is 1,783,880
bytes, eBPF object SHA-256
`1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89`, FNV-1a
`42b8253480540a0c`. It was rebuilt after the RC2 pre-freeze fixes and has **no**
multi-kernel run: nothing on this page qualifies it. The hashes below must not be
re-stamped and presented as qualification.

The `v0.1.0-rc.1` pre-release published on 2026-12-09 was qualified on the
**previous** object `253dc6f1…`; that matrix is preserved in §2 for lineage.
Because the object changed, run the full matrix (including Rocky Linux 10 and
Ubuntu 24.04) against the current object before freezing RC2.

## 1. Current Release Candidate 2 candidate artifact (unqualified)

No qualification run exists for the current object
`1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89`. The artifact
identity below is a **candidate build** produced from the current tree on
2026-12-11. It is neither published nor qualified, and no row on this page was
executed against it.

```
artifact  e822247460f68e0222f1bf979bfc87c010f138b5572bc4295a51fc44d0122282
version   warden 0.1.0-rc.2
```

That build is 8,420,696 bytes. It was produced on the Ubuntu 26.04 host, so it
requires `GLIBC_2.39` / `OPENSSL_3.0.0` and is **not** the portable qualification
artifact. Before RC2 is frozen, rebuild one portable binary in Ubuntu 22.04,
record its identity here, and run the full matrix against that exact artifact.
Until then this document makes no kernel-compatibility claim for RC2.

## 2. Published rc.1 artifact matrix (2026-12-09, superseded object)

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

## 3. Historical matrix (pre-fix object)

| Kernel / distribution | Evidence level | Load & attach | Detection | Enforcement | Status |
|---|---|---|---|---|---|
| Debian 13, `6.12.107+deb13-amd64` (disposable VM, M15/M16) | Raw privileged evidence: BTF preflight, verifier accept, 6 program attaches on M15; `[::1]` +4/+4 2800 B; 60 s workload. M16 used a schema-v1 **observe-only, no-egress** config and is evidence for volume accounting and the unchanged installed service — **not** armed egress | `PASS` (historical object) | `PASS` (historical object) | Armed kill `NOT_RUN`; BPF-LSM denial `NOT_RUN` in M16; cgroup armed `-EPERM` evidence comes from an earlier **Phase 6** isolated-VM run (13/13 executed, historical/environment-specific), not from M16 | `LAB_VALIDATED` (historical) |
| Ubuntu 26.04 dev kernel `7.0.0-15-generic` (unprivileged) | Capability read only: `btf=VERIFIED`, `cgroup_v2=VERIFIED`, `bpffs=VERIFIED`, `bpf_lsm=VERIFIED`, `perf_gate=UNAVAILABLE`, `bpf_syscall=UNKNOWN`, six hook capabilities `VERIFIED` in `--config-validate` output | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | superseded by §2 Ubuntu 26.04 row |

These rows describe earlier objects; they are kept for lineage only. The §2
matrix supersedes them for the published rc.1 artifact.

## 4. Important boundaries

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

## 5. Blockers to broader qualification

| Blocker | Status |
|---|---|
| Additional kernel/distribution coverage beyond the five rows | `OPEN` — add rows with the same artifact |
| Soak / long-duration run (hours, memory + fd + map growth) | `NOT_RUN` |
| Production certification | `BLOCKED` pending soak + operational sign-off |

## 6. Decision

The published `v0.1.0-rc.1` artifact `d2dde3fd…` is `QUALIFIED` for the five
kernels in §2, on the previous object `253dc6f1…`. That evidence does **not**
qualify the current working-tree object `1433eda3…`, which has no run at all and
must be treated as `NOT_QUALIFIED` until the matrix is re-executed against it.
Neither claim is a production-stability claim: the soak run required for that has
not been executed. See `WARDEN_PRODUCTION_QUALIFICATION.md` for the production
gate.

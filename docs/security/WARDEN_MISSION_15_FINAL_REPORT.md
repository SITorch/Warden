# WARDEN MISSION 15 — Final Report

Date: 2026-11-23
Scope: network-accounting correctness, BTF ABI compatibility, clock lineage,
C2 temporal analytics, and doctor/health observability.
Authoritative source: the current working tree, not `warden(7).zip` or any
historical scratch artifact.

**Final assessment: COMPLETED_WITH_LIMITATIONS**
**Readiness: LAB_VALIDATED**

## A. Mission scope and preservation

M15 kept the existing Rust userspace + embedded eBPF + BPF-LSM + cgroup design.
There was no greenfield rewrite and no dependency-heavy replacement. All
pre-existing uncommitted and untracked work — roughly 190 paths at baseline,
including unrelated Backend/Frontend/wallet changes — was left in place. No
`git reset --hard`, `git clean -fd`, unconditional checkout, commit, push, or
other destructive git operation was performed. HEAD remained
`8c813d5910c4c705ea4131baa8aeb922bd1d3e85` on `main`.

The BPF object was rebuilt once during source work and then left untouched by
the userspace BTF parser fixes. Its fingerprint is stable across the lab run:

| Artifact | Value |
|---|---|
| `Warden/bpf/warden.bpf.o` | 1,243,776 bytes |
| SHA-256 | `5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a` |
| FNV-1a | `0x12b9ea8166db40df` |
| Embedded object | byte-identical to the on-disk object (canary test retained) |

## B. Baseline, environment and isolation

Baseline evidence is `Warden/evidence/m15/M15_00_repository_baseline.md`. The
host workstation is unprivileged (`EUID=1000`, `CapEff=0x0`, kernel
`7.0.0-15-generic`); no enforcement or kernel-state experiment ran there. All
privileged work ran in libvirt VM `debian13` (`6.12.107+deb13-amd64`) against a
pre-created shutoff snapshot `m15_baseline`. The installed four-hook `warden`
service was stopped, one throwaway agent was run with `net_volume.enabled =
true`, and traffic was confined to `/sys/fs/cgroup/m15traffic` (id `10481`).
`M15_12_vm_cleanup_restore.txt` records full teardown and restoration.

## C. Network-accounting correctness — `FIXED_AND_TESTED`

`M15_01_network_accounting_contract.md` derives the defect from Linux v6.12
source: `udp_recvmsg(MSG_TRUNC)` returns `ulen`, not the copied length, so the
old `ret > 0 ? ret : 0` rule charged more bytes than the caller's buffer held.
The shipped rules are:

| Hook | Charged bytes | Failed / zero-byte calls |
|---|---|---|
| `fexit/tcp_sendmsg` | `ret > 0 ? ret : 0` | 0 bytes, still a charged op |
| `fexit/tcp_cleanup_rbuf` | `copied > 0 ? copied : 0` | 0 bytes, still a charged op |
| `fexit/udp_sendmsg` | `ret > 0 ? ret : 0` | 0 bytes, still a charged op |
| `fexit/udp_recvmsg` | `ret > 0 ? min(ret, len) : 0` | 0 bytes, still a charged op |
| `fexit/udpv6_sendmsg` | `ret > 0 ? ret : 0` | 0 bytes, still a charged op |
| `fexit/udpv6_recvmsg` | `ret > 0 ? min(ret, len) : 0` | 0 bytes, still a charged op |

`MSG_PEEK` remains counted because the copy into userspace really happened.
Attribution stays `bpf_get_current_cgroup_id()`; no per-flow or per-pid key was
introduced. Six `net_volume_stats` slots count completed fexit invocations
before the emit gate and the map-full check, so a disabled gate or full map can
never masquerade as "the probe did not run". `ops_out`/`ops_in` count completed
calls that were charged to a cgroup row while the gate is on and the row exists.

The clean lab run (`M15_11_vm_fixed_parser_clean_traffic.txt`,
`M15_11_traffic_deltas_v2.md`) showed:

- v4 UDP: 5000B / 5 ops in each direction;
- v6 UDP: 2800B / 4 ops in each direction with `udp6_out`/`udp6_in` +4/+4;
- IPv4-mapped traffic on an IPv6 socket: 3000B out / 1500B in, v6 invocations
  +3/+3 — the honest claim is **IPv6-socket-path accounting**, not pure IPv6
  wire traffic;
- `MSG_TRUNC`: 1000B out but **64B in** for a 1000-byte datagram into a 64-byte
  buffer, one op each;
- `MSG_PEEK`: 600B out / 900B in, with peeks counted as real copies;
- zero-length receive: 0B with the op still counted;
- TCP: 999B / 1 op each way; concurrent phase: 8000B / 40 ops each way.

State: `FIXED_AND_TESTED` for the accounting rules and their live deltas.

## D. BTF ABI compatibility — `FIXED_AND_TESTED`

`Warden/src/btf_compat.rs` is a small, dependency-free raw-BTF reader. It reads
`FUNC` names, `FUNC_PROTO` argument counts and resolved pointee kinds, and
compares all six fexit prototypes *before* aya is asked to load them. An
incompatible prototype produces an explicit `INCOMPATIBLE` skip reason; an
unreadable BTF produces `UNKNOWN` and does not block an attach attempt.

Real kernel BTF exposed four byte-accounting defects that synthetic fixtures
could not: `DATASEC` entries are 12 bytes (not 8), `TYPE_TAG` has no trailing
word, `VAR` has one, and `ENUM64` is 12 bytes per variant (not 16). The final
parser also pins `INT` extra 4, `STRUCT`/`UNION` 12×vlen, `ENUM`/`FUNC_PROTO`
8×vlen, `ARRAY` 12, and treats unknown kinds as a parse error. The wire magic
is `0xeb9f` (disk bytes `9f eb`); an earlier `0xebf9` typo was found by live
doctor output and is corrected.

| Kernel | BTF SHA-256 | Result |
|---|---|---|
| Host `7.0.0-15-generic` | `57bd346a705b53a0c6eb6bfd0da2779888513a533e3456929b09e7a322328fa9` | real-BTF regression passes with `WARDEN_M15_REQUIRE_COMPATIBLE=1`; all six `COMPATIBLE` (`M15_09_host_btf_parser_fixed.txt`) |
| VM `6.12.107+deb13-amd64` | `ccdf5d7ea5d5c3f28501456d0f4bec1cad4cc6d036cd700b9a25c40452acbdb4` | same regression passes; doctor prints six `COMPATIBLE` lines (`M15_09_vm_btf_parser_fixed.txt`) |

The target-kernel preflight is authoritative for prototype compatibility; the
host BTF was checked as a portability control. `--doctor` remains **preflight
only**: it does not prove verifier acceptance, attach, or a landed bump.

## E. Clock lineage and C2 temporal analytics — `FIXED_AND_TESTED`

`src/bridge.rs` brackets each kernel sample with userspace observations, detects
time-namespace and monotonic failures, and emits an explicit
`kernel_event_conversion` status (`converted`, `converted_with_drift`,
`not_applicable`, or a `failed_*` reason). On failure the agent omits
`kernel_event_ts_ns`, `kernel_event_unix_ms` and `kernel_event_clock`, labels the
event `agent_observed_at`, and ships the reason. No kernel timestamp is relabelled
as wall-clock evidence.

`src/c2.rs` now computes `jitter_coefficient`, `median_interval_secs` and
`mad_interval_secs` for one named population (`full_window` or
`current_in_band_run`) and ships both window and current-run statistics beside
an `interval_statistics_population` label. A long gap can no longer be silently
mixed with a later uniform run. `src/detect.rs` propagates the labelled values.

Status: `FIXED_AND_TESTED` for deterministic source behaviour. Live kernel
ordering and a running agent's clock correctness remain `UNKNOWN`; no live
bridge delivery was exercised in M15.

## F. Doctor / health observability — `FIXED_AND_TESTED`

`src/doctor.rs` reports the six-hook BTF preflight and target names with an
explicit caveat that prototype match and `/proc/kallsyms` presence say nothing
about verifier acceptance or counters. `src/health.rs` surfaces ABI rejections,
per-hook invocation counts and the object canary. The health test still pins
the exact 1,243,776-byte object and `0x12b9ea8166db40df` FNV canary; it was not
relaxed. The stale `UNKNOWN` output in `M15_07_vm_doctor_health_raw.txt` is a
retained before-picture, not the post-fix result.

## G. SENTINEL backend stored events — `PARTIALLY_VALIDATED`

`M15_13_backend_clock_stored_events.txt` records the focused Django/pytest run:
6 selected, 6 passed, 62 deselected. Accepted envelopes are POSTed through the
API client, read back with `SecurityEvent.objects.get()`, and checked for stored
clock metadata and `digest_matches()`. Contradictory or wrong-typed lineages are
refused whole-batch with no partial row. `Backend/sentinel/api.py` validates and
seals `observed_at_unix_ms`, `kernel_event_ts_ns`, `kernel_event_unix_ms`,
`kernel_event_clock`, `event_time_clock`, `kernel_event_conversion` and its
reason.

Status `PARTIALLY_VALIDATED`: ingest validation and persistence are proven, but
no running agent produced one of these envelopes in M15, so HTTP/delivery and
live kernel-clock correctness are not claimed.

## H. Live validation method

The post-fix clean run recorded:

- target BTF hash and size as in section D;
- release binary rebuilt from the unchanged object, `--version` reporting
  1,243,776 bytes / FNV `0x12b9ea8166db40df`;
- startup line `net_volume: BTF ABI preflight matched all six fexit prototypes
  on this kernel` and coverage line `ON, 6 hook(s) attached
  (tcp_sendmsg+tcp_cleanup_rbuf+udp_sendmsg+udp_recvmsg+udpv6_sendmsg+udpv6_recvmsg)`;
- six `warden_vol_*` programs (IDs `156`–`161`) and maps `45 net_volume`,
  `55 net_volume_stat`;
- controlled per-phase deltas as in section C.

`M15_10_vm_fixed_parser_live_run_no_cgroup_INVALID.txt` is retained but invalid:
its traffic ran before the isolated cgroup existed. It is not used for any
claim. `M15_04_vm_traffic_raw.txt` and `M15_06_vm_gate_off_raw.txt` are earlier
raw observations and likewise not the authoritative v6 proof.

## I. Performance and soak — `UNKNOWN`

No new throughput, latency, per-program runtime or long-duration soak result was
produced. `M15_13_performance_no_claim.md` records the explicit no-claim:
historical loopback spread already made an overhead claim unfounded, and no
`kernel.bpf_stats_enabled` change was authorised. Absence of a crash is not
evidence of low cost. Status for performance/soak: `UNKNOWN`.

## J. State-boundary ledger

| State | Evidence in M15 | Result |
|---|---|---|
| `SOURCE_IMPLEMENTED` | changed BPF/header/userspace sources; focused tests | yes |
| `ARTIFACT_PRESENT` | object hash, size, FNV, embedded-object canary | yes |
| `TARGET_COMPATIBLE` | host and VM real-BTF regressions, six `COMPATIBLE` | yes |
| `VERIFIER_ACCEPTED` | six programs loaded into the VM kernel | yes |
| `ATTACHED` | six `warden_vol_*` programs, coverage line names all six | yes |
| `ENABLED` | `net_volume.enabled = true` in throwaway config and gate on | yes |
| `OBSERVED_ACTIVE` | invocation and bump counters moved for the isolated cgroup | yes |
| `FUNCTIONALLY_VALIDATED` | exact byte/op deltas incl. `MSG_TRUNC`, peek, zero-byte, v6 | yes |
| `DEGRADED` | no observed degradation, but no soak | not claimed |
| `UNSUPPORTED` | per-flow byte counts, DNS payload, packet-level hooks | unchanged |
| `UNKNOWN` | live clock ordering, live bridge delivery, performance/soak | explicitly retained |
| SENTINEL HTTP 2xx | backend pytest readback, not a live delivery | not conflated |

## K. Evidence ledger

All M15 evidence is under `Warden/evidence/m15/`; no historical file was
overwritten.

| File | Role |
|---|---|
| `M15_00_repository_baseline.md` | git/environment/artifact baseline |
| `M15_01_network_accounting_contract.md` | kernel-derived byte rules |
| `M15_02_source_focused_validation.md` | focused source tests; addendum supersedes its 3-test pre-live snapshot |
| `M15_04_vm_traffic_raw.txt`, `M15_06_vm_gate_off_raw.txt` | earlier raw lab observations, not the final v6 proof |
| `M15_07_vm_doctor_health_raw.txt` | stale `UNKNOWN` before-picture, retained unchanged |
| `M15_08_vm_btf_preflight_fixed.txt` | early preflight output, retained |
| `M15_09_vm_btf_parser_fixed_partial_timeout.txt` | timed-out debug build, retained as invalid/partial |
| `M15_09_vm_btf_parser_fixed.txt` | post-fix VM regression and doctor preflight |
| `M15_09_host_btf_parser_fixed.txt` | post-fix host real-BTF regression |
| `M15_10_vm_fixed_parser_live_run_no_cgroup_INVALID.txt` | invalid: traffic before cgroup creation |
| `M15_11_vm_fixed_parser_clean_traffic.txt` | authoritative clean six-hook run |
| `M15_11_traffic_deltas.md` | first analysis, baseline row missing; superseded |
| `M15_11_traffic_deltas_v2.md` | authoritative deltas |
| `M15_12_vm_cleanup_restore.txt` | teardown and installed-service restoration |
| `M15_13_backend_clock_stored_events.txt` | SENTINEL stored-event validation/persistence |
| `M15_13_performance_no_claim.md` | explicit UNVERIFIED/no-overhead-claim |
| `M15_13_full_gate_initial_fmt_failure.txt` | first gate run, formatting-only failure, retained |
| `M15_13_full_gate.txt` | final full gate, all commands passed |
| `analyze_traffic.py` | delta analyser; missing baseline treated as zero |

## L. Changed files (functional and documentation)

Functional: `Warden/bpf/warden.bpf.c`, `Warden/bpf/warden.h`,
`Warden/src/btf_compat.rs` (new), `src/main.rs`, `src/loader.rs`,
`src/net_vol.rs`, `src/doctor.rs`, `src/health.rs`, `src/bridge.rs`,
`src/c2.rs`, `src/detect.rs`, `Backend/sentinel/api.py`,
`Backend/sentinel/tests/test_host_ingest.py`, and the focused test files.
Documentation: `Warden/config/warden.toml`,
`Warden/docs/security/warden_coverage_matrix.md` plus its repository mirror,
`Warden/scripts/LIVE_VALIDATION.md` (new §57), the M15 evidence files, and this
report. Historical §55/§56 and prior mission reports were left intact.

## M. Full gate and final statuses

| Item | Status |
|---|---|
| Network byte/op accounting (incl. `MSG_TRUNC`, v6 socket path) | `FIXED_AND_TESTED` |
| BTF ABI preflight and parser | `FIXED_AND_TESTED` |
| Clock lineage and C2 population statistics | `FIXED_AND_TESTED` |
| Doctor/health observability | `FIXED_AND_TESTED` |
| SENTINEL ingest/persistence | `PARTIALLY_VALIDATED` |
| Live bridge delivery and kernel clock correctness | `UNKNOWN` |
| Performance / soak | `UNKNOWN` |
| Unsupported per-flow / DNS / packet-level claims | `UNSUPPORTED` |
| Blocking issue | none (`BLOCKED` not applicable) |

Full gate results (`Warden/evidence/m15/M15_13_full_gate.txt`): **ALL GATE
COMMANDS PASSED**.

| Gate step | Result |
|---|---|
| Full diff review (`git diff --check`, M15 surface) | exit 0 |
| `cargo fmt --check` | exit 0 after applying `cargo fmt` to seven M15 Rust files |
| `cargo check --all-targets --offline` | exit 0 |
| `cargo test --offline` | 707 passed, 0 failed, 1 ignored (the pre-existing `hidepid=2` test that needs a lab VM) |
| BPF artifact integrity | 1,243,776 bytes, SHA-256 `5e0508c0…e7e4a`, `--version` FNV `0x12b9ea8166db40df` |
| Focused backend clock stored-event tests | 6 passed, 62 deselected |

The first gate run failed only on `cargo fmt --check` (formatting in
`bridge.rs`, `btf_compat.rs`, `doctor.rs`, `loader.rs`, `main.rs`, `net_vol.rs`
and `tests/net_volume_abi.rs`). Formatting was applied and the entire gate was
re-executed; the failed run is retained unchanged as
`M15_13_full_gate_initial_fmt_failure.txt`, not deleted or overwritten.

**Final assessment: COMPLETED_WITH_LIMITATIONS**
**Readiness: LAB_VALIDATED**

## N. Residual limitations and operator guidance

- A `COMPATIBLE` doctor line is preflight only. Read the startup line, verify
  six attached programs, and check the invocation counters before treating a
  zero total as quiet traffic.
- IPv6 volume means IPv6-socket-path accounting. An AF_INET6 socket can receive
  IPv4-mapped datagrams; the hook cannot see `skb->protocol`.
- `ops` is not packets, and `bytes` is not wire bytes. `MSG_PEEK` inflates
  ingress by design; a truncated receive is capped at the caller's buffer.
- `--doctor` does not load a program. A failing attach on a different kernel
  must be diagnosed from the loader log, not from a doctor pass.
- The clock conversion status describes the agent's conversion attempt. A
  `converted` label is not independent proof that the kernel clock was correct.
- No performance or soak claim is made. An operator who needs one must design
  repeated measurements with variance and obtain explicit authorisation before
  changing kernel statistics sysctls.
- The lab VM was restored to its installed four-hook service. M15 did not
  change host enforcement or deploy to production.

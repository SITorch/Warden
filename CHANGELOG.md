# Changelog

All notable changes to WARDEN are documented here. The project is currently in
public Beta; this changelog records the Beta release line and subsequent
unreleased changes. The format is based on [Keep a Changelog](https://keepachangelog.com/)
and the project follows Semantic Versioning.

## [Unreleased]

No changes are queued after `0.1.0-rc.14`.

## [0.1.0-rc.14] — 2026-12-29

Unpublished, untagged, and unqualified `0.1.0-rc.14` source candidate; no
rc.14 tag, package, published artifact or qualification record is claimed.
The candidate embeds the rebuilt BPF object (2,190,632 bytes, SHA-256
`78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
`7cc7028511f5bce3`, source digest
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`; 84
program sections / 90 program symbols / 75 logical programs). The current
unpublished, unqualified portable candidate binary (`target/release/warden`,
11,553,976
bytes, SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, built
with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`,
dynamically linked only to `libc` and `libm`; no `libgcc_s`,
`libssl`/`libcrypto` linkage) reports
`warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`.
The earlier 11,553,136-byte `8d7a2ddc…` binary is superseded and does not
transfer any evidence.

### Added

- Out-of-process plugin system (`src/plugins/`): signed/validated manifest
  parsing, bounded length-prefixed JSON protocol, host-side supervisor and
  process isolation, host capability handling, example Python/Go plugins, and
  the `warden-webhook-notifier` reference plugin.
- Installer hardening across the root `install.sh` bootstrap and
  `packaging/tarball/install.sh` around file handling, privilege boundaries,
  and configuration validation.

### Fixed

- Linux 5.14/5.15 and 6.8 verifier compatibility for guarded-file programs:
  restored the `guard_fd_inode` sequence-liveness sentinel and
  `WARDEN_ACCESS_NO_EMIT` guard, kept `warden_guard_file_ioctl` loadable on
  both kernel families, and flattened the nested `warden_netlink_msg_has_xdp`
  bounded walk into a single bounded loop while preserving fail-closed
  semantics.
- `privileged.xdp_cgroup` verifier budget fix: `warden_egress_pkt` now writes
  the parsed packet tuple into a per-CPU array scratch map
  (`egress_pkt_scratch`) and the noinline observe/exact/LPM phases reload it,
  giving the verifier one canonical state before the LPM walk instead of one
  per parse branch; existing map names and key layouts are unchanged.

### Verification

On the current 11,553,976-byte artifact / `78e64fe5…` object, the 2026-12-31
qualification campaign and standalone rows recorded: five-kernel guest matrix
`PASS` 5/5 in five fresh disposable VMs (all deleted after the run; no
protected VM touched) — Debian 12 (`6.1.0-60-amd64`), Debian 13
(`6.12.122+deb13-amd64`), Rocky Linux 9.9 (`5.14.0-741.38.1.el9_9.x86_64`),
Ubuntu 22.04 (`5.15.0-217-generic`) and Ubuntu 24.04 (`6.8.0-163-generic`),
each 252 PASS / 0 FAIL / 0 BLOCKED (row 18, egress 14, inode_guard 16,
kill_responder 9, lsm_hook 195 PASS + 1 explicit `NOT_RUN` containment-armed
line; all harness rc=0), total 1,260 PASS / 0 FAIL / 0 BLOCKED; evidence
`evidence/rc14-kernel-matrix-71248152/`. Standalone exhaustive egress `PASS`
96/0/0 (`evidence/rc14-standalone-egress-deb13/`), standalone kill-responder
edge matrix `PASS` 49/0/0 (`evidence/rc14-standalone-kill-responder-deb13/`),
bare-host `PASS` 57/0/0/0 (`evidence/rc14-bare-host-rebuilt/`), clean-host
`PASS` 84/0/0/0 across reboot (`evidence/rc14-clean-host-rebuilt/`), and the
pre-registered synthetic 24 h soak `PASS` 15/15 criteria
(`evidence/rc14-soak-24h-rebuilt/`; plan `docs/release/RC14_SOAK_PLAN_REBUILT.md`
SHA-256 `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242`
unchanged). Campaign Phase 1 runtime `PASS` 3/3, Phase 2 posture/CIS `PASS`
5/5, Phase 3 remote actions `PASS` 51/51, Wave-5 hardening `PASS` 28/28, and
the Phase 4 bounded local harness `PASS` smoke 47/47 and full 141/141 (3
repeats, 0 blocked, 0 mismatches; official adjudication and external SENTINEL
`NOT_RUN`).

**Phase 2 containment is a genuine product `FAIL`** (`164 PASS / 2 FAIL / 0
BLOCKED`, exit 1, 1 retained note, cleanup PASS;
`evidence/rc14-qualification-campaign/phase2-containment/`):
`contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failed
because an operator extra `lifeline_cidrs` egress destination returned `EPERM`
instead of `OK` while containment was armed; ingress and cloud exact-tuple
lifelines passed. Raw attempts 1–3 and `AMENDMENT_PHASE2_CONTAINMENT.md` are
preserved; no assertion was weakened. Fixing it changes the
artifact/object/source identity and requires full requalification. Live
production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
Phase 4 adjudication, 24 h real-environment measurement, the explicit
per-guest containment-armed `lsm/socket_create` check (5 total) and the
standalone/bare-host thirty-hook matrix remain `NOT_RUN` on the current
Release Candidate 14 object.

Historical records — the superseded rc.14 artifact `25208d21…` / object
`aa3449fd…` failed matrix (`evidence/rc14-kernel-matrix/`), the historical
`8d7a2ddc…`/11,553,136-byte artifact matrix PASS
(`evidence/rc14-kernel-matrix-rebuilt/`), focused validation
(`evidence/rc14-verifier-fix-validation/`) and aborted soak
(`evidence/rc14-soak-24h-aborted/`), and historical rc.13 and earlier
evidence — apply only to their own artifacts/objects and do not transfer.
Production remains `NOT QUALIFIED`.

## [0.1.0-rc.13] — 2026-12-28

Unpublished, untagged, and unqualified `0.1.0-rc.13` source candidate; no
rc.13 tag, package, published artifact or qualification record is claimed.
The candidate embeds the unchanged BPF object (2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
program sections / 90 program symbols / 75 logical programs). An unpublished,
unqualified portable candidate binary (`target/release/warden`, 11,535,288
bytes, SHA-256
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, built
with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`,
dynamically linked only to `libc` and `libm`; no `libgcc_s`,
`libssl`/`libcrypto` linkage) reports
`warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.

### Added

- Root easy-installer/bootstrap `install.sh`: explicit Linux/x86_64, glibc
  >= 2.34, kernel >= 5.14, BTF, cgroup v2, systemd, tools, disk, existing
  installation, SELinux and AppArmor prerequisite checks with read-only
  `--dry-run`/`--check-only`; interactive prompts read `/dev/tty` (never the
  `curl | bash` script stream) with safe defaults (`balanced`, `observe`,
  bridge off, heartbeat off, service not enabled or started).
- Non-interactive installer flags for profiles, mode, validated custom
  configuration, optional WardenCloud bridge and dead-man's-switch heartbeat
  (http private/loopback edge or https with mTLS certificate/key paths),
  secret files or environment fallbacks that are never printed or inherited by
  payload helpers, `--enable-service`/`--start-service` only on explicit
  request, `--prefix`, and atomic `--rollback-config`/`--restore-config`.
- Pinned tarball SHA-256 verification before extraction, archive path/symlink
  checks, and payload `--verify-only` delegation before any privileged write.
- Hardened portable tarball `install.sh`: supplied-config strict validation
  with the verified payload binary, same-directory atomic config/sample/backup
  writes, verified backups and rollback instruction for explicit
  `--replace-config`, post-install config validation with restore/cleanup on
  failure, symlink-target refusal, and `--test-mode` path overrides restricted
  under `/tmp`.

### Changed

- The tarball installer keeps an existing `/etc/warden/warden.toml` by
  default (writing the generated policy to `warden.toml.sample`), still
  never enables or starts the service, and uninstall continues to remove the
  broker-ids environment file while keeping policy and state.

### Verification

No Release Candidate 13 privileged qualification row has been executed on
this artifact/object: kernel compatibility matrix, broker/privileged tests,
live-connectivity and 24 h soak are `NOT_RUN`. Historical rc.10 evidence and
the completed rc.10 24 h soak `FAIL` (solely `soak.memory`, +27.4% against the
unchanged ≤25% bound) apply only to the rc.10 artifact/object and do not
transfer. Production remains `NOT QUALIFIED`.

## [0.1.0-rc.12] — 2026-12-28

Unpublished, untagged, and unqualified `0.1.0-rc.12` source candidate; no
rc.12 tag, package, published artifact or qualification record is claimed.
The candidate embeds the unchanged BPF object (2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
program sections / 90 program symbols / 75 logical programs). An unpublished,
unqualified portable candidate binary (`target/release/warden`, 11,535,288
bytes, SHA-256
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`, built
with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`,
dynamically linked only to `libc` and `libm`; no `libgcc_s`,
`libssl`/`libcrypto` linkage) reports
`warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.

### Fixed

- `ProcessIdentityEngine` now tracks removed/evicted record entries as
  tombstone debt and compacts its record table before tombstone churn can force
  a resize past the 8,192-record bound. This addresses the root cause of the
  rc.10 24 h `soak.memory` growth (`FAIL` solely on `soak.memory`, +27.4% vs
  the unchanged ≤25% bound) and adds the regression test
  `records_table_stays_bounded_under_eviction_churn`.

### Verification

No Release Candidate 12 privileged qualification row has been executed on
this artifact/object: kernel compatibility matrix, broker/privileged tests,
live-connectivity and 24 h soak are `NOT_RUN`. Historical rc.10 evidence and
the completed rc.10 24 h soak `FAIL` (solely `soak.memory`, +27.4% against the
unchanged ≤25% bound) apply only to the rc.10 artifact/object and do not
transfer. Production remains `NOT QUALIFIED`.

## [0.1.0-rc.11] — 2026-12-26

Unpublished, untagged, and unqualified `0.1.0-rc.11` source candidate; no
rc.11 tag, package, published artifact or qualification record is claimed.
The candidate embeds the rebuilt BPF object (2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
program sections / 90 program symbols / 75 logical programs). An unpublished,
unqualified portable candidate binary (`target/release/warden`, 11,534,136
bytes, SHA-256
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`, built
with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`,
dynamically linked only to `libc` and `libm`; no `libgcc_s`,
`libssl`/`libcrypto` linkage) reports
`warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.

### Changed

- Opt-in broker daemons use systemd socket activation (`warden-bpf.socket` and
  `warden-priv.socket`, `ListenSequentialPacket`, root-owned group-`warden`
  `0660` sockets, `RemoveOnStop=true`, `PartOf=warden.service`), with strict
  `LISTEN_PID`/`LISTEN_FDS`/fd-3 validation and `FD_CLOEXEC` handling.
- The egress packet state is stack-allocated and passed to the noinline
  helpers; the userspace agent TGID loader derives init-namespace TGID from
  `NStgid` and fails closed on missing/zero identity in kernel guards and the
  kill responder.

### Verification

No Release Candidate 11 privileged qualification row has been executed on
this artifact/object: kernel compatibility matrix, broker/privileged tests,
live-connectivity and 24 h soak are `NOT_RUN`. Historical rc.10 evidence and
the completed rc.10 24 h soak `FAIL` (solely `soak.memory`, +27.4% against the
unchanged ≤25% bound) apply only to the rc.10 artifact/object and do not
transfer. Production remains `NOT QUALIFIED`.

## [0.1.0-rc.10] — 2026-12-23

Unpublished, untagged, and unqualified `0.1.0-rc.10` source candidate; no
rc.10 tag, package, published artifact or qualification record is claimed. The
tree carries the product fixes committed at `9068737` (quarantine path,
network verdict filtering and crypto boundary), pinned `rustls`/`ring` with no
`libssl`/`libcrypto` linkage, the Phase 1c fixed-verb broker boundary, and the
phase-decomposed `warden_egress_pkt`. Qualification drivers in this tree
removed legacy-signature overrides so default v2 enforcement is exercised.
An unpublished, unqualified portable candidate binary was built once from this
tree with Zig targeting glibc 2.34 (`target/release/warden`, 11,155,672 bytes,
SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`,
highest required symbol `GLIBC_2.34`, reporting `warden 0.1.0-rc.10 — eBPF
object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`); it is not a qualification
artifact and has not been qualified. The embedded object is unchanged from
rc.9: 84 program sections / 90 program symbols (75 logical CO-RE eBPF programs:
32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup
egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield; plus 6
cross-kernel ABI variants and 9 `fentry` trampolines), 2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d`, `bpf/.built-from` source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`.

This rc.10 object has **not been requalified as a whole**. Executed from
scratch on this exact artifact/object: five guest-kernel rows `PASS` (253 PASS
/ 0 FAIL / 0 BLOCKED each; 1,265 PASS total) on Debian 12 `6.1.0-59-amd64`,
Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9
`5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu
24.04 `6.8.0-155-generic`, with all 30 BPF-LSM hooks attached; standalone
egress matrix `PASS` 96/96 and standalone kill-responder edge matrix `PASS`
49/49 on one Debian 13 guest; bare-host row `PASS` 57 PASS / 0 FAIL / 0
BLOCKED / 0 SKIPPED with host config unchanged on Debian 13 host kernel
`6.12.122+deb13-amd64`; clean-host installer/operator row `PASS` 84 PASS / 0
FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23 across boot IDs
`0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`)
on a fresh disposable Debian 13 VM;
`evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0 blocked=0`.
Preserved raw failed intermediate attempts (Ubuntu 22.04 attempt 1 250/3/0,
bare-host attempt 1 39/0/0 `row_rc=32`, clean-host attempts 1–3) are excluded
from PASS totals and documented in `evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md`
with harness-only `AMENDMENT-001`/`AMENDMENT-002`; no artifact/object byte
changed. The rc.10 qualification campaign executed Phase 1 live WardenCloud E2E
(3/3 rc=0), Phase 2 containment (`PARTIAL`, 156 PASS / 0 FAIL / 4 BLOCKED),
Phase 3 remote actions (`PARTIAL`, 50 PASS / 1 BLOCKED, cleanup PASS) and
Phase 4 FPFN (141/141 units, 0 blocked, 0 mismatch; detection raw attack TP 90
/ FN 0, enforcement raw attack TP 48 / FN 0, benign raw 39 units / adjudicated
33, informational A13 12 units; harness passes are not official Phase 4
TP/FN/TN/FP evidence). The 24 h soak (`docs/release/RC10_SOAK_PLAN.md`)
completed `FAIL` on this rc.10 artifact/object solely on `soak.memory` (+27.4%
vs the unchanged ≤25% bound); remaining standalone privileged qualification
rows are `NOT_RUN`; production remains `NOT QUALIFIED`. Frozen rc.9
(`93456cbe…` / `c050b2e6…`) and rc.8 (`034c7517…` / `de280808…`) evidence
applies only to those historical artifacts/objects and does not transfer.

## [0.1.0-rc.9] — 2026-12-21

Unpublished, untagged, and unqualified `0.1.0-rc.9` source candidate; no
rc.9 tag, package, published artifact or qualification record is claimed. An
unpublished, unqualified portable candidate binary was built from this tree
with Zig targeting glibc 2.34 (`target/release/warden`, 11,158,400 bytes,
SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, highest required symbol `GLIBC_2.34`, no
`libssl`/`libcrypto` linkage); it is not a qualification artifact and has not
been qualified. This
candidate fixes the P0/P1/P2 issues from the WARDEN v3 master audit (kernel LSM
attach/rollback and self-defense boundaries, containment and freezer safety,
cloud/TLS validation, detection and installer hardening), replaces host
OpenSSL linkage with pinned `rustls` = 0.23.46 and `ring` = 0.17.14 (no custom
crypto), adds the Phase 1c fixed-verb responder and privileged-identity
broker opted in via `--broker` / `--priv-broker`, and replaces the monolithic
inline `warden_egress_pkt` egress CFG with a small orchestrator over four
`noinline` BPF subprograms exchanging a fixed per-CPU scratch tuple
(`egress_pkt_state_map`), fixing the kernel-7.0 verifier instruction-limit
failure. The embedded eBPF object is
84 program sections / 90 program symbols (75 logical CO-RE eBPF programs: 32
observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup
egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield; plus 6
cross-kernel ABI variants and 9 `fentry` trampolines): 2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d`, `bpf/.built-from` source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`. This object
is unqualified as a whole — on the current Release Candidate 9 object the five
guest-kernel rows were separately executed from scratch and all passed 253 PASS / 0 FAIL /
0 BLOCKED each (1,265 PASS total) with all 30 BPF-LSM hooks attached on every
kernel, the standalone egress (96/96) and kill-responder (49/49) matrices
`PASS` on one Debian 12 guest; the bare-host qualification row `PASS`ed 57 PASS
/ 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on host kernel
`7.0.0-15-generic`; the clean-host installer/operator row `FAIL`ed its
pre-reboot phase on a fresh disposable Debian 13 VM with 57 PASS / 4 FAIL / 0
BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot `NOT_RUN`) on four
`systemctl reload` checks because the armed self-cgroup guard blocks systemd's
reload helper cgroup attach (`status=219/CGROUP`); `TOTALS.txt` records
`pass=1524 fail=4 blocked=0`; the rebuilt object's `warden_egress_pkt` passed a
kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed
42774 insns`; not a qualification row); earlier rc.9 v2 bare-host attempts on
the superseded rc.9 artifact/object are historical only (see `PRQ_05` §0.5);
and every remaining unexecuted privileged qualification row is `NOT_RUN`; the rc.8
five-guest-row evidence belongs only to the frozen artifact `034c7517…` /
historical object `de280808…` and must not be carried forward. Production
remains `NOT QUALIFIED`.
## [0.1.0-rc.8] — 2026-12-19

Unpublished, untagged, and not fully qualified. This candidate integrates the Wave-3
through Wave-8 hardening packages and rebuilds the embedded eBPF object to 82 program sections
(88 program symbols): 73 logical programs, six cross-kernel ABI variants and
nine `fentry` fast-path trampolines. The final unpublished, unqualified
portable candidate binary was built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`) for this rebuilt object
(`target/release/warden`, 9,897,368 bytes, SHA-256
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
`warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`); it is not
tagged, packaged, published or recorded as a qualification artifact. Its
`bpf/.built-from` source digest is
`709f8c8cf2067a60682a97e6017a26da33f20282bdd606b7316c44edcdbeb449` for object
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`
(2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`). Five guest-kernel rows were
executed on this exact final artifact/object and passed 253 PASS / 0 FAIL /
0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total) on Debian 12, Debian 13,
Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04, comprising 18 guest-row + 14
armed egress + 16 inode-guard + 9 baseline kill-responder + 196
twenty-eight-hook LSM checks per guest; one explicit containment-armed
`lsm/socket_create` check per guest is `NOT_RUN` and not counted as PASS. All
remaining rows — bare-host row, standalone exhaustive egress matrix, standalone
kill-responder edge matrix, real host containment, deep remote actions, Phase 2
posture, live WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
clean-host installer/operator row and 24 h soak — remain `NOT_RUN`, and
rc.6/rc.7 evidence belongs to its own artifacts and does not transfer. All
superseded rc.8 builds and objects — including the Wave-4 local binary
`99fcaf4e…` / object `9dab3b20…`, host-built candidate `a66ac5a5…`
(10,050,080 bytes, `GLIBC_2.39`, never qualified), loader-rejected `86608833…`,
verifier-rejected `dcf413fb…` / object `1885a842…`, intermediate artifacts
`b528f1b9…`, `4fb6df36…`, `4b6ecf7b…` / object `8a420213…`, `eecf464b…` /
object `17624b5d…` and verifier-failed object `9a94a653…` — are superseded and
must not be paired with this final artifact or object. Production remains
`NOT QUALIFIED`.

### Added

- **Guarded mount boundaries.** New `lsm/sb_mount`, `lsm/move_mount` and
  `lsm/sb_umount` hooks reject writes to guarded mount points and record the
  attempted `(dev, ino)` identity, with the same shadow/armed, root and
  `authorized_uid` semantics as the file guards.
- **Kernel BPF-map protection and attribute-read guarding.** `lsm/bpf_map`
  denies foreign writers to Warden's own maps while the agent is registered,
  and `lsm/inode_getattr` covers metadata-only reads of guarded inodes.
- **Taint propagation and container socket blocking.** `lsm/task_alloc`,
  `lsm/bprm_committing_creds` and `lsm/ptrace_access_check` propagate taint
  across task, exec and ptrace edges; `lsm/socket_create` blocks `AF_PACKET`
  sockets inside a contained cgroup.
- **Wave-3 regression coverage.** New guard, TCP DNS, runtime-config, XDP and
  containment tests, including fail-closed auto-guard merges and transactional
  XDP allowlist rollback.
- **Wave-4 post-audit regression coverage.** New tests cover BPF anonymous
  executable tainting, 4096-bucket XDP miss tracking, canonical shun
  boundaries, broad and IPv4-mapped-overlapping lifeline CIDR rejection,
  priority taint eviction, CIS shadow handling, nested-cgroup freeze refusal,
  priority spool isolation and fail-closed host-root binding.
- **Wave-5 read-only OS hardening posture.** New `[os_hardening]` policy and
  bounded probes for Secure Boot, kernel lockdown, IMA, and dm-verity, with
  explicit unknown/unsupported/permission-denied states, report-only
  `endpoint:os_posture` monitor deduplication, `--doctor` lines, four CIS checks
  (18 total), host-capability/baseline drift entries, and optional
  `os_hardening` cloud posture payload. Ships the `Secure Boot +
  lockdown=integrity` deployment profile
  (`docs/security/WARDEN_OS_HARDENING_PROFILE.md`,
  `scripts/hardening/warden-os-hardening-profile.toml`, and the read-only
  `scripts/hardening/verify_os_hardening.sh`). Warden never edits
  bootloaders, keys, kernel command lines, IMA policy, or dm-verity tables; the
  existing rc.8 qualification boundary is unchanged.
- **Wave-6 LSM self-defense boundaries.** New `lsm/task_kill`,
  `lsm/sb_pivotroot`, dual-arity `lsm/inode_setxattr` and
  `lsm/inode_removexattr`, and `lsm/file_ioctl` (including
  `FS_IOC_ENABLE_VERITY`) guards. `lsm/bpf` uses dual 3-arg/4-arg programs
  (`warden_guard_bpf` and `warden_guard_bpf_kernel`) selected from the kernel
  BTF prototype, blocking foreign BPF detach/update while allowing kernel-side
  calls. The shipped systemd unit keeps `PrivateDevices=true` with no
  misleading `/dev/mapper/control` access directive, so dm-verity fails closed
  to `unknown` under `User=warden`.
- **Wave-7 containment and preflight hardening.** Added
  `WARDEN_GUARD_ALLOW_INIT` and automatic guarding of Warden's own
  `cgroup.kill`/`cgroup.freeze`, a `BPF_MAP_FREEZE` gate with
  `WARDEN_BPFLOAD` telemetry before `enforce_armed()`, BTF arity preflight for
  the xattr LSM hooks, and a coalescing SIGHUP rate limiter
  (`SIGHUP_MIN_INTERVAL`).
- **Wave-8 self-cgroup and descriptor hardening.** `self_cgroup_control_paths()`
  now includes `cgroup.procs` and is pinned at startup in
  `guarded_inode_storage`; cgroup drift emits
  `endpoint:self_tamper: Warden cgroup path drifted`. `socket_create` blocks
  `AF_PACKET`, `AF_XDP` (44) and `SOCK_RAW` (3) during containment, and
  `file_receive` enforces `guard_inode` plus full `anon_inode:[io_uring]`
  matching.
- **Wave-6/7/8 regression coverage.** Added self-defense, hardening and
  dual-arity BTF-selection tests covering the new hooks, guarded init/self-cgroup
  behavior, `BPF_MAP_FREEZE` ordering, drift detection, socket blocking and
  FD-passing guards.

### Fixed

- **Fail-closed guard merging.** Auto-guarding an `authorized_exe` inode and
  its ancestor directories now clears any prior `authorized_uid` grant and
  `ALLOW_ROOT`, so an existing policy cannot keep authorizing a rewrite of the
  pinned binary or its parent.
- **Overmount evidence retention.** `sync_guarded_inodes` retains a stale
  guarded key when a tracked path now resolves to a wanted key on a different
  device, keeping sticky overmount detection and its tamper finding intact.
- **Critical LSM attach rollback.** Missing critical additive LSM programs and
  partial attach failures now fail as `endpoint:self_degraded` and roll back
  every attached critical and base link instead of silently continuing.
- **Runtime-config tamper detection.** Applied-state tracking covers all
  runtime slots, including egress, XDP, wire-tap, containment and emit gates,
  so a failed write is retried instead of being recorded as applied.
- **Bounded DNS stream reassembly.** The TCP DNS assembler keys streams by
  direction, accepts the full 65,535-byte RFC 1035 frame, resynchronizes after
  malformed length prefixes and enforces per-stream and aggregate memory
  budgets with oldest-first eviction.
- **UDP telemetry gating.** `cgroup/sendmsg4` and `cgroup/sendmsg6` emit
  CONNECT telemetry only for UDP datagrams while still judging every socket
  type through the egress policy.
- **XDP and containment cleanup.** XDP allowlist sync/set/clear operations are
  transactional on failure, and containment lift now logs failed enforcement
  and XDP cleanup as `endpoint:self_degraded` instead of discarding errors.
- **RASA-006 explanation consistency.** The detector no longer emits an
  explanation that contradicts the recorded decision.
- **Fail-closed kernel executable binding.** Host-root executable binding now
  fails closed when kernel `(dev, ino)` is unavailable instead of trusting an
  unverified path identity.
- **Anonymous executable taint propagation.** Anonymous RWX mappings and
  RW-to-RX `mprotect` transitions taint the task through kprobe/fentry.
- **XDP and containment boundaries.** XDP rate limiting uses 4096 per-CPU
  miss buckets, shun lookups walk canonical prefix boundaries, and lifeline
  CIDRs reject broad and IPv4-mapped-overlapping IPv6 ranges with a bounded
  extra-CIDR list.
- **Priority delivery and eviction.** Critical/SelfTamper/SelfDegraded
  records use a bounded priority spool channel so low-severity floods cannot
  starve them; pending taint and persistence queues evict lower-priority
  entries first, and spool deficit targeting is capped.
- **Process and remote-action identity.** PID reuse drops stale unanchored
  identity state, pidfd takedown re-verifies kernel-thread identity and
  `/proc/<pid>/stat`, and freeze requests recursively refuse cgroups containing
  protected, live-protected, init, self or supervisor PIDs.
- **Quarantine protections.** Quarantine refuses additional system, SSH,
  container, dynamic-loader and scheduler paths and files.
- **CIS authorization fail-closed.** Missing or unreadable `/etc/shadow`
  reports `Unknown` rather than `Pass`.
- **Hardened proc parsing.** `/proc/<pid>/stat` parsing avoids slice panics
  on malformed input.
- **Wave-5 OS hardening review fixes.**
  - IMA `ascii_runtime_measurements`/`binary_runtime_measurements` read a
    bounded 16 KiB leading prefix instead of rejecting files over 512 KiB;
    hash algorithm discovery is parsed from the prefix.
  - dm-verity is `active` only with the `dm_verity` module present and a
    `CRYPT-VERITY-`/`VERITY-` UUID; `dm/name` is completeness metadata and no
    longer proves verity via a `verity*` prefix.
  - Kernel probes verify `fstatfs` superblock magic (efivarfs, securityfs,
    sysfs, procfs) on opened descriptors so bind-mounted regular files are
    reported `unknown`.
  - `require_dm_verity = true` gates `Hardened`/`Baseline`; absent/unsupported
    is a known failure (`Standard`) and unknown leaves the tier `Unknown`.
  - The report-only monitor re-emits `ima_violations` whenever the violation
    counter increases while the issue remains active; `reset()` clears the
    counter and active keys.
  - CIS evaluates the configured `[os_hardening]` policy, reports
    `CIS-BOOT-2` against the configured `minimum_lockdown`, and SIGHUP/refresh
    propagate `[os_hardening]` into the cloud posture worker context.
  - The read-only verifier reports an existing efivars directory with missing
    variables as `unknown` (exit 2); `unsupported` is reserved for an absent
    efivars directory.
- **Wave-5 OS hardening second-round review fixes (`W5-R2-01` … `W5-R4-01`).**
  - IMA `evidence_complete`, baseline, `Hardened`, and `CIS-IMA-1 = Pass` now
    require `runtime_measurements_count > 1`; a stock kernel with only the
    single `boot_aggregate` entry emits `ima_no_runtime_measurements`
    (`Medium` optional, `High` when `require_ima`) and CIS reports
    `Warn`/`Fail`, never `Pass`.
  - Weak IMA hash algorithms (`sha1`/`md5`) emit `ima_weak_hash_algorithm`
    (`Medium`) and cannot reach `Hardened`, which requires SHA-256 or stronger.
  - The 16 KiB IMA measurement-prefix parser trims at the last complete
    newline before UTF-8 decoding (with lossy fallback), so a multi-byte
    filename split at the boundary no longer drops the hash algorithm.
  - Production dm-verity verification uses the read-only `DM_TABLE_STATUS`
    ioctl on `/dev/mapper/control` to require a literal `verity` target type
    and status `V`; `dm/uuid` is metadata only; status `C` reports
    `corrupted`/High and fails CIS. Verified devices are cross-checked against
    `/proc/self/mountinfo` for a read-only `/` or `/usr` mount, adding
    `verity_mounts`, `corrupted_devices`, `system_mount_verified`, and
    `table_status_verified`; required `unmounted`/`unknown` states fail closed.
  - The lockdown probe verifies `/sys/kernel/security` is securityfs
    (unmounted → `unknown`), `parse_lockdown_mode` requires exactly one valid
    bracketed token, and unobserved active modes display `unknown`/`unsupported`
    instead of `"none"`.
  - Required IMA incomplete evidence now resolves to tier `Unknown` instead of
    `Baseline`; active IMA violations map to `CapabilityState::Unavailable`.
  - `CIS-BOOT-2` enforces at least `integrity` even when
    `minimum_lockdown = "none"`.
  - `KernelIntegrityMonitor` uses the shared `O_NOFOLLOW` + `fstatfs`-verified
    reads for `/proc/modules`, securityfs files, tainted state, lockdown, and
    hardening sysctls.
- **Wave-5 OS hardening third-round review fixes (`W5-R5-01` … `W5-R5-05`).**
  - dm-verity accepts a mapping only when the active table is non-empty and
    every target is literally `verity` with status `V`; mixed tables such as
    `verity` + `linear` are rejected, any `verity` `C` target marks the device
    `Corrupted`, and an unknown status on any `verity` target fails closed to
    `Unknown`.
  - dm-verity mount verification uses only the last (effective) mountinfo
    record for `/` and `/usr`, so an earlier read-only verity entry shadowed by
    a writable overmount no longer verifies the system mount.
  - `dm_table_status` checks `DM_BUFFER_FULL_FLAG` (`flags` at offset 28),
    retries once with a 64 KiB data buffer, and returns an error if the buffer
    is still full instead of treating the incomplete response as an empty table.
  - `verify_os_hardening.sh` verifies live efivarfs (`de5e81e4`) and securityfs
    (`73636673`) magic via `stat -f -c '%t'`, checks the security directory and
    lockdown file, and parses lockdown as whitespace-separated tokens requiring
    exactly one fully bracketed valid token.
  - `KernelIntegrityMonitor` verifies `/sys/module` against `SYSFS_MAGIC` and
    `/sys/kernel/tracing/enabled_functions` against tracefs or debugfs magic
    before reading ftrace hooks or crossing module evidence.
- **Wave-6/7/8 review fixes.**
  - `lsm/bpf` loads a dual-arity 3-arg/4-arg program pair chosen from BTF
    (`BPF_PROG_3ARG`/`BPF_PROG_4ARG`), so both older kernels and the Linux 7.0
    4-argument LSM prototype are covered; `warden_guard_bpf_kernel` allows
    kernel-originated calls and the legacy variant guards detach/update.
  - The service unit drops the ineffective `/dev/mapper/control` device access
    directives; the node is `0600 root:root`, so dm-verity fails closed to
    `unknown` instead of claiming access the `warden` user does not have.
  - Self-cgroup control paths include `cgroup.procs`, drift detection reports
    `endpoint:self_tamper: Warden cgroup path drifted`, containment blocks
    `AF_PACKET`/`AF_XDP`/`SOCK_RAW`, and `file_receive` enforces `guard_inode`
    and full `anon_inode:[io_uring]` matching.

## [0.1.0-rc.7] — 2026-12-17

Unpublished, untagged, and not qualified. This candidate fixes the source-code
issues flagged across the four RASA review waves, rebuilding the embedded eBPF
object to 64 entries. No privileged qualification has been run against the
rc.7 object: compatibility, armed-enforcement, containment, live-delivery and
24 h soak rows are `NOT_RUN`, and rc.6 evidence belongs to its own artifact and
does not transfer. Production remains `NOT QUALIFIED`.

### Fixed

- **BPF lifecycle authorization.** Lifecycle commands are authorized only by an
  explicit `allow_loader_exes` entry, an exact non-deleted trusted runtime
  executable path (`TRUSTED_BPF_LIFECYCLE_EXES`), or Warden's own pid when the
  current executable matches; `comm` is never trusted, and unreadable or
  deleted executables still fire.
- **Kernelfs mount exemptions.** Outside the app cgroup, high-risk kernelfs
  mounts are suppressed only for explicit `allow_sources`, an exact
  non-deleted trusted or allowlisted actor executable, or `MS_REMOUNT=32`;
  inside the app cgroup they always fire. `comm` is never consulted.
- **Verified sticky-origin classification.** Sticky-origin classification comes
  only from the verified executable basename (`classify_sticky_origins` /
  `merge_sticky_origins`), never `comm`. `AncestorHop` carries an explicit
  synthetic marker for test placeholders, and `verified_name()` returns the
  verified executable basename (with `" (deleted)"` stripped) except on
  synthetic hops. Lineage, cloud/AI defense ancestor checks and binary
  provenance consume `verified_name()`, and synthetic RASA-075 placeholders
  still classify.
- **Atomic staged quarantine with rollback cleanup.** `quarantine_file` stages
  the original leaf in its same parent directory through an open directory fd
  and unique `.stage` name, verifies the staged `dev/ino` against the hashed
  fd, writes payload/metadata, then unlinks the staged leaf. `abort_quarantine`
  removes payload/metadata and restores the staged leaf on mismatch or any
  post-staging failure.
- **Release security gate.** Replaced the production
  `CString::new("/").unwrap()` in `src/remote_control.rs` with a static C
  string literal; `scripts/check_release_security.py` passes.
- **Inventory and regression coverage.** Updated shipped inventory expectations
  and documentation to the 64-entry / 52-logical-program object (30
  observational, 6 fexit, 9 BPF-LSM hooks including `lsm/inode_link`, 4 cgroup,
  2 cgroup_skb, 1 XDP; plus 3 cross-kernel ABI variants and 9 fentry
  fast-path trampolines). Added regression tests for lifecycle trust,
  kernelfs exemptions, spoofed sticky origins, synthetic ancestor
  classification and quarantine post-staging rollback.

## [0.1.0-rc.6] — 2026-12-15

Unpublished, untagged, and not qualified. This candidate fixes a real armed
egress enforcement failure that rc.5 shipped with: the agent could not attach
its cgroup hooks on any tested kernel, so the rc.5 "armed" egress row was a
failure, not a qualification. The embedded eBPF object is unchanged
(`241dd44b…`, 1,744,440 bytes); only the userspace attach mode, one systemd
unit, the installer wiring and the qualification harness changed.

### Fixed

- **Armed egress attach (`src/loader.rs`).** aya 0.13 forwards
  `CgroupAttachMode` as `bpf_link_create.flags`. The kernel's cgroup link path
  rejects any non-zero flags with `EINVAL` and installs links with
  `BPF_F_ALLOW_MULTI` internally, so `AllowMultiple` made every
  `cgroup/sock_addr`, `cgroup_skb/egress` and `cgroup_skb/ingress` attach fail.
  All three sites now use `CgroupAttachMode::Single` (flags 0), the only valid
  mode on the link path used by every kernel this project supports (`>=` 5.7;
  the supported floor is 5.14). Verified armed on 5.14, 5.15, 6.1, 6.8 and
  6.12.
- **Phase 6 harness readiness (`scripts/phase6_privileged_validation.sh`).**
  The harness dialled the namespace listener before Python had bound it, so a
  startup race was reported as `traffic.baseline_no_agent`; it now waits for
  the listener to accept. It also waited for a log line the agent never emits;
  it now detects `egress enforcement: ARMED` and requires `hooks 4/4
  attached`. Both were harness defects, and both are recorded as such rather
  than as enforcement results.
- **Startup on a stock kernel (`systemd/warden-tracefs.service`).** The shipped
  unit could not start on a clean Debian 13.8 VM: aya 0.13 discovers tracefs
  with `read_dir()` and reads `events/<cat>/<name>/id`, and a stock kernel mounts
  tracefs `0700 root:root`, so `User=warden` was denied before the first sensor
  existed. The fix is a scoped group grant, not a DAC capability: a new oneshot
  remounts `/sys/kernel/tracing` with `gid=warden,mode=0750`, which makes the
  existing `0440` `id` files group-readable and the root directory
  group-traversable. `warden.service` gained `Wants=`/`After=` on it (not
  `Requires=`, so a failed grant still lets the guardian start and fail loudly).
  No `CAP_DAC_READ_SEARCH` is added; `/etc/shadow`, `/proc/1/mem` and `/root`
  stay denied for `warden`, and the earlier `FAIL` evidence is preserved
  (`PRQ_08` §9).
- **Clean-export leak scan on live-test paths.** `scripts/qualification/run_guest_matrix.sh`
  and the three `#[ignore]`d live WardenCloud tests hard-coded a workstation
  path under `/home/<user>/Desktop/WardenCloud/bin/warden-cloud`, which the
  release-security clean-export scan correctly rejected as a leaked local
  path. The tests now read `WARDEN_CLOUD_BIN` (default
  `/usr/local/bin/warden-cloud`) and the matrix script installs the binary at
  `/root/qual/bin/warden-cloud` and passes that variable. Harness-only; the
  artifact and object are unchanged. Also applies `cargo fmt` to the rc.6
  test files so the rustfmt gate is clean.

### Changed (2026-12-16)

- **Reversible tracefs grant lifecycle.** The rc.6 grant unit applied
  `gid=warden,mode=0750` but could not take it back: it had no `ExecStop`, so a
  stop or uninstall left the group owner on tracefs until reboot, and an
  unrelated `mount -o remount` reset the options while `RemainAfterExit=yes`
  kept `systemctl restart warden` from re-running it. The grant now lives in
  `/usr/local/libexec/warden/warden-tracefs-grant` (`apply`/`check`/`restore`,
  `a98ffdad…`): `apply` records the pre-grant owner/mode once in
  `/run/warden-tracefs-grant.state` and is idempotent, `restore` puts the
  recorded owner/mode back, and `check` verifies the grant as the service
  account with an actionable error. `warden-tracefs.service` runs
  `apply`/`restore` and adds `PartOf=warden.service`; `warden.service` runs
  `check` before its config pre-check; `make uninstall` and the installer stop
  the units and call `restore` before deleting the helper and units. Unit
  hashes are now `warden.service` `53a33484…` and `warden-tracefs.service`
  `1a082a02…`. Because the unit changed, the clean-host row was re-run on a
  fresh Debian 13.8 VM and recorded in `PRQ_08` §11; the artifact
  `80828fb0…` and object `241dd44b…` are unchanged. While active, the `warden`
  group can read kernel trace data, an accepted residual risk (row 50 of
  `WARDEN_FINAL_KNOWN_LIMITATIONS.md`)

### Added

- **Durable rc.6 qualification harness.** `scripts/qualification/guest_row.sh`
  (artifact identity, read-only self-test, four generated profiles, live
  observe attach, a live persistence detection, and the four privileged kernel
  tests), `inode_guard_live.sh` (shadow → armed → disarm file denial through
  the shipped agent and a real `bpf` LSM), `kill_responder_live.sh` (anchored
  victim, outside SIGTERM, responder takedown, unprotected control),
  `scripts/qualification/eight_hook_matrix.py` (per-hook eight-hook armed
  matrix: each of the eight BPF-LSM hooks individually exercised for shadow
  allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid allow,
  unrelated control allow, and `SIGHUP` disarm allow + shadow finding; 74
  checks per guest), `tests/freeze_thaw_privileged.rs` (real cgroup v2 freezer
  through `remote_control::set_cgroup_freeze`),
  `tests/live_cloud_freeze_thaw.rs` (signed WardenCloud
  `freeze_cgroup`/`thaw_cgroup` round-trip on a real cgroup v2 leaf) and
  `run_guest_matrix.sh` (one row per guest, PASS/FAIL/BLOCKED counted from the
  `CLASSIFICATION` lines).
- **Live host-containment harness.** `scripts/qualification/containment_live.py`
  drives the real daemon, a real cgroup v2 leaf, native XDP on a throwaway veth
  pair and a loopback WardenCloud mTLS/SSE control plane; it covers signed
  `contain_host`/`lift_containment`, lifeline reachability, non-lifeline
  TCP4/UDP4/TCP6/UDP6 egress `EPERM`, XDP ingress drop, real map catchalls,
  signed findings ingest, diagnostics while contained, the armed denial
  counter, session severing, restart rehydration and fail-open detach,
  `SIGHUP` reapply, the `auto_lift_secs` deadline, `emergency_disarm` latch and
  no-hooks refusal.
- **Exhaustive live egress matrix.** `scripts/qualification/egress_matrix_live.py`
  (96 checks per guest) extends the armed egress row with direct
  TCP4/UDP4/TCP6/UDP6 traffic, `SIGHUP` shadow→armed and armed→shadow
  transitions with counter proof, a rule change while armed with
  policy-generation advance, `extra_cgroups`, sibling confinement,
  non-matching port/protocol/address controls, and a `cgroup_path` change
  classified restart-required followed by a real restart that moves enforcement
  and detaches the old cgroups. It runs in one throwaway loopback-only network
  namespace with three throwaway cgroup v2 leaves and removes them at teardown.
- **Pre-registered rc.6 24 h soak plan.** `docs/release/RC6_SOAK_PLAN.md`
  fixes the artifact and tool SHA-256 values, the 24 h schedule, the unchanged
  rc.2 acceptance criteria, the resource bounds and the evidence export before
  any run. It is `NOT_RUN`; no rc.6 soak has executed.
- **Live kill-responder edge matrix.**
  `scripts/qualification/kill_responder_matrix_live.py` (49 checks per guest)
  extends the 9-check baseline with safe defaults (all four `respond.kill_*`
  false observes the same classes and kills nobody), repeated takedown at one
  anchored uid-65534 victim, an unprotected control, protected-sender
  `action=refused`, `SIGHUP` disarm and re-arm proven by behaviour, and live
  `process_creation`/`network_connect`/`privilege_change`/`file_tamper` kills.
  It uses one throwaway cgroup v2 leaf, one throwaway root-owned work directory,
  throwaway binaries, a `127.0.0.1`-only listener and one throwaway daemon, and
  verifies that nothing survives teardown.
- **Scoped tracefs grant unit and its wiring.**
  `systemd/warden-tracefs.service` (remount `gid=warden,mode=0750`, ordered
  after `sys-kernel-tracing.mount` and `systemd-sysusers.service`, re-applied via
  `PartOf=sys-kernel-tracing.mount`), installed and uninstalled by the `Makefile`
  and `scripts/install_wizard.sh`, listed in the evidence manifest, and guarded
  by `warden_v6_35_tracefs_read_is_a_scoped_group_grant_not_a_dac_capability`,
  which fails if either unit grants `CAP_DAC_READ_SEARCH`, if the dependency is
  `Requires=`, or if the grant directives disappear.

### Known issues

- **Resolved in rc.6, recorded for the record: the shipped unit originally did
  not start on a stock kernel.** On a clean Debian 13.8 VM
  (`6.12.121+deb13-amd64`, systemd 257) the artifact installed and
  `warden --check` passed, but every `ExecStart` of `warden.service` exited 1
  with `tracefs not found`; the start limiter tripped after eight attempts.
  `/sys/kernel/tracing` and `/sys/kernel/debug` are `0700 root:root`, aya 0.13
  needs `read_dir()` on one of them, and `User=warden` deliberately lacks
  `CAP_DAC_READ_SEARCH`. The `OnFailure=` deadman unit alerted on every failed
  attempt. A diagnostic drop-in adding `CAP_DAC_READ_SEARCH` made the same
  lifecycle start armed, deny a root write to a guarded inode, apply `SIGHUP`
  disarm/re-arm, keep the old armed policy across an invalid reload, alert on an
  invalid restart, and auto-start armed after a real VM reboot; that drop-in
  changes the documented security posture and is not a qualification. That
  `FAIL` remains preserved (`PRQ_08` §9). The row is now `PASS` on the shipped
  units with `warden-tracefs.service` (`PRQ_08` §10).

### Evidence

- Five guest rows on artifact `80828fb0…` (object `241dd44b…`): **655 checks,
  655 PASS, 0 FAIL, 0 BLOCKED** — 131 per guest on Debian 13 `6.12`, Debian 12
  `6.1`, Rocky Linux 9.9 `5.14`, Ubuntu 22.04.5 `5.15` and Ubuntu 24.04.5
  `6.8`. The armed egress matrix is 14/14 and the eight-hook per-hook matrix
  is 74/74 on every one of the five kernels.
- Standalone exhaustive egress matrix on the same five guest kernels, same
  artifact: **96 PASS / 0 FAIL / 0 BLOCKED on each (480 PASS total)**, exit 0,
  cleanup verified on every guest (no leftover agent, namespace or throwaway
  cgroup). It covered direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, a
  rule change while armed with generation advance, disarm back to shadow with
  counter proof, `extra_cgroups`, sibling confinement, non-matching
  port/protocol/address controls, and `cgroup_path` change/restart
  classification. Boundary: loopback-only throwaway namespaces; two attached
  cgroups plus one sibling; one `cgroup_path` change/restart cycle;
  `pkt_arm` stayed false (no established-connection cutoff test); E-09 forced
  `map_full` insert remains `NOT_RUN`; not run on the bare host and not a soak.
- Standalone live kill-responder edge matrix on the same five guest kernels and
  artifact: **49 PASS / 0 FAIL / 0 BLOCKED on each (245 PASS total)**, exit 0,
  cleanup verified on every guest (no leftover agent, cgroup, listener or work
  process). It proved safe defaults, two successive takedowns at one anchored
  victim, an unprotected control, a protected-sender `action=refused`,
  `SIGHUP` disarm/re-arm, and live `process_creation`, `network_connect`,
  `privilege_change` and `file_tamper` `action=killed` records. Boundary:
  loopback-only traffic; one anchored victim per phase; PID-reuse, self/init
  and unproven/unverifiable identity branches remain unit-test-only; not run on
  the bare host and not a soak.
- Bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) on the same artifact:
  **57 PASS / 0 FAIL / 0 BLOCKED** with the host's pre-existing invalid
  `/etc/warden/warden.toml` isolated in a private mount namespace (host file
  verified unchanged). The initial execution against the live host config was
  57 PASS / 1 FAIL (`selftest.exit` because that file is rejected by
  `--config-validate`); it is preserved and not counted as PASS. The eight-hook
  matrix was not run on the bare host, so that row remains the 57-check set.
- E-09 live insert-refusal telemetry: `NOT_RUN`, now with a reproduced blocker
  rather than an untried row. On the Debian 13 guest, over-capacity policies
  are refused by the config loader at `--check` before attach (257 exact deny
  rules → 514 keys against 256; 4,097 IPv4 CIDRs against 4,096), and a valid
  policy starts from empty maps with a bounded desired set and dynamic-entry
  eviction before the insert loop, so no natural full-map insert is reachable
  on this object. The three regressions remain the only proof of the
  `map_full` counter. Probe logs are recorded with the other raw evidence.
- Clean-host install/service/reload/deadman on a second fresh Debian 13.8 VM
  (`6.12.121+deb13-amd64`, systemd 257, one vCPU), same artifact
  `80828fb0…`, shipped wizard and units including `warden-tracefs.service`:
  `PASS`. Start reached `ARM_OBSERVED`, `EVENT_LOOP_OBSERVED`, `GUARD_RESOLVED`;
  the grant produced `750 root:warden` root and `440 root:warden` tracepoint
  ids; `CapEff` was `000000c000281020` with no DAC capability and `/etc/shadow`,
  `/proc/1/mem` and `/root` stayed denied for `warden`; the armed root write to
  the guarded inode was denied with an unchanged SHA-256; `SIGHUP` disarm
  applied in 3,061 ms (write allowed) and re-arm in 2,070 ms (write denied); an
  invalid reload was rejected while the armed policy and `active` state were
  preserved; an invalid restart ended `Result=exit-code` with four deadman
  alerts; recovery re-armed; and after a real reboot (`boot_id 6a72ea3f…`) both
  units were up, the grant was re-applied, `arm=true` held and the write was
  denied. The remount was also measured on Debian 12 `6.1.0-58-amd64` and
  Ubuntu 22.04 `5.15.0-208-generic`. Boundary: one VM, one kernel, one armed
  guarded inode; egress/kill reboot persistence is not covered. The pre-grant
  `FAIL` (`tracefs not found`, 8 attempts, 18 deadman alerts across the
  diagnostic boots) is preserved and is not counted as PASS.
- Three live cross-process tests against the real WardenCloud binary passed on
  the Debian 13 guest (`tests/live_cloud_e2e.rs`, `tests/phase2_posture_e2e.rs`,
  `tests/live_cloud_freeze_thaw.rs`); the last drove a signed
  `freeze_cgroup`/`thaw_cgroup` round-trip on a real disposable cgroup v2 leaf
  and observed the reserved `init.scope` refusal ACKed `FAILED` with state
  unchanged.
- Real host containment on the Debian 13 disposable VM
  (`6.12.121+deb13-amd64`) on the same artifact: **168 PASS / 0 FAIL /
  0 BLOCKED** via `scripts/qualification/containment_live.py` against real
  cgroup v2 egress hooks, native XDP on a throwaway veth pair and WardenCloud
  `1a362e95…` over loopback mTLS/SSE. It was not run on the bare host. After a
  local `auto_lift_secs` deadline the agent restores kernel state and traffic
  but WardenCloud still reports the node `contained=true` until an operator
  sends `lift_containment`.
- Post-arm reboot persistence is now observed under the shipped units for one
  armed guarded inode (real reboot, `arm=true`, guarded write still denied); it
  is not yet observed for egress or kill-responder arming, so default safety
  stays `PARTIAL`. Egress SIGHUP shadow/armed/disarm, guarded-file SIGHUP
  arm/disarm and kill-responder SIGHUP disarm/re-arm are exercised. Also not
  run: E-09 live insert-refusal telemetry, the eight-hook matrix and containment
  on the bare host, and the 24 h soak (its criteria are pre-registered in
  `docs/release/RC6_SOAK_PLAN.md`; no rc.6 soak has run). The separate claim to
  read guarded `0600` application files as `warden` is not satisfied by the
  tracefs-only grant and remains open.

## [0.1.0-rc.5] — 2026-12-14

Unpublished, untagged, and not qualified. This candidate integrates the three
open workstreams — the audit-fix set, the Phase 1 realtime control plane, and
the Phase 2 posture/compliance agent — onto the rc.4 ring fix. The embedded eBPF
object is unchanged (`241dd44b…`, 1,744,440 bytes), but **no compatibility
matrix, bare-host row, armed-enforcement matrix, or soak has run on this
source tree**: every qualification row is `NOT_RUN` and the candidate is
explicitly unqualified.

### Added

- **Realtime Cloud control plane (`src/cloud_sync.rs`, `src/main.rs`,
  `src/config.rs`).** The agent can hold a persistent outbound
  `GET /api/v1/agent/stream` SSE connection for sub-second command and policy
  wakeups, with automatic fallback to the existing poll loop. `stream_enabled`
  defaults to `true` only when `[cloud_control]` is enabled; the stream is
  verified against the same pinned Ed25519 key and mTLS transport as polling.
- **Signed deep remote actions (`src/cloud_sync.rs`, `src/remote_control.rs`,
  `src/containment.rs`).** In addition to the existing
  `reload_policy`/`quarantine_ip`/`unquarantine_ip`/`emergency_disarm`/
  `collect_diagnostics` allowlist, the agent accepts `contain_host`,
  `lift_containment`, `kill_process`, `freeze_cgroup`, `thaw_cgroup`,
  `quarantine_file`, and `fetch_forensics`. Each command is bound to
  `node_id`, an expiry no longer than one hour, a canonical payload SHA-256, and
  an Ed25519 signature over `id|node_id|action|payload_sha256|expires_at`; IDs
  are replay-ledgered, `pid <= 1` is refused, signals are allowlisted, process
  start times are pinned, and file access uses `O_NOFOLLOW`.
- **Host containment (`src/containment.rs`, `src/loader.rs`, `src/xdp.rs`).**
  `contain_host` engages cgroup egress and XDP denial as one transaction with a
  Cloud/DNS/default-route lifeline, optional session severing, optional
  auto-lift, and restart recovery. It refuses to engage when no kernel network
  hook is attached, and `lift_containment` restores the exact previous arm
  state.
- **Phase 2 posture agent (`src/inventory.rs`, `src/cis_audit.rs`,
  `src/cloud_sync.rs`).** Periodic package inventory (dpkg/apk), delta and hash
  upload to `POST /api/v1/agent/posture`, CIS hardening evaluation, drift
  events, and the signed `set_posture`/`scan_posture` commands. `posture_enabled`
  defaults to `true` when cloud control is enabled, with a 300 s delta interval
  and a 21,600 s full resync.
- `tests/phase1_remote_control.rs`, `tests/live_cloud_e2e.rs`, and
  `tests/phase2_posture_e2e.rs` cover the merged capabilities, including a live
  cross-process run against the WardenCloud server.

### Fixed

- **F-01 pid-recycle refusal (`src/respond.rs`, `src/events.rs`).** Before the
  protected-set and recorded-identity checks, the responder now refuses to
  signal a pid whose `/proc` start time postdates the kernel event that named
  it, computed from `CLOCK_BOOTTIME`/`CLOCK_MONOTONIC` lineage. It never refuses
  when the clocks or tick rate are unavailable.
- **`egress_pkt_arm` cannot be armed without an attached program
  (`src/loader.rs`).** `set_egress_pkt_arm(true)` now bails when
  `warden_egress_pkt` is not attached, because writing the arm slot without the
  program would leave already-established connections uncut.
- **Guarded-inode capacity accounting (`src/loader.rs`).** Enforcing and
  observing inserts share one `live_at_start` count, so a map that starts full
  is reported as full instead of relying on a brittle `E2BIG` string match.
- **Zero-mask guarded files are refused (`src/config.rs`).** The deny-mask
  error now names the real intents (`read`, `write`, `exec`) and points
  watch-only paths at `[[sensitive_files]]`.
- **TLS PEM trust is opened through the trusted-directory walk
  (`src/tls.rs`, `src/secure_fs.rs`, FINDING-006).** Certificate and key files
  are read with `open_trusted_read` under an explicit `TrustPolicy::tls()`
  instead of a direct path open.
- **Ed25519 verification no longer short-circuits on length
  (`src/hmac.rs`).** Verification and comparison data are handled in constant
  time for equal-length inputs.
- **`AtomicWriteError::UnsafeParentPermissions` reports the parent's real mode
  (`src/secure_fs.rs`).** The message no longer claims a sticky bit or
  group-write exemption that the policy does not implement.
- Fixed `clippy::needless_question_mark` in `clock_ns` so the merged tree passes
  `-D warnings`.

### Changed

- Version identity moves to `0.1.0-rc.5`; rc.4 remains a source-only historical
  row for object `241dd44b…`, and the rc.1/rc.2/rc.3 artifacts, their matrices,
  and the rc.2 soak `FAIL` and rc.3 `soak.ring_drops` `FAIL` are unchanged.
- Test fixtures for the live TLS end-to-end runs pin the server certificate to
  `0o644`. The product TLS policy is unchanged; the fixtures now satisfy it on
  hosts with `umask 002`.

## [0.1.0-rc.4] — 2026-12-14

Unpublished, untagged, and not qualified. This candidate replaces the rc.3
ring-buffer path. No compatibility matrix and no soak have run on its eBPF
object, so every qualification row is `NOT_RUN`.

### Fixed

- **Ring-buffer reservation is counted and non-recursive (`bpf/warden.bpf.c`).**
  All 26 sensor reserve sites now call one `warden_reserve_event(kind)` helper,
  whose only `bpf_ringbuf_reserve` failure path increments the per-kind
  `ringbuf_drops` counter. A reserve that fails can no longer return in silence:
  the earlier per-site copy of that logic could lose events without attribution.
- **Baked ring raised to 4 MiB (`bpf/warden.bpf.c`, `src/config.rs`,
  `config/*.toml`, `scripts/soak/soak.toml`).** The rc.3 6 h short soak lost 329
  events in the ~7.6 s attach/setup window with the 256 KiB ring. The new
  `[runtime] ring_size_kib` default is `4096`. The proposed silent startup gate
  and 75 % priority-shed policy are deliberately **not** adopted: both would
  hide or reclassify loss, and neither has a pre-registered soak criterion.
- `tests/accept_flow_abi` now verifies the counted helper for `WARDEN_FLOW`, and
  `tests/ringbuf_drop_counter` rejects a reintroduced startup gate, priority
  query, or direct reserve site.

### Changed

- Version identity moves to `0.1.0-rc.4`. The rc.3 object and its five-row
  matrix, `BLOCKED` bare-host row, and 6 h short soak remain historical evidence
  for that object and do not transfer.

## [0.1.0-rc.3] — 2026-12-13

Source candidate for the next experimental Release Candidate. It is **not
tagged, not published, and not qualified**: the embedded eBPF object
`69442fb3…` (1,803,232 bytes, 63 program entries) has no five-kernel
compatibility matrix and no 24 h soak. The rc.2 object remains the last
published artifact, and its 24 h soak `soak.cpu` **FAIL** (mean 18.45 %, p95
20.18 %, bound 15 %) is retained unchanged.

### Added

- **Nine `fentry` fast-path trampolines (`bpf/warden.bpf.c`):** `commit_creds`,
  `security_file_mprotect`, `security_inode_create`, `security_inode_rename`,
  `security_inode_unlink`, `security_ptrace_access_check`,
  `security_socket_connect`, `security_task_kill`, and `wake_up_new_task` now
  share their hook bodies with the kprobe entries and attach through BTF
  trampolines where the kernel supports them, falling back to kprobes
  otherwise. The object grows from 54 to 63 entries.
- **Bridge keep-alive (`src/bridge.rs`):** A pooled plain-TCP or mTLS connection
  is reused across delivery batches instead of repeating the TCP handshake and
  OpenSSL handshake per batch. HTTP/1.1 framing is parsed strictly: `close`,
  `keep-alive`, `Content-Length`, and chunked transfer encoding are honored, and
  ambiguous/conflicting framing is refused rather than guessed.
- **`CFG_AGENT_TGID` runtime slot (`bpf/warden.h`, `src/loader.rs`):** Warden
  publishes its own tgid only inside the initial PID namespace so self-procscan
  `ptrace` noise is dropped before `bpf_ringbuf_reserve`, without blinding
  observation of external actors.

### Changed

- **Provenance tier cache (`src/detect.rs`):** A bounded five-second memo per
  `(pid, starttime)` avoids re-inspecting packaged/trusted binaries on every
  event; failed inspections are never cached, and in-place binary replacement is
  re-verified within the TTL.
- **Event-scoped enrichment (`src/detect.rs`):** Per-event process/scope
  enrichment is released with the event instead of accumulating unbounded state.
- **State reclamation (`src/process_identity.rs`, `src/coverage_upgrade.rs`,
  `src/ransomware_defense.rs`, `src/stage3_hardening.rs`):** Exited-PID state is
  reclaimed by `(pid, starttime)` and batched eviction replaces repeated
  O(N²) scans.
- **merged-usr scans (`src/binary_provenance.rs`):** SUID/capability directory
  walks deduplicate resolved `(dev, ino)` pairs, so `/bin → /usr/bin` and
  `/sbin → /usr/sbin` are each visited once.

### Fixed

- **Privilege-change precedence (`src/detect.rs`):** A `staging_binary_privesc`
  root jump no longer masks the richer `uid_to_root` finding for an actor the
  ordinary judge already reports. The staging finding is built lazily and used
  only where ordinary attribution is silent (outside app scope, or behind a
  comm-only expected-privilege match); an operator-pinned
  `expected_privilege_exes` path remains an explicit authorization.
- **Resolver starvation (`src/bridge.rs`):** IP literals, including bracketed
  IPv6, are parsed locally, cached, and never consume one of the two bounded
  DNS slots, so concurrent first deliveries to a literal address cannot fail
  closed on resolver-gate saturation.
- **Benchmark flake (`tests/perf_full_bench.rs`):** The wall-clock Phase 2
  benchmark is `#[ignore]`d by default; run it explicitly with
  `--ignored=full_phase2_benchmark_and_verification`.

### Qualification

- Five-kernel matrix on object `69442fb3…`: `NOT_RUN`.
- 24 h soak on object `69442fb3…`: `NOT_RUN`.
- Armed-enforcement qualification on object `69442fb3…`: `NOT_RUN`.

A `SKIP`, `NOT_RUN`, or `BLOCKED` is never reported as a `PASS`.

## [0.1.0-rc.2] — 2026-12-11

Security hardening release (`warden_v9` + `warden_v9.1`) remediating all 137 `v8`
audit findings and all 17 `v9` verification follow-ups, rebuilding `bpf/warden.bpf.o`
(54 programs), and synchronizing live operational docs, ABI tests, and SBOM/CI gates.

### Security

- **Cloud Control-Plane & Anti-Rollback (`V9-H01`, `V9-M02`, `W8-H19`, `W8-M33`):** Unified `process_apply_receipt()` across main poll loop, 250 ms sleep-slice fast-ACK drain, and shutdown drain so active signed bundle/shun caches always persist atomically with anti-rollback state; gated disk hydration on `!is_state_degraded_locked()`, `apply_signed_bundles`, `apply_signed_shuns`, and `loaded.xdp_effective()`.
- **Wire Tap & DNS Pinning (`V9-H02`, `W8-H07`):** Raised `WARDEN_WIRE_MAX_PAYLOAD` from `384` to `1024` bytes (`struct warden_wire_meta` = `1088` bytes) to capture full 512B DNS and standard EDNS0 answers without truncating trailing `A`/`AAAA` records, and added `wire_len` / `WARDEN_WIRE_FLAG_TRUNCATED` truncation telemetry in `DnsPinnedPolicyEngine`.
- **Ransomware & Persistence-Rename Containment (`V9-H03`, `V9-M01`, `W8-H14`):** Evaluated ransomware lifecycle and `check_ransom_kill` before persistence-rename early returns; restricted `FileOpStage::Write` in `judge_access()` strictly to `WARDEN_INTENT_WRITE` events and guaranteed `AccessDenied` findings are never masked.
- **Mount & Container Isolation (`V9-M03`, `V9-M06`, `V9-M07`, `W8-H02`, `W8-M48`, `W8-M50`, `W8-M51`):** Preserved literal `"/"` in `move_mount(2)` `service_path()` decoding; fixed bare writable staging directory checks (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`) and cmdline symlink/segment splitting; prevented exited container processes from falling back to host-namespace binary inspection or host `mntns` snapshots.
- **Infrastructure Self-Lockout & Quarantine (`V9-M08`, `V9-L04`, `W8-M08`, `W8-M16`):** Protected resolved `extract_infra_ips()` on both startup and `SIGHUP`; made LPM permanent-CIDR-DENY elision protocol- and port-aware so port-scoped quarantines are never skipped for unrelated ports.
- **eBPF & LSM Coverage (`V9-M04`, `W8-L01`, `W8-M01`):** Rebuilt `bpf/warden.bpf.o` with 54 programs including `lsm/inode_rmdir` (`warden_guard_inode_rmdir`), `kprobe/wake_up_new_task`, `kprobe/security_inode_link`, `kprobe/security_inode_symlink`, `BPF_MAP_TYPE_LRU_HASH` migrations, and `WARDEN_NET_VOLUME_MAX = 4096` mirrored in `loader::NET_VOLUME_MAX`.

### Fixed

- **Spool & Config Durability (`V9-L02`, `V9-L03`, `V9-L05`):** Replaced raw `0x00` bytes in `src/config.rs` with `'\x00'`; preserved `0o640` (`root:warden`) config permissions on post-rollback safety restore; repaired valid unterminated JSON spool tails by appending `b'
'` + `fsync` rather than truncating.
- **Detection & Export Hygiene (`V9-L06`):** Gated exfiltration read correlation on `!a.denied`; anchored `SiemFileExporter` open/rotate/reopen on a live validated `DirFd` (`openat`/`renameat`); validated CIDR syntax prior to capacity checks in `IocEngine::add_cidr()`; added Low-severity telemetry on `[cmdline_truncated]` exec events.
- **CI, SBOM & ABI Contract Suites (`V9-M05`, `V9-L01`):** Fixed `scripts/check_release_security.py` lexer-stripped scanning, allowlisted `src/main.rs`, resolved all 12 production `.expect()` sites, updated all 6 ABI integration tests, and synchronized SBOM and Tier 1/Tier 2 documentation.

## [0.1.0-rc.1] — 2026-12-09

Release Candidate 1 (`v0.1.0-rc.1`) is a source candidate rebuilt over
`serde_json` 1.0.157. One portable artifact was requalified on five kernels.
This is release-candidate evidence only: no soak was run, and production
remains `NOT QUALIFIED`.

### Fixed

- **D1 (agent):** a signed node revocation is now persisted even when a rotation envelope is co-served; a rotation failure after a verified revocation is non-fatal. A revoked identity stops re-pinning a key and stops polling `fleet-security`, so it no longer floods `no_trusted_verification_key_available` every interval.
- **D2 (agent/server):** the server keeps at-least-once rotation delivery, the agent treats `old_key_id_mismatch` (already on the new key) as a benign no-op, and the server withholds rotation from revoked nodes.
- **D3 (agent):** the audit chain head (`next_seq`, `last_hash`) is persisted to `/var/lib/warden/audit_chain_head.json` (atomic temp+rename, `0600`, `O_NOFOLLOW`) and resumed on restart, so a routine restart no longer resets the chain and latches `TAMPER_SUSPECTED`.
- **D4 (agent):** the daemon's own uplink IPs and its own state-dir writes are excluded from network and file-tamper findings (not a blanket PID blind), removing the self-noise that dominated the fleet.
- **D5 (server):** command creation for a `REVOKED` node returns `409` instead of a signed command that can never be polled.
- **D6 (agent):** `--check` now reports the heartbeat uplink as `MUTUAL TLS` when it is mTLS, instead of claiming cleartext.
- **eBPF, kernel 7.0:** null-check the nullable `file` argument of `lsm/mmap_file` before `BPF_CORE_READ`.

### Changed

- Rebuilt over `serde_json` 1.0.157 after the dependency security refresh merged as PR #45, and bumped the package, both lockfiles and the configuration banner to `0.1.0-rc.1`.
- Requalified one portable artifact (`d2dde3fd…`, object `253dc6f1…`, 1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`) on five kernels: Debian 12 `6.1.0-57`, Rocky Linux 9.9 `5.14.0-741` (2 `io_uring` SKIPs), Ubuntu 22.04 `5.15.0-208`, Debian 13 `6.12.118`, Ubuntu 26.04 `7.0.0-15-generic`. Status remains release candidate; no soak was run.

### Added

- `tp/io_uring/io_uring_create` — the 48th embedded program — reports unexpected
  `io_uring` ring creation as `endpoint:bpf_load`
  (`io_uring_evasion_ring_create`, `T1014`/`T1106`). The runtime allowlist is
  decided from a verified, non-deleted executable whose path is under a standard
  system/runtime prefix (with explicit staging-prefix rejection), never from the
  spoofable `comm`. The directory test is a path prefix, not an ownership check.
  The tracepoint is attached best-effort; a kernel without it is reported, not
  fatal.
- Guarded-file binary-inode pinning: `[[enforce.guarded_files]].authorized_exe`
  resolves a single binary to `(dev, ino)` and the BPF-LSM check compares it
  against `task->mm->exe_file` (`WARDEN_GUARD_REQUIRE_EXE`), so a compromised
  shell under the same authorized uid is still denied. The per-inode policy is
  now 32 bytes (four `u32` + `dev`/`ino`); `--check` rejects a non-absolute
  `authorized_exe` instead of failing closed silently at runtime.
- Kernel-layer Cloud IMDS detection (`analyze_cloud_imds_connect`) for
  `169.254.169.254`, `100.100.100.200` and `fd00:ec2::254`, independent of
  `cmdline`, so shell-less agents are visible.
- Multi-hop recon-burst correlation (`ReconBurstTracker`) keyed on
  `(uid, immediate parent)`.
- High-risk taint TTL of 24 hours for guarded-key access, RWX staging and ptrace
  injection (baseline remains 15 minutes), with ptrace taint propagation and a
  surfaced eviction counter.

### Changed

- `AlertBudgetController` now applies its global 60-second cap to Low/Medium and
  High/Critical findings in separate windows, so a low-severity flood cannot
  starve critical security findings.
- `README_TECHNICAL_REFERENCE.md`, `DESIGN.md`,
  `docs/ARCHITECTURE_V2_WORLD_CLASS.md` and the coverage matrix now describe 48
  programs, seven LSM guards, the io_uring sensor and the new detection surfaces.

## [0.1.0-beta.2] — 2026-12-02

Second public beta candidate (`v0.1.0-beta.2`). Source-only, observe-first,
and hardening toward production qualification. The eBPF suite now ships
**47 CO-RE programs**: twenty-one observational sensors (adding
`kprobe/security_move_mount`), six volume counters, seven BPF-LSM file guards
(adding `lsm/file_mprotect`), four optional `cgroup/sock_addr` egress hooks,
two `cgroup_skb` packet/wire-tap hooks (`cgroup_skb/egress`,
`cgroup_skb/ingress`), six `set*id` credential-attempt probes, and one optional
line-rate XDP shield (`SEC("xdp")`). The capability boundary is pinned by
`tests/capability_matrix.rs` and described in `README.md` and `DESIGN.md`.

### Added

- Phase 1–3 Network Plane (`src/egress.rs`, `src/wire_tap.rs`, `src/xdp.rs`,
  `src/dpi_meta.rs`): multi-cgroup `LPM_TRIE` CIDR egress policy with kernel TTL
  expiry and `cgroup_skb/egress` packet cutoff, `cgroup_skb/ingress` DNS/TLS/QUIC
  wire-metadata tap with resolver-verified/cgroup-scoped DNS pinning, and
  optional line-rate `xdp` wire shield (`xdp_allow_v4|v6`, `xdp_shun_v4|v6`,
  per-CPU `LRU_PERCPU_HASH` flood rate limiter, kernel-native TCP SYNPROXY).
- Bidirectional signed control plane (`src/cloud_sync.rs`): Ed25519-verified
  policy bundles, mTLS with IP-literal SNI suppression, and replay-bounded
  allowlisted remote defensive actions.
- Hardening (`lsm/file_mprotect`, `kprobe/security_move_mount`, `O_NOFOLLOW` +
  `fstat` + `fgetxattr` in `executable_context()`, strict `uid == 0 && fsuid == 0`
  in `allow_root`, and atomic `umask(0o077)` socket binding in `dpi_meta.rs`).

- Zero-content-read taint tracking (`src/taint.rs`, `src/detect.rs`): processes
  that touch sensitive or guarded inodes, or stage anonymous RWX memory, are
  tainted; taint propagates across `sched_process_fork`, is cleared on
  `sched_process_exit`, and escalates a `Critical`
  `exfiltration_from_tainted_lineage` finding on an external connection without
  reading file contents.
- Anonymous `mmap(PROT_WRITE|PROT_EXEC)` observation through
  `kprobe/security_mmap_file`. The LSM `mmap_file` hook cannot see
  `file == NULL` because the kernel types that argument as trusted, so the
  null-branch design was replaced; the LSM hook remains file-backed and
  deny-capable (`691c098`).
- Six `set*id` LSM entry/return probes (`security_task_fix_setuid`,
  `security_task_fix_setgid`, `security_task_fix_setgroups`) with the
  documented 12-byte `cred_pending` ABI.
- Heartbeat mTLS and signed cloud uplink (`src/heartbeat.rs`, `src/bridge.rs`,
  `src/tls.rs`); the wire and trust contract is documented in
  `docs/CLOUD_INGEST_CONTRACT.md`.

### Security

- **VULN-14** (`src/tls.rs`): removed the `lstat -> File::open` TOCTOU on mTLS
  CA/cert/key files with atomic `O_NOFOLLOW | O_CLOEXEC` + `fstat`
  regular-file/size checks, and refuse group- or world-accessible client
  private keys.
- **VULN-15** (`src/config_engine.rs`): resolve `systemctl` by absolute path
  instead of a relative `PATH` lookup.
- **VULN-16** (`src/config_engine.rs`): bounded, no-follow reads and atomic
  writes for `migrate`, `rollback`, `snapshot`, `drift`, and `backup_file`.
- **VULN-17** (`src/events.rs`, `src/procscan.rs`): bound `/proc/<pid>/cmdline`
  reads to 16 KiB.
- **VULN-18** (`src/detect.rs`, `src/main.rs`): preserve the tamper-evident
  audit chain (`seq` + `prev_hash`) across `SIGHUP` reloads.

### Fixed

- **GAP-1** (`src/loader.rs`): match the kernel-truncated map name
  `net_volume_stat` (15 bytes) instead of the 16-byte source spelling, ending
  spurious `maps DRIFT` / `bpf_map_identity DEGRADED` states.
- **GAP-2** (`src/main.rs`): drop the previous `Detector` before rebuilding on
  `SIGHUP` and return freed glibc arenas with `malloc_trim(0)`.
- **GAP-3**: remove the empty `docs/security/PRQ_FINAL_TEST_WRITE.md` leftover.

### Documentation

- New `docs/CLOUD_INGEST_CONTRACT.md`, `docs/ARCHITECTURE_V2_WORLD_CLASS.md`,
  and `docs/ENTERPRISE_DEPLOYMENT_GUIDE.md`.
- Public README sensor inventory updated to all 42 shipped programs.
- `SECURITY.md` private-channel record updated: GitHub Private Vulnerability
  Reporting is enabled and was verified through the repository API on
  2026-12-02. Notification monitoring and one harmless end-to-end report remain
  `NOT_TESTED` and are still required before a tagged release.

### Known limitations (unchanged, see `docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md`)

- Live SENTINEL/cloud delivery is not qualified; cloud uplink is new and
  observe-only.
- One kernel/distribution has representative armed VM proofs; broader
  compatibility is `UNKNOWN`.
- Long-duration soak is `UNKNOWN`; full enforcement matrices are
  `PARTIAL`/`NOT_RUN`.
- Not qualified. Enable response or enforcement only in an isolated,
  disposable evaluation environment.

## Historical pre-Beta preparation (not a release)

The following entries document work completed during pre-Beta public-repository preparation. They are retained for historical traceability and do not describe the current release status.

### Added

- Public repository infrastructure: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md` (public policy), `CHANGELOG.md`, `SUPPORT.md`,
  `THIRD_PARTY_NOTICES.md`, `.gitignore`, `.gitattributes`, a pinned and
  least-privilege GitHub Actions workflow, issue/PR templates, a private
  vulnerability reporting form, Dependabot configuration, and a safe
  `config/warden.example.toml`.
- OSR-FINAL-03 candidate preparation: hardened CI pins, truthful support and
  disclosure gates, and a dated reconciliation of the intentional
  `warden2.zip` deletion. No publication or tag was created.
- Sanitized public evidence summaries and the PRQ-01/02/03/09 reports under
  `docs/release/` and `docs/security/`.
- `scripts/test-privileged.sh`: dedicated privileged qualification runner with an
  explicit `SKIP` (exit 77) convention.

### Changed

- Privileged BPF-LSM runtime test is now `#[ignore]`d in the default Rust suite;
  a skipped qualification can no longer be counted as a passing test.
- `config/warden.toml` sample permission corrected from `0664` to `0640`.
- Makefile build/test targets made lockfile-consistent (`--locked`).
- Public-facing documentation reconciled with M15/M16 evidence: IPv6 UDP volume
  `LIVE_VALIDATED_M15`, denial-axis terminology, and evidence boundaries.

### Fixed

- Misleading-success state where arming file enforcement reported `arm=true`
  while no BPF-LSM program was attached (see `docs/release/PRQ_02_SECURITY_REVIEW.md`).
- Incomplete secret redaction in health output (see same report).

### Known limitations (not fixed — see `docs/release/WARDEN_KNOWN_LIMITATIONS.md`)

- Live SENTINEL delivery: `BLOCKED` (no authorized staging environment).
- Additional kernels/distributions: `UNKNOWN`.
- Long-duration soak: `UNKNOWN`.
- Full armed kill, BPF-LSM and cgroup egress matrices: `NOT_RUN` / `PARTIAL`
  (representative disposable-VM cases passed on one kernel; see
  `docs/release/PRQ_FINAL_ENFORCEMENT_PROOF.md`).
- Not qualified.

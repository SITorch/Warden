# WARDEN — Public Release Candidate 14 Release Notes (`v0.1.0-rc.14`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ
> and inbound links. The Public Release Candidate 14 Release Notes below
> describe the current candidate; the Release Candidate 13, 12, 11, 10, 9, 8,
> 7, 6, 5, 4, 2, 1 and Beta 2 notes retained after the superseded markers are
> historical record only.

> **Current candidate is not published.** `v0.1.0-rc.14` is an unpublished,
> untagged, unqualified source candidate; no rc.14 tag, package, published
> artifact or qualification record is claimed. There is no published rc.14
> binary asset. The current artifact/object completed the 2026-12-31
> qualification campaign and standalone rows in fresh disposable VMs (all
> deleted after the run; no protected VM touched): five-kernel guest matrix
> `PASS` 5/5 (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu
> 24.04; 252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 PASS / 0 FAIL / 0 BLOCKED
> total; `evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive egress
> `PASS` 96/0/0, standalone kill-responder edge matrix `PASS` 49/0/0, bare-host
> `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, and synthetic 24 h
> soak `PASS` 15/15 pre-registered criteria (`evidence/rc14-soak-24h-rebuilt/`).
> Campaign Phase 1 runtime `PASS` 3/3, Phase 2 posture/CIS `PASS` 5/5, Phase 3
> remote actions `PASS` 51/51, Wave-5 hardening `PASS` 28/28, and the Phase 4
> bounded local harness `PASS` smoke 47/47 and full 141/141 (3 repeats; official
> adjudication and external SENTINEL `NOT_RUN`). **Phase 2 containment is a
> genuine product `FAIL`: 164 PASS / 2 FAIL / 0 BLOCKED**, with
> `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failing
> because an operator extra `lifeline_cidrs` egress destination returned `EPERM`
> while containment was armed (`evidence/rc14-qualification-campaign/`; raw
> attempts 1–3 and amendment preserved). Fixing it changes the
> artifact/object/source identity and requires full requalification. Live
> production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
> official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment measurement
> and the explicit per-guest containment-armed `lsm/socket_create` check remain
> `NOT_RUN` on the current Release Candidate 14 object. Production remains
> `NOT QUALIFIED`.

The rc.14 working tree rebuilds the embedded eBPF object with
verifier-compatible guard programs for Linux 5.14/5.15 and 6.8 (restored
`guard_fd_inode` sequence-liveness sentinel, bounded single-walk netlink
message scan, guarded `file_ioctl` program), fixes the
`privileged.xdp_cgroup` verifier budget failure by canonicalizing the parsed
packet tuple through a per-CPU array scratch map (`egress_pkt_scratch`) across
the noinline `warden_egress_pkt` phases, adds the out-of-process plugin
system (`src/plugins/`: manifest validation, bounded protocol, host supervisor,
example plugins and the webhook notifier), and hardens the installer paths. It
keeps the rc.13 one-command installer, the rc.12 Wave-19 fixes and
`ProcessIdentityEngine` tombstone-debt compaction fix, and the hardened
tarball installer.

The rc.14 candidate embeds **84 program sections / 90 program symbols** (**75
logical CO-RE eBPF programs**, including 32 observational sensors, 6 `fexit`
volume counters and thirty BPF-LSM guarded-file/process-hardening hooks, plus
4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield, 6
cross-kernel ABI variants and 9 `fentry` fast-path trampolines). The rebuilt
embedded eBPF object is 2,190,632 bytes, SHA-256
`78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
`7cc7028511f5bce3`; `bpf/.built-from` source digest is
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`. An
unpublished, unqualified portable candidate binary was built once from this
tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol
`GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no
`libgcc_s`, `libssl`/`libcrypto` linkage): `target/release/warden`,
11,553,976 bytes, SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`,
reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a
7cc7028511f5bce3)`. It is not tagged, packaged, published or recorded as a
qualification artifact. **This object/artifact has not been requalified as a
whole**, and production remains `NOT QUALIFIED`.

**Historical evidence does not transfer.** The historical `8d7a2ddc…`
11,553,136-byte rc.14 artifact's matrix PASS
(`evidence/rc14-kernel-matrix-rebuilt/`), focused validation
(`evidence/rc14-verifier-fix-validation/`) and aborted soak
(`evidence/rc14-soak-24h-aborted/`) apply only to that superseded artifact and
do not transfer. The earlier five-kernel guest matrix on the superseded rc.14
artifact `25208d21…` / object `aa3449fd…` failed (3 PASS / 2 FAIL; 1,258 PASS /
2 FAIL / 0 BLOCKED; Debian 13 and Rocky Linux 9.9 failed solely on
`privileged.xdp_cgroup`, verifier `ENOSPC`/`StorageFull`) and is preserved
under `evidence/rc14-kernel-matrix/`; it does not transfer. The historical rc.13
candidate (`3e90970e…` / object `45d1cd2f…`, 2,239,312 bytes) had every
privileged qualification row `NOT_RUN` and no rc.13 soak was started; its
one-command installer and statements apply only to rc.13. The historical rc.12
candidate (`c71522d2…` / object `45d1cd2f…`) carried the `ProcessIdentityEngine`
tombstone-compaction fix; every privileged qualification row on rc.12 was
`NOT_RUN` and no rc.12 soak was started. The historical rc.11 candidate
(`aff6aafa…` / object `45d1cd2f…`) had every privileged row `NOT_RUN`. The
historical rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` evidence
(five guest-kernel rows, standalone egress 96/96 and kill-responder 49/49
matrices, bare-host row 57/0/0/0, clean-host row 84/0/0, campaign Phases 1–4
closeout) applies only to that historical artifact/object; its completed 24 h
soak **`FAIL`** solely on `soak.memory` (+27.4% against the unchanged ≤25%
bound; other 14 criteria `PASS`; raw evidence under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`) applies only to
rc.10 and does not transfer to rc.14. Frozen rc.9 (`93456cbe…` /
`c050b2e6…`) and rc.8 (`034c7517…` / `de280808…`) evidence and all earlier
evidence likewise apply only to those historical artifacts/objects. The last
published pre-release remains `v0.1.0-rc.2`.

## Status (Release Candidate 14)

| Item | State |
|---|---|
| Version | `0.1.0-rc.14` (unpublished, untagged, unqualified source candidate) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.14` |
| Portable candidate binary | Unpublished, unqualified portable candidate: `target/release/warden`, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, built with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6`, `libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`; not a qualification artifact |
| Embedded eBPF object | 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3` (rebuilt for verifier-compatible guard programs and `privileged.xdp_cgroup` verifier budget; 42 maps including per-CPU array `egress_pkt_scratch`); 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit`, thirty BPF-LSM, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines); not requalified as a whole |
| Provenance stamp | `bpf/.built-from` source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` |
| Qualification artifact | None recorded; no rc.14 tag, package or published artifact |
| Privileged qualification rows | On the current 11,553,976-byte artifact / object: five-kernel guest matrix `PASS` 5/5 (1,260 PASS / 0 FAIL / 0 BLOCKED; `evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive egress `PASS` 96/0/0, standalone kill-responder edge matrix `PASS` 49/0/0, bare-host `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, synthetic 24 h soak `PASS` 15/15 (`evidence/rc14-soak-24h-rebuilt/`), Phase 1 runtime 3/3 `PASS`, Phase 2 posture/CIS 5/5 `PASS`, Phase 3 remote actions 51/51 `PASS`, Wave-5 28/28 `PASS`, Phase 4 bounded local harness 141/141 `PASS` (official adjudication `NOT_RUN`). **Phase 2 containment `FAIL` 164 PASS / 2 FAIL / 0 BLOCKED** — genuine product failures `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` (extra `lifeline_cidrs` egress blocked while contained). Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment measurement, explicit per-guest `lsm.socket_create.containment_armed_denied` and standalone/bare-host thirty-hook matrix remain `NOT_RUN` on the current Release Candidate 14 object |
| Tag / GitHub Release | None for `v0.1.0-rc.14`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 14

- **Verifier-compatible guard programs.** Linux 5.14/5.15 and 6.8 verification
  fixes: restored the `guard_fd_inode` sequence-liveness sentinel and
  `WARDEN_ACCESS_NO_EMIT` guard, kept `warden_guard_file_ioctl` loadable, and
  flattened `warden_netlink_msg_has_xdp` into a single bounded walk while
  preserving fail-closed semantics.
- **Out-of-process plugin system.** Manifest validation, bounded protocol,
  host supervisor, capability handling, example plugins and the
  `warden-webhook-notifier` reference plugin.
- **Installer hardening.** Bootstrap and tarball installer path-handling,
  validation and privilege-boundary hardening.
- **Current portable candidate identity.** The current rc.14 portable binary
  was built with Zig 0.14.1 targeting glibc 2.34: 11,553,976 bytes, SHA-256
  `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes
  (fnv-1a 7cc7028511f5bce3)`. The earlier `8d7a2ddc…` 11,553,136-byte binary
  is superseded and does not transfer.
- **Verifier-budget fix for `privileged.xdp_cgroup`.** `warden_egress_pkt`
  now parses once into a per-CPU array scratch map (`egress_pkt_scratch`) and
  the noinline observe/exact/LPM phases reload the canonical packet tuple;
  existing map names and key layouts are unchanged. The five-kernel guest
  matrix on the current artifact/object `PASS`ed 5/5 (252 PASS / 0 FAIL / 0
  BLOCKED per guest; 1,260 / 0 / 0 total;
  `evidence/rc14-kernel-matrix-71248152/`).
- **2026-12-31 campaign, standalone rows, soak and genuine Phase 2 failure.**
  On the current artifact/object, standalone exhaustive egress, standalone
  kill-responder, bare-host, clean-host and the synthetic 24 h soak all
  passed; campaign Phases 1, 2-posture, 3, Wave-5 and Phase 4 bounded local
  harness passed; Phase 2 containment failed two genuine lifeline checks and
  remains a product `FAIL` requiring a new artifact/object and full
  requalification. Remaining rows are `NOT_RUN`; rc.14 is not qualified.

## Superseded — Release Candidate 13 (unpublished, historical record) (`v0.1.0-rc.13`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ
> and inbound links. The historical Release Candidate 13 Release Notes below
> describe that superseded candidate; the Release Candidate 12, 11, 10, 9, 8, 7, 6,
> 5, 4, 2, 1 and Beta 2 notes retained after the superseded markers are
> historical record only.

> **Historical candidate record (superseded by rc.14).** `v0.1.0-rc.13` is an unpublished,
> untagged, unqualified source candidate; no rc.13 tag, package, published
> artifact or qualification record is claimed. There is no published rc.13
> binary asset. No Release Candidate 13 privileged qualification row has been
> executed: the kernel compatibility matrix, standalone egress and
> kill-responder matrices, bare-host and clean-host rows, qualification campaign
> Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert
> refusal, official Phase 4 TP/FN/TN/FP adjudication and 24 h soak are all
> `NOT_RUN` on the Release Candidate 13 object. Production remains
> `NOT QUALIFIED`.

The rc.13 working tree keeps the rc.12 Wave-19 fixes, hardening and the
`ProcessIdentityEngine` tombstone-debt compaction fix, and adds a professional
one-command installation capability. The root `install.sh` bootstrap checks
prerequisites (Linux/x86_64, glibc ≥ 2.34, kernel ≥ 5.14, BTF, cgroup v2,
systemd, required tools, disk space, existing installation, SELinux/AppArmor
warnings), verifies the pinned tarball SHA-256 before extraction, verifies the
extracted payload, and offers interactive configuration choices with safe
defaults (`balanced` profile, `observe` mode, bridge off, heartbeat off,
service not enabled or started). Non-interactive flags cover automation; atomic
configuration writes, verified backups and rollback are provided, secrets are
never printed, and the service is enabled/started only on explicit request. The
inner `packaging/tarball/install.sh` preserves an existing configuration unless
`--replace-config` is given with a verified backup and validates configuration
with `warden --config-validate --strict` (never touching host runtime paths for
validation).

The rc.13 candidate embeds **84 program sections / 90 program symbols** (**75
logical CO-RE eBPF programs**, including 32 observational sensors, 6 `fexit`
volume counters and thirty BPF-LSM guarded-file/process-hardening hooks, plus
4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield, 6
cross-kernel ABI variants and 9 `fentry` fast-path trampolines). The embedded
eBPF object is 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; `bpf/.built-from` source digest is
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`. An
unpublished, unqualified portable candidate binary was built once from this
tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol
`GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no
`libgcc_s`, `libssl`/`libcrypto` linkage): `target/release/warden`,
11,535,288 bytes, SHA-256
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`,
reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a
83cad63398ba88b5)`. It is not tagged, packaged, published or recorded as a
qualification artifact. **This object/artifact has not been requalified as a
whole**, and production remains `NOT QUALIFIED`.

**Historical evidence does not transfer.** The historical rc.12 candidate
(`c71522d2…` / object `45d1cd2f…`) carried the `ProcessIdentityEngine`
tombstone-compaction fix; every privileged qualification row on rc.12 was
`NOT_RUN` and no rc.12 soak was started. The historical rc.11 candidate
(`aff6aafa…` / object `45d1cd2f…`) had every privileged row `NOT_RUN`. The
historical rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` evidence
(five guest-kernel rows, standalone egress 96/96 and kill-responder 49/49
matrices, bare-host row 57/0/0/0, clean-host row 84/0/0, campaign Phases 1–4
closeout) applies only to that historical artifact/object; its completed 24 h
soak **`FAIL`** solely on `soak.memory` (+27.4% against the unchanged ≤25%
bound; other 14 criteria `PASS`; raw evidence under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`) applies only to
rc.10 and does not transfer to rc.13. Frozen rc.9 (`93456cbe…` /
`c050b2e6…`) and rc.8 (`034c7517…` / `de280808…`) evidence and all earlier
evidence likewise apply only to those historical artifacts/objects. The last
published pre-release remains `v0.1.0-rc.2`.

### Status (Release Candidate 13, historical)

| Item | State |
|---|---|
| Version | `0.1.0-rc.13` (unpublished, untagged, unqualified source candidate) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.13` |
| Portable candidate binary | Unpublished, unqualified portable candidate: `target/release/warden`, 11,535,288 bytes, SHA-256 `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, built with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6`, `libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`; not a qualification artifact |
| Embedded eBPF object | 2,239,312 bytes, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5` (unchanged from rc.12); 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit`, thirty BPF-LSM, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines); not requalified as a whole |
| Provenance stamp | `bpf/.built-from` source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` |
| Qualification artifact | None recorded; no rc.13 tag, package or published artifact |
| Privileged qualification rows | All `NOT_RUN` on the Release Candidate 13 object: five guest-kernel rows, standalone egress and kill-responder matrices, bare-host row, clean-host installer/operator row, campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment false-positive/availability measurement |
| Tag / GitHub Release | None for `v0.1.0-rc.13`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

### What changed in Release Candidate 13 (historical)

- **One-command installer.** Root `install.sh` provides prerequisite checks,
  interactive configuration choices, automation flags, pinned-tarball hash
  verification before extraction, payload verification, atomic config
  writes/backups/rollback, secret-safe prompts, and safe defaults (`balanced`,
  `observe`, bridge/heartbeat off, service not enabled or started). The inner
  `packaging/tarball/install.sh` preserves existing configuration unless
  `--replace-config` is given and validates it with
  `warden --config-validate --strict`.
- **Portable candidate identity.** The rc.13 portable binary was rebuilt with
  Zig 0.14.1 targeting glibc 2.34: 11,535,288 bytes, SHA-256 `3e90970e…`,
  reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a
  83cad63398ba88b5)`.
- **Unchanged BPF object.** `bpf/warden.bpf.o` is byte-identical to rc.12
  (2,239,312 bytes, SHA-256 `45d1cd2f…`, FNV-1a `83cad63398ba88b5`); no BPF
  source or object byte changed.
- **No qualification transferred.** All privileged rows remain `NOT_RUN` until
  fresh evidence is produced on this exact rc.13 artifact/object.

## Superseded — Release Candidate 12 (unpublished, historical record)

The rc.12 candidate (`0.1.0-rc.12`, artifact `c71522d2…`, object `45d1cd2f…`)
carried the rc.11 Wave-19 fixes and hardening plus the `ProcessIdentityEngine`
tombstone-debt compaction fix in `src/process_identity.rs` addressing the root
cause of the historical rc.10 24 h `soak.memory` growth (records table bounded
under eviction churn; regression test
`records_table_stays_bounded_under_eviction_churn`). Its unpublished,
unqualified portable candidate binary was 11,535,288 bytes, SHA-256
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`. Every
privileged qualification row on rc.12 was `NOT_RUN`; no rc.12 soak or
qualification campaign was started. Its artifact and statements apply only to
rc.12 and do not transfer to rc.13.

## Superseded — Release Candidate 11 (unpublished, historical record)

The rc.11 candidate tree carries the Wave-19 fixes and hardening: systemd
socket activation for the opt-in broker and privileged-identity daemons
(`warden-bpf.socket` and `warden-priv.socket`, `ListenSequentialPacket`,
root-owned group-`warden` `0660` sockets, `RemoveOnStop=true`,
`PartOf=warden.service`, strict `LISTEN_PID`/`LISTEN_FDS`/fd-3 validation and
`FD_CLOEXEC`), stack-allocated egress packet state passed to the four noinline
helpers, init-namespace TGID derivation from `NStgid` with fail-closed
zero-identity guards in kernel hooks and the kill responder, and pinned
`rustls` = 0.23.46 / `ring` = 0.17.14 crates with no custom crypto and no
`libssl`/`libcrypto` linkage.

The rc.11 candidate embeds **84 program sections / 90 program symbols** (**75
logical CO-RE eBPF programs**, including 32 observational sensors, 6 `fexit`
volume counters and thirty BPF-LSM guarded-file/process-hardening hooks, plus
4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield, 6
cross-kernel ABI variants and 9 `fentry` fast-path trampolines). The rebuilt
embedded eBPF object is 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; `bpf/.built-from` source digest is
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`. An
unpublished, unqualified portable candidate binary was built once from this
tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol
`GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no
`libgcc_s`, `libssl`/`libcrypto` linkage): `target/release/warden`,
11,534,136 bytes, SHA-256
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`,
reporting `warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a
83cad63398ba88b5)`. It is not tagged, packaged, published or recorded as a
qualification artifact. **This object/artifact has not been requalified as a
whole**, and production remains `NOT QUALIFIED`.

**Historical evidence does not transfer.** The rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` evidence
(five guest-kernel rows, standalone egress 96/96 and kill-responder 49/49
matrices, bare-host row 57/0/0/0, clean-host row 84/0/0, campaign Phases 1–4
closeout) applies only to that historical artifact/object; its completed 24 h
soak **`FAIL`** solely on `soak.memory` (+27.4% against the unchanged ≤25%
bound; other 14 criteria `PASS`; raw evidence under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`) applies only to
rc.10 and does not transfer to rc.11. Frozen rc.9 (`93456cbe…` /
`c050b2e6…`) and rc.8 (`034c7517…` / `de280808…`) evidence and all earlier
evidence likewise apply only to those historical artifacts/objects. The last
published pre-release remains `v0.1.0-rc.2`.

## Status (Release Candidate 11)

| Item | State |
|---|---|
| Version | `0.1.0-rc.11` (unpublished, untagged, unqualified source candidate) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.11` |
| Portable candidate binary | Unpublished, unqualified portable candidate: `target/release/warden`, 11,534,136 bytes, SHA-256 `aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`, built with Zig 0.14.1 targeting glibc 2.34, highest required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6`, `libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting `warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`; not a qualification artifact |
| Embedded eBPF object | 2,239,312 bytes, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5`; 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit`, thirty BPF-LSM, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines); not requalified as a whole |
| Provenance stamp | `bpf/.built-from` source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` |
| Qualification artifact | None recorded; no rc.11 tag, package or published artifact |
| Privileged qualification rows | All `NOT_RUN` on the Release Candidate 11 object: five guest-kernel rows, standalone egress and kill-responder matrices, bare-host row, clean-host installer/operator row, campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment false-positive/availability measurement |
| Tag / GitHub Release | None for `v0.1.0-rc.11`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 11

- **Systemd socket activation for opt-in brokers.** `warden-bpf.socket` and
  `warden-priv.socket` activate the brokers on `/run/warden-bpf/bpf.sock` and
  `/run/warden-priv/priv.sock` with `ListenSequentialPacket`, root-owned
  group-`warden` `0660` sockets, `DirectoryMode=0755`, `RemoveOnStop=true` and
  `PartOf=warden.service`; Rust validates `LISTEN_PID`/`LISTEN_FDS` and the
  fd-3 socket, sets `FD_CLOEXEC`, clears `LISTEN_*` and unlinks the socket only
  in `ManualBind` fallback.
- **Stack-allocated egress packet state.** `egress_pkt_state_map` is removed;
  `struct warden_egress_pkt_state` is stack-allocated and passed to the four
  noinline helpers.
- **Fail-closed init-namespace TGID derivation.** The loader parses the first
  `NStgid:` from `/proc/<pid>/status` and falls back to `std::process::id()`
  only inside the init PID namespace; `CFG_AGENT_TGID` errors propagate and BPF
  guards/task-kill fail closed when `agent_tgid == 0`.
- **Hardening regression suites.** Additional Wave-19 hardening-version and
  fail-closed eBPF regression tests are included in this tree.

## Superseded — Release Candidate 10 (unpublished, historical record; 24 h soak FAIL)


> **Legacy path notice:** this filename is retained to preserve historical PRQ
> and inbound links. The Release Candidate 10 notes below describe the current
> candidate; the Release Candidate 9, 8, 7, 6, 5, 4, 2, 1 and Beta 2 notes
> retained after the superseded marker are historical record only.

> **Current candidate is not published.** `v0.1.0-rc.10` is the version; no
> rc.10 tag, package, published artifact or qualification record is claimed.
> There is no tag, no published package, no published binary asset and no
> qualification artifact. The tree carries the product fixes committed at
> `9068737` (quarantine path, network verdict filtering and crypto boundary),
> pinned `rustls` = 0.23.46 / `ring` = 0.17.14 crates with no custom crypto,
> the Phase 1c opt-in fixed-verb and privileged-identity broker boundary, and
> the phase-decomposed `warden_egress_pkt` implementation. Qualification
> drivers in this tree removed legacy-signature overrides so default v2
> enforcement is exercised. The candidate embeds **84 program sections / 90
> program symbols** (**75 logical CO-RE eBPF programs**, including 32
> observational sensors, 6 `fexit` volume counters and thirty BPF-LSM hooks,
> plus 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield,
> 6 cross-kernel ABI variants and 9 `fentry` fast-path trampolines).
>
> The embedded eBPF object is 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d`; `bpf/.built-from` source digest is
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`.
> An unpublished, unqualified portable candidate binary was built once from
> this tree with Zig targeting glibc 2.34 (highest required symbol
> `GLIBC_2.34`): `target/release/warden`, 11,155,672 bytes, SHA-256
> `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, reporting
> `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`.
> It is not tagged, packaged, published or recorded as a qualification
> artifact. **This object/artifact has not been requalified as a whole**, and
> production remains `NOT QUALIFIED`. On this rc.10 artifact/object the five
> guest-kernel rows were executed from scratch and all passed **253 PASS / 0
> FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** on Debian 12
> `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9
> `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu
> 24.04 `6.8.0-155-generic`, with all 30 BPF-LSM hooks attached on each kernel
> (one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest
> is not counted as PASS). The standalone exhaustive egress matrix `PASS`
> (96/96) and standalone kill-responder edge matrix `PASS` (49/49) ran on one
> Debian 13 guest; the bare-host row `PASS`ed 57/0/0/0 with host config
> unchanged on Debian 13 kernel `6.12.122+deb13-amd64`; the clean-host
> installer/operator row `PASS`ed 84/0/0 (preboot 61 + postboot 23 across boot
> IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`)
> on a fresh disposable Debian 13 VM; and `evidence/rc10-kernel-matrix/TOTALS.txt`
> records `pass=1551 fail=0 blocked=0`. Preserved raw failed intermediate
> attempts are excluded from PASS totals and documented in
> `evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md` with harness-only
> `AMENDMENT-001`/`AMENDMENT-002`; no artifact/object byte changed.
>
> The rc.10 qualification campaign recorded Phase 1 live WardenCloud E2E (3/3
> rc=0); Phase 2 containment original `PARTIAL` 156 PASS / 0 FAIL / 4 BLOCKED
> (retained) and harness-only amendment 4 closeout `PASS` 163 PASS / 0 FAIL /
> 0 BLOCKED, cleanup PASS, 1 retained note; Phase 3 remote actions original
> `PARTIAL` 50 PASS / 1 BLOCKED (retained) and harness-only amendment 5
> closeout `PASS` 51/51, cleanup PASS; focused posture/CIS amendment 6
> attempt 1 timing failure retained and final `PASS` 5/5 cleanup PASS;
> Wave-5 OS hardening and tracefs amendment 7 `PASS` 27/27 cleanup PASS on one
> disposable UEFI Debian 13 VM; and Phase 4 FPFN (141/141 units, 0 blocked, 0
> mismatch; detection raw attack TP 90 / FN 0; enforcement raw attack TP 48 /
> FN 0; benign raw 39 units / adjudicated 33; informational A13 12 units;
> bounded harness execution evidence only, not official Phase 4 TP/FN/TN/FP
> evidence). No artifact/object byte changed. The 24 h soak completed **`FAIL`**
> on this exact rc.10 artifact/object, solely on `soak.memory` (**+27.4%**
> against the unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max
> 73,184 KB, tail slope 478.28 KB/h; the other 14 criteria `PASS`, 1,441
> samples, actual 86,499 s; pre-registered in `docs/release/RC10_SOAK_PLAN.md`;
> raw evidence under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`;
> raw `RESULT.txt` retains the shared analyzer's stale legacy `=== RC.2 SOAK
> RESULT ===` header; no threshold changed; `v0.1.0-rc.10` frozen/unqualified).
> Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
> official Phase 4 TP/FN/TN/FP adjudication and 24 h real-environment
> false-positive/availability measurement remain `NOT_RUN` on current Release
> Candidate 10 object. The
> closeout `PASS` rows are bounded to their recorded disposable Debian 13
> VM(s), local loopback fixture and one-kernel conditions; they are not
> production qualification. Frozen Release Candidate 9 (`93456cbe…` /
> `c050b2e6…`) and Release Candidate 8 (`034c7517…` / `de280808…`) evidence
> applies only to those historical artifacts/objects and must not be carried
> forward as qualification of the current Release Candidate 10 object. The
> last published pre-release remains `v0.1.0-rc.2`.

## Status (Release Candidate 10)

| Item | State |
|---|---|
| Version | `0.1.0-rc.10` (unpublished, untagged candidate; not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.10` |
| Portable candidate binary (current) | Unpublished, unqualified portable candidate built from this tree with Zig targeting glibc 2.34: `target/release/warden`, 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; no `libssl`/`libcrypto` linkage; not a qualification artifact |
| Embedded eBPF object (current) | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; 84 program sections / 90 program symbols (75 logical programs: 32 observational sensors, 6 `fexit`, thirty BPF-LSM, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines). Unchanged from rc.9; has not been requalified as a whole |
| Provenance stamp | `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` |
| Qualification artifact | None recorded; unpublished source candidate with no tag or packaged artifact |
| Five guest-kernel rows | `PASS` on the rc.10 artifact/object: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total) on Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04, all 30 BPF-LSM hooks attached |
| Standalone egress matrix | `PASS` 96/96 on one Debian 13 guest (`evidence/rc10-kernel-matrix/standalone-egress-deb13/`, bounded to cgroup egress hooks) |
| Standalone kill-responder edge matrix | `PASS` 49/49 on one Debian 13 guest (`evidence/rc10-kernel-matrix/standalone-kill-responder-deb13/`, bounded to the userspace responder) |
| Bare-host row | `PASS` 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on Debian 13 kernel `6.12.122+deb13-amd64` (`evidence/rc10-kernel-matrix/bare-host-rc10/`) |
| Clean-host installer/operator row | `PASS` 84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23) on a fresh disposable Debian 13 VM across reboot (`evidence/rc10-kernel-matrix/clean-host-rc10/`) |
| Qualification campaign Phases 1–4 | Phase 1 E2E 3/3 rc=0; Phase 2 containment original `PARTIAL` 156/0/4 retained, amendment 4 final `PASS` 163/0/0 cleanup PASS 1 note; Phase 3 remote actions original `PARTIAL` 50/1 retained, amendment 5 final `PASS` 51/51 cleanup PASS; focused posture/CIS amendment 6 attempt 1 preserved, final `PASS` 5/5 cleanup PASS; Wave-5 OS hardening/tracefs amendment 7 `PASS` 27/27 cleanup PASS on one UEFI Debian 13 VM; Phase 4 FPFN 141/141 units, 0 blocked, 0 mismatch (bounded harness evidence only, not official Phase 4 TP/FN/TN/FP evidence); `evidence/rc10-qualification-campaign/` |
| Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment false-positive/availability measurement | `NOT_RUN` on current Release Candidate 10 object |
| 24 h synthetic soak | **`FAIL`** on frozen Release Candidate 10 object — solely `soak.memory` (**+27.4%** vs unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h); other 14 of 15 criteria `PASS` (1,441 samples, actual 86,499 s, run 2026-12-23T22:43:37Z to planned 2026-12-24T22:44:14Z); raw evidence under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/` (`SHA256SUMS.txt` verified; raw `RESULT.txt` retains cosmetic legacy `=== RC.2 SOAK RESULT ===` header); full journal not committed (SHA-256 `a7e4f089…` in `export-environment.txt`); no threshold changed; pre-registered in `docs/release/RC10_SOAK_PLAN.md` |
| Tag / GitHub Release | None for `v0.1.0-rc.10`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 10

- **Product fixes at `9068737`.** Quarantine path, network verdict filtering
  and crypto boundary fixes are committed in this tree.
- **Qualification harnesses.** Legacy-signature overrides were removed from
  rc.10 qualification drivers so default v2 enforcement is exercised. Fresh
  rc.10 pins and evidence cover five guest kernels, standalone egress and
  kill-responder matrices, the bare-host row and the clean-host
  installer/operator row (including reboot). Harness-only amendments and
  preserved failed attempts are recorded under `evidence/rc10-kernel-matrix/`.
- **Qualification campaign.** Phase 1 live WardenCloud E2E, Phase 2
  containment, Phase 3 remote actions, focused posture/CIS, Wave-5 OS
  hardening/tracefs and Phase 4 FPFN metrics were run on this exact rc.10
  artifact/object. Harness-only amendments 4–7 close out Phase 2 containment
  (`PASS` 163/0/0, cleanup PASS, 1 retained note), Phase 3 remote actions
  (`PASS` 51/51, cleanup PASS), posture/CIS (`PASS` 5/5, cleanup PASS) and
  Wave-5/tracefs (`PASS` 27/27, cleanup PASS) with raw earlier/failed attempts
  preserved and no artifact/object byte changed. Phase 4 remains bounded
  harness evidence only, not official Phase 4 TP/FN/TN/FP evidence. The 24 h
  soak completed **`FAIL`** solely on `soak.memory` (+27.4% vs the unchanged
  ≤25% bound; other 14 criteria `PASS`); see
  `evidence/rc10-qualification-campaign/rc10-soak-24h/result/` and
  `docs/release/RC10_SOAK_PLAN.md` §11. `v0.1.0-rc.10` is frozen, unqualified;
  see `evidence/rc10-qualification-campaign/`.
- **Unchanged embedded object.** The 84-section / 90-symbol eBPF object is
  byte-identical to rc.9 (`c050b2e6…`), so rc.9 evidence remains historical
  only and is not carried forward.

## Superseded — Release Candidate 9 (unpublished, historical record)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The Release Candidate 8, Release Candidate 7, Release Candidate 6, Release Candidate 5, Release Candidate 4, Release Candidate 2, Release Candidate 1, and Beta 2 notes are retained as historical record below.

> **Current candidate is not published.** `v0.1.0-rc.9` is the version; no rc.9
> tag, package, published artifact or qualification record is claimed. There is
> no tag, no published package, no published binary asset, and no qualification
> artifact. The working tree carries the P0/P1/P2 master-audit fixes, migrates
> TLS from OpenSSL linkage to pinned `rustls` = 0.23.46 / `ring` = 0.17.14
> crates (no custom crypto), adds the Phase 1c fixed-verb responder and
> privileged-identity broker boundary (opt-in via `--broker` / `--priv-broker`;
> default daemon startup remains local), and embeds **84 program sections / 90
> program symbols** (**75 logical CO-RE eBPF programs**, including 32
> observational sensors, 6 `fexit` volume counters and thirty BPF-LSM hooks,
> plus 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield,
> 6 cross-kernel ABI variants and 9 `fentry` fast-path trampolines).
>
> The current rebuilt embedded eBPF object is 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d`; `bpf/.built-from` source digest is
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`.
> An unpublished, unqualified portable candidate binary was built from this
> tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`):
> `target/release/warden`, 11,158,400 bytes, SHA-256
> `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, reporting
> `warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`.
> It is not tagged, packaged, published or recorded as a qualification
> artifact. **This object/artifact has not been requalified as a whole**, and production
> remains `NOT QUALIFIED`. On this rc.9 artifact/object the five guest-kernel
> rows were separately executed from scratch and all passed **253 PASS / 0 FAIL / 0 BLOCKED
> each (1,265 PASS / 0 FAIL / 0 BLOCKED total)** on Debian 12 `6.1.0-59-amd64`,
> Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9
> `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu
> 24.04 `6.8.0-155-generic`, with all 30 BPF-LSM hooks attached on each kernel
> (one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest
> is not counted as PASS); the
> standalone exhaustive egress matrix `PASS` (96/96) and the standalone
> kill-responder edge matrix `PASS` (49/49) on one Debian 12 guest; the
> bare-host qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED
> with host config unchanged on host kernel `7.0.0-15-generic`; the clean-host
> installer/operator row `FAIL`ed its pre-reboot phase on a fresh disposable
> Debian 13 VM with 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`,
> post-reboot `NOT_RUN`) on four `systemctl reload` checks because the armed
> self-cgroup guard blocks systemd's reload helper cgroup attach
> (`status=219/CGROUP`); `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records
> `pass=1524 fail=4 blocked=0`. The rebuilt object's `warden_egress_pkt`
> program passed a kernel-7.0 verifier-load diagnostic (`LOAD OK:
> warden_egress_pkt`, `processed 42774 insns`; not a qualification row).
> Earlier rc.9 v2 bare-host attempts on the superseded rc.9 artifact/object are
> historical only (`PRQ_05` §0.5). Every remaining unexecuted privileged
> qualification row on the current Release Candidate 9 object is `NOT_RUN`.
>
> The frozen Release Candidate 8 artifact is a historical, unpublished,
> unqualified portable candidate binary built from `main` at `bb90fb6` inside
> an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`)
> (`target/release/warden`, 9,897,368 bytes, SHA-256
> `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
> `warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`). It
> embeds the historical object
> `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`
> (2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`; 82 program sections / 88 program
> symbols / 73 logical programs / twenty-eight BPF-LSM hooks; superseded source
> digest `709f8c8c…`). **Five guest-kernel rows were executed on that frozen
> artifact/object and passed: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS /
> 0 FAIL / 0 BLOCKED total)** on Debian 12, Debian 13, Rocky Linux 9.9,
> Ubuntu 22.04 and Ubuntu 24.04. That historical evidence applies only to the
> frozen artifact/object and **must not be carried forward as qualification of
> the current Release Candidate 9 object**. All remaining rows on that frozen
> artifact/object — bare-host row, standalone exhaustive egress matrix,
> standalone kill-responder edge matrix, real host containment, deep remote
> actions, Phase 2 posture, live WARDEN Cloud/SENTINEL delivery, E-09 forced
> insert refusal, clean-host installer/operator row and 24 h soak — remain
> `NOT_RUN` there; on the current Release Candidate 9 object the five
> guest-kernel rows were separately executed from scratch and all passed 253/0/0 each
> (1,265 total), the standalone
> egress and kill-responder matrices `PASS` on one Debian 12 guest, the rebuilt
> object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic
> (`LOAD OK`, not a qualification row), the bare-host qualification row
> `PASS`ed 57/0/0/0 with host config unchanged (see `PRQ_05` §0.4.1), the
> clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4
> FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot
> `NOT_RUN`; see `PRQ_05` §0.4.2), and every remaining unexecuted row
> is `NOT_RUN`. Historical Release Candidate 7 and 6 evidence
> belongs only to its
> own artifacts and objects and must not be carried forward. The last published
> pre-release is `v0.1.0-rc.2`.

These notes describe the `v0.1.0-rc.9` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not qualified** and has not been published. The candidate
builds on the Wave-1 through Wave-8 source lineage and adds the P0/P1/P2
master-audit fixes, the pinned `rustls`/`ring` TLS migration, and the Phase 1c
fixed-verb broker boundary.

## Status (Release Candidate 9)

| Item | State |
|---|---|
| Version | `0.1.0-rc.9` (unpublished, untagged candidate; not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.9` |
| Portable candidate binary (current) | Unpublished, unqualified portable candidate built from this tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`): `target/release/warden`, 11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, reporting `warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; not tagged, packaged, published or recorded as a qualification artifact. Not built with host OpenSSL linkage; `ldd`/`readelf -d` show no `libssl`/`libcrypto` |
| Embedded eBPF object (current) | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; 84 program sections / 90 program symbols (75 logical CO-RE eBPF programs: 32 observational sensors, 6 `fexit`, thirty BPF-LSM including `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/task_alloc`, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl` and the mount guards, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines). This rebuilt object has **not been requalified as a whole**: on the current Release Candidate 9 object the five guest-kernel rows were separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total) with all 30 BPF-LSM hooks attached, the standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged, the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`), and every remaining unexecuted privileged qualification row is `NOT_RUN` |
| Provenance stamp | `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` |
| Frozen Release Candidate 8 eBPF object (historical record) | 2,321,824 bytes, SHA-256 `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`, FNV-1a `a0bc87a7299d31ab`; 82 program sections / 88 program symbols (73 logical programs, 32 observational, 6 `fexit`, twenty-eight BPF-LSM, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines). Frozen artifact/object evidence only; does not apply to Release Candidate 9 |
| Qualification artifact | None recorded; unpublished source candidate with no tag or packaged artifact. Five guest-kernel rows were executed on the frozen historical artifact/object `034c7517…` / `de280808…` only (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total); on the current Release Candidate 9 object (`c050b2e6…`) the five rc.9 guest-kernel rows were separately executed from scratch and all passed (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total), the standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged (see `PRQ_05` §0.4.1), the clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`; see `PRQ_05` §0.4.2), and every remaining unexecuted privileged qualification row is `NOT_RUN` |
| Five guest-kernel rows | `PASS` on current Release Candidate 9 object (`93456cbe…` / `c050b2e6…`): 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total) on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`; historical `PASS` on the frozen rc.8 artifact/object `034c7517…` / `de280808…` only and must not be carried forward |
| Armed egress attach | `PASS` within the standalone egress matrix and each current rc.9 guest row (14/14 per guest); historical `PASS` (14/14 per guest) within the frozen rc.8 guest rows only |
| Exhaustive egress matrix (`egress_matrix_live.py`) | `PASS` 96/96 on one Debian 12 guest on the current Release Candidate 9 object (`evidence/rc9-kernel-matrix-v3/standalone-egress-deb12/`, bounded to cgroup egress hooks); `NOT_RUN` on the frozen rc.8 artifact/object (rc.6 96/96 per guest is historical only) |
| Live cloud E2E | `NOT_RUN` on current Release Candidate 9 object and `NOT_RUN` on the frozen rc.8 artifact/object (no authorized endpoint, tenant, credential or permission) |
| Bare-host row | `PASS` on current Release Candidate 9 object: 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on Ubuntu 26.04.1 host kernel `7.0.0-15-generic` (`evidence/rc9-kernel-matrix-v3/bare-host-rc9/`; `guest_row.sh` 18 + `phase6_privileged_validation.sh` 14 + `inode_guard_live.sh` 16 + `kill_responder_live.sh` 9; thirty-hook `lsm_hook_matrix.py` not part of this row). Earlier rc.9 v2 bare-host attempts on the superseded rc.9 artifact/object are historical only (`PRQ_05` §0.5). `NOT_RUN` on the frozen rc.8 artifact/object |
| Per-hook BPF-LSM armed matrix | `PASS` on current Release Candidate 9 object: 196 PASS / 0 FAIL / 0 BLOCKED per guest on the thirty-hook matrix with all 30 hooks attached (7 base guarded-file + 21 critical additive + optional `file_receive`/`inode_getattr`), plus one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest not counted as PASS; historical `PASS` (196/196 per guest, twenty-eight hooks) within the frozen rc.8 guest rows only |
| Kill-responder edge matrix (`kill_responder_matrix_live.py`) | `PASS` 49/49 on one Debian 12 guest on the current Release Candidate 9 object (`evidence/rc9-kernel-matrix-v3/standalone-kill-responder-deb12/`, bounded to the userspace responder); `NOT_RUN` on the frozen rc.8 artifact/object |
| Clean-host install/service/reload/deadman | `FAIL` on current Release Candidate 9 object: pre-reboot 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`), post-reboot `NOT_RUN`, on a fresh disposable Debian 13 VM (`6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`); all four `systemctl reload` checks failed because the armed self-cgroup guard denies systemd's reload helper cgroup attach (`status=219/CGROUP`). `NOT_RUN` on the frozen rc.8 artifact/object |
| Host containment (live) | `NOT_RUN` on current Release Candidate 9 object and `NOT_RUN` on the frozen rc.8 artifact/object |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` on current Release Candidate 9 object and `NOT_RUN` on the frozen rc.8 artifact/object |
| 24 h soak | `NOT_RUN` on current Release Candidate 9 object and `NOT_RUN` on the frozen rc.8 artifact/object; rc.2 `soak.cpu` FAIL and rc.3 `soak.ring_drops` FAIL are retained for their own objects only |
| Tag / GitHub Release | None for `v0.1.0-rc.9`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 9

- **Fixed: P0/P1/P2 master-audit findings.** Kernel LSM attach/rollback and
  self-defense boundaries, containment and freezer safety, cloud/TLS
  validation, detection logic, and installer hardening were corrected.
- **Changed: TLS backend.** Host OpenSSL linkage in the daemon is replaced by
  pinned `rustls` = 0.23.46 with the `ring` = 0.17.14 provider, plus
  `rustls-webpki`, `untrusted`, `rustls-pki-types`, `getrandom`, `zeroize` and
  `subtle` from `Cargo.lock` (no custom crypto). The OpenSSL CLI remains
  test-only for certificate/signature fixtures.
- **Added: Phase 1c privilege brokers.** Fixed-verb responder broker
  (`--broker` / `--broker-socket`) and privileged-identity broker
  (`--priv-broker` / `--priv-socket`) are opt-in; default daemon startup remains
  local `Loaded::attach_v4`; socket modes are only `0600`/`0660` and world
  modes are refused; broker failure is fail-closed; `ReadProcIdentity` has no
  `/proc` fallback.
- **Rebuilt eBPF object.** The embedded object is **84 program sections / 90
  program symbols**: **75 logical CO-RE eBPF programs** — 32 observational
  sensors, 6 `fexit` volume counters, thirty BPF-LSM hooks, 4 cgroup egress
  gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield — plus 6
  cross-kernel ABI variants and 9 `fentry` fast-path trampolines.
- **Fixed: kernel-7.0 egress verifier failure.** `warden_egress_pkt`
  (`cgroup_skb/egress`) is now a small orchestrator over four `noinline` BPF
  subprograms exchanging a fixed per-CPU scratch tuple
  (`egress_pkt_state_map`) instead of one monolithic inline CFG; the final
  object loads on kernel 7.0 (`LOAD OK: warden_egress_pkt`, 42,774
  instructions).
- **Carried from the rc.8 lineage.** Wave-3 through Wave-8 hardening: guarded
  mount boundaries, kernel BPF-map and attribute-read guarding, taint
  propagation, container socket blocking, fail-closed guard merging, critical
  LSM attach rollback, runtime-config tamper detection, transactional XDP
  allowlist updates, bounded TCP DNS reassembly, priority spool isolation,
  protected-PID freeze refusal and fail-closed CIS authorization.

## What WARDEN is

WARDEN is one Rust agent plus one prebuilt eBPF object and one configuration
model. It observes process, privilege, network, persistence, file-integrity, and
kernel activity, and can optionally deny access to explicitly guarded files or
egress from an explicitly isolated cgroup. Response and enforcement are off by
default.

The public repository contains the open-source Agent only. The Agent includes a
Warden Cloud client for signed policy/IoC synchronization, a fixed allowlist of
defensive control commands, and an optional posture reporter; the Cloud service
itself is separate, proprietary, and not part of this repository. The SENTINEL
event bridge is a distinct optional integration. Neither live Cloud nor SENTINEL
delivery is production-qualified by this Release Candidate 9.

## What is included in this candidate

- 75 logical CO-RE eBPF programs in the current 84-section / 90-symbol object:
  32 observational sensors (including the six `set*id` entry/return
  credential-attempt probes, the `io_uring` ring-creation sensor, and both
  in-memory exec guards), 6 volume counters, thirty BPF-LSM
  file/process-hardening guards (including the optional `lsm/inode_link`,
  `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`,
  `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`,
  `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`,
  `lsm/inode_removexattr`, `lsm/file_ioctl` and `lsm/socket_create`), 4 optional
  cgroup egress hooks, 2 `cgroup_skb` wire taps, and 1 optional XDP ingress
  shield. The remaining symbols are 6 cross-kernel ABI compatibility variants
  and 9 `fentry` fast-path trampolines for existing hooks.
- Zero-content-read taint tracking with fork/exit propagation and
  `exfiltration_from_tainted_lineage` findings.
- Anonymous `mmap(PROT_WRITE|PROT_EXEC)` observation through the
  `kprobe/security_mmap_file` hook.
- Heartbeat mTLS, signed cloud uplink, SSE wakeups, signed remote actions, host
  containment, and Phase 2 posture, with the wire/trust contract in
  `docs/CLOUD_INGEST_CONTRACT.md`.
- Systemd units, a safe public example config, a preview-first install wizard,
  unprivileged CI, contributor documents, GPL-2.0-only license, and an SPDX
  SBOM.

Private-only qualification evidence and stability manifests are deliberately
excluded from this public tree.

## Safe defaults

- `mode = observe`
- `enforce.arm = false`
- kill responders off
- `[egress] enabled = false`, `arm = false`
- `[cloud_control] enabled = false` (no cloud bridge configured in the public
  example)
- config mode `0640`

When cloud control is explicitly enabled, `stream_enabled` and `posture_enabled`
default to `true`; set either to `false` to keep polling-only control or to
disable posture collection. `allow_remote_commands` remains `false` by default
and must be enabled before any command is executed.

## Build and verify

```sh
cargo fmt --all -- --check
cargo check --all-targets --locked --offline
cargo test --locked --offline
cargo clippy --all-targets --all-features --locked --offline -- -D warnings
cargo build --release --locked --offline
make bpf   # must report the committed object as current
```

`scripts/test-privileged.sh` returns `0` pass, `1` fail, or `77` skip. It is for
disposable VMs with verified recovery. `77` is `SKIP`, never a pass.

## Release assets

No published `v0.1.0-rc.9` binary, `SHA256SUMS`, or published SBOM asset
exists. The unpublished, unqualified portable candidate binary built from this
tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`)
(`target/release/warden`, 11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, reporting
`warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`) is
not tagged, packaged, published or recorded as a qualification artifact.
The candidate has not been tagged and is not a release. When assets are
published, verify them with `sha256sum -c SHA256SUMS` before use.

## Honest status and known limitations

- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: none for `v0.1.0-rc.9`; `v0.1.0-rc.2` remains
  the last published GitHub **pre-release** (2026-12-12).
- Production: `NOT QUALIFIED`.
- The current Release Candidate 9 object/artifact has **not been
  requalified as a whole**: on the current Release Candidate 9 object the five
  guest-kernel rows were separately executed from scratch and all passed **253 PASS /
  0 FAIL / 0 BLOCKED each (1,265 PASS total)** with all 30 BPF-LSM hooks
  attached on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`,
  Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04
  `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic` (one explicit
  `NOT_RUN` containment-armed `lsm/socket_create` check per guest is not
  counted as PASS). The standalone exhaustive egress matrix `PASS`
  (96/96) and the standalone kill-responder edge matrix `PASS` (49/49) ran on
  one Debian 12 guest; the bare-host qualification row `PASS`ed 57 PASS / 0
  FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on host kernel
  `7.0.0-15-generic`; the clean-host installer/operator row `FAIL`ed its
  pre-reboot phase 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl
  reload` checks with post-reboot `NOT_RUN` because the armed self-cgroup guard
  denies systemd's reload helper cgroup attach (`status=219/CGROUP`);
  `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records `pass=1524 fail=4
  blocked=0`; the rebuilt object's `warden_egress_pkt` passed a kernel-7.0
  verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed 42774
  insns`; not a qualification row); earlier rc.9 v2 bare-host attempts on the
  superseded rc.9 artifact/object are historical only (see `PRQ_05` §0.5);
  every remaining unexecuted privileged qualification row is `NOT_RUN`.
- Frozen Release Candidate 8 evidence is **partial** and historical only: five
  guest-kernel rows passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS
  total) on the frozen artifact `034c7517…` / historical object `de280808…`,
  while the bare-host row, standalone exhaustive egress matrix, standalone
  kill-responder edge matrix, real host containment, deep remote actions,
  Phase 2 posture, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert
  refusal, clean-host install/service/reload/deadman row and 24 h soak remained
  `NOT_RUN` on that frozen artifact/object. That evidence does not transfer.
- Historical Release Candidate 7 (artifact `a5c297e8…` / object `5cec550c…`,
  64 entries) and Release Candidate 6 (artifact `80828fb0…` / object
  `241dd44b…`, 63 entries) evidence is retained below for those prior objects
  only; that evidence does not transfer to rc.9.
- 24 h soak: `NOT_RUN` on the current Release Candidate 9 object and `NOT_RUN`
  on the frozen rc.8 artifact/object. The rc.3 6 h short soak passed 15 of 16
  criteria but **failed `soak.ring_drops`**; the rc.2 24 h soak **FAILED** the
  pre-registered `soak.cpu` bound. Both failures are retained for their own
  objects and are not rc.9 results.
- Real SENTINEL/cloud delivery is not qualified and not run on rc.9.
  `contain_host` can lock out an operator whose management path is outside the
  configured lifeline; validate on a disposable VM with console access before
  enabling remote commands.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Release Candidate 9 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
before evaluating. `WARDEN_KNOWN_LIMITATIONS.md` is retained as a historical
PRQ-01 snapshot and is not the current authority. Historical VM cases are not
current-object qualification; no host-wide containment, full-matrix denial,
production stability, real backend delivery, or zero-risk claim is made.

## Superseded — Release Candidate 8 (unpublished, historical)

> **Historical record only.** Release Candidate 8 was an unpublished,
> unqualified candidate: artifact `034c7517…` (9,897,368 bytes, built from
> `main` at `bb90fb6` inside an Ubuntu 22.04.5 container, max `GLIBC_2.34`) /
> rebuilt object `de280808…` (2,321,824 bytes, 82 program sections / 88 program
> symbols / 73 logical programs / twenty-eight BPF-LSM hooks). Five
> guest-kernel rows passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS
> total) on that frozen artifact/object only; every other row remained
> `NOT_RUN` there. That evidence does not apply to `v0.1.0-rc.9` and must not be
> carried forward.

## Superseded — Release Candidate 7 (unpublished, historical)

> **Historical record only.** Release Candidate 7 was an unpublished,
> unqualified candidate: artifact `a5c297e8…` / rebuilt object `5cec550c…`
> (2,063,088 bytes, 64 entries / 52 logical programs / 9 BPF-LSM hooks). Its
> privileged qualification rows were all `NOT_RUN`, and its evidence does not
> apply to `v0.1.0-rc.9`.

## Superseded — Release Candidate 6 (unpublished, historical)

> **Historical record only.** The material below describes `v0.1.0-rc.6`,
> artifact `80828fb0…` / object `241dd44b…` (63 entries). It does not apply to
> `v0.1.0-rc.9` and must not be carried forward as qualification of the current
> Release Candidate 9 object.

### Status (Release Candidate 6)

| Item | State |
|---|---|
| Version | `0.1.0-rc.6` (unpublished candidate; not tagged, not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.6` |
| eBPF object | 1,744,440 bytes, SHA-256 `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0`, FNV-1a `242f69259ab6f9b3`; 63 entries (unchanged from rc.4/rc.5) |
| Provenance stamp | `bpf/.built-from` source digest `143a4068…` paired with the object above |
| Qualification artifact | `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b`, 8,731,536 B, built in an Ubuntu 22.04.5 container, max `GLIBC_2.34`; not published |
| Five-kernel harness | **655 PASS / 0 FAIL / 0 BLOCKED** (131 checks per guest on 5.14, 5.15, 6.1, 6.8, 6.12); armed egress 14/14 and eight-hook 74/74 on each kernel |
| Armed egress attach | `PASS` — live `ARMED` with `hooks 4/4` on all five kernels; rc.5 could not attach at all |
| Exhaustive egress matrix | `PASS` on five guest kernels (96/96 each; 480 PASS / 0 FAIL / 0 BLOCKED standalone via `scripts/qualification/egress_matrix_live.py`): direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, rule change while armed, disarm with counter proof, `extra_cgroups`, sibling confinement, non-matching port/protocol/address controls, and `cgroup_path` change/restart classification. Loopback-only throwaway namespace; `pkt_arm` stayed false; E-09 forced insert `NOT_RUN` |
| Live cloud E2E | `PASS` — `live_cloud_e2e`, `phase2_posture_e2e` and `live_cloud_freeze_thaw` on the Debian 13 guest; the last includes a signed `freeze_cgroup`/`thaw_cgroup` round-trip on a real cgroup v2 leaf |
| Bare-host row | `PASS` — 57 PASS / 0 FAIL / 0 BLOCKED on Ubuntu 26.04.1 `7.0.0-15-generic` with host config isolated; raw host-config run 57 PASS / 1 FAIL (`selftest.exit` on pre-existing invalid `/etc/warden/warden.toml`) preserved, not counted as PASS; eight-hook matrix not run on the bare host |
| Eight-hook armed matrix | `PASS` on five guest kernels (74/74 each); `NOT_RUN` on the bare host |
| Kill-responder edge matrix | `PASS` on five guest kernels (49/49 each; 245 PASS / 0 FAIL / 0 BLOCKED standalone via `scripts/qualification/kill_responder_matrix_live.py`); `NOT_RUN` on the bare host |
| Clean-host install/service/reload/deadman | `PASS` on one fresh Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257) with the shipped units: start, arm, guarded-write denial, `SIGHUP` disarm/re-arm, rejected invalid reload, invalid-restart deadman alerts, recovery, and real-reboot re-arm. The `warden-tracefs.service` scoped group grant is now reversible: the helper records the pre-grant owner/mode and `ExecStop` restores it, a warden restart re-applies it through `PartOf=`, a pre-start `check` fails loudly if a remount reset it, and uninstall restores the mount before deleting the helper. The re-run with the revised units is `PRQ_08` §11; the pre-grant `FAIL` is §9 and the first `PASS` is §10. While active the grant lets the `warden` group read kernel trace data (accepted residual risk; keep membership limited to the service account) |
| Host containment (live) | `PASS` — 168 PASS / 0 FAIL / 0 BLOCKED on one Debian 13 disposable VM (`6.12.121+deb13-amd64`) via `scripts/qualification/containment_live.py`: real cgroup v2 egress hooks + native XDP on a throwaway veth pair, real WardenCloud mTLS/SSE; `NOT_RUN` on the bare host. After a local `auto_lift_secs` deadline the cloud node `contained` flag stays `true` until `lift_containment` |
| 24 h soak | `NOT_RUN` on this candidate; rc.2 `soak.cpu` FAIL and rc.3 `soak.ring_drops` FAIL are retained for their own objects only |
| Tag / GitHub Release | None for `v0.1.0-rc.6`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

### What changed in Release Candidate 6

- **Fixed: armed egress could not attach (rc.5 defect).** aya 0.13 forwards
  `CgroupAttachMode` as `bpf_link_create.flags`; the kernel's cgroup link path
  rejects every non-zero flag with `EINVAL`. rc.5 therefore attached no
  `cgroup/sock_addr`, `cgroup_skb/egress` or `cgroup_skb/ingress` program and
  enforced nothing, even though its non-attach checks passed. All three attach
  sites now use `CgroupAttachMode::Single` (flags 0). The embedded object is
  unchanged.
- **Fixed: harness readiness.** `scripts/phase6_privileged_validation.sh` now
  waits for its namespace listener before dialling it (the old startup race was
  reported as a baseline failure) and requires the agent to log
  `egress enforcement: ARMED` with `hooks 4/4`, so a silent no-op attach cannot
  be read as enforcement.
- **Added: durable qualification harness.**
  `scripts/qualification/guest_row.sh` (artifact identity, read-only self-test,
  four generated profiles, live observe attach, live persistence detection,
  four privileged kernel tests), `scripts/qualification/inode_guard_live.sh`
  (shadow → armed → disarm file denial), `scripts/qualification/kill_responder_live.sh`
  (anchored victim, absorbed outside `SIGTERM`, responder takedown, unprotected
  control), `eight_hook_matrix.py` (per-hook eight-hook armed matrix: all eight
  BPF-LSM hooks in shadow allow + medium finding, armed `-EPERM` + HIGH finding,
  authorised uid allow, unrelated control allow, and `SIGHUP` disarm allow +
  shadow finding, 74 checks per guest),
  `tests/freeze_thaw_privileged.rs` (real cgroup v2 freezer),
  `tests/live_cloud_freeze_thaw.rs` (signed WardenCloud
  `freeze_cgroup`/`thaw_cgroup` round-trip on a real cgroup v2 leaf) and
  `scripts/qualification/run_guest_matrix.sh` (one row per guest, PASS / FAIL /
  BLOCKED counted from `CLASSIFICATION:` lines).
  `scripts/qualification/containment_live.py` (168 checks) drives real host
  containment against the shipped daemon, real cgroup v2 egress hooks, native
  XDP on a throwaway veth pair and a loopback WardenCloud mTLS/SSE control
  plane. `scripts/qualification/egress_matrix_live.py` (96 checks per guest)
  extends the armed egress row with direct UDP6, `SIGHUP` shadow/armed/rule
  change/disarm transitions, extra and sibling cgroup scope, non-match controls
  and a `cgroup_path` change/restart cycle in a throwaway loopback namespace.

### Carried from Release Candidate 5

- **Realtime Cloud control plane:** an optional persistent outbound
  `GET /api/v1/agent/stream` SSE connection wakes the signed poll loop for
  sub-second command and policy delivery, with automatic fallback to polling
  when the server does not expose the stream.
- **Signed deep remote actions:** `contain_host`, `lift_containment`,
  `kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`,
  `fetch_forensics`, `set_posture`, and `scan_posture` are added to the signed,
  node-bound, expiry-limited, replay-ledgered command allowlist. Commands are
  verified over the canonical payload hash and Ed25519 signature; arbitrary
  shell execution is not an action.
- **Host containment:** cgroup egress and XDP denial are engaged as one
  transaction with a Cloud/DNS/default-route lifeline, optional session
  severing, optional auto-lift, and recovery after restart. The command refuses
  to engage when no kernel network hook is attached.
- **Phase 2 posture agent:** read-only package inventory (dpkg/apk), delta
  upload to `POST /api/v1/agent/posture`, local CIS hardening checks and drift
  events, enabled with cloud control through `posture_enabled` (default true,
  300 s delta, 21,600 s full resync).
- **Audit fixes:** pid-recycle refusal in the responder before any signal,
  `egress_pkt_arm` refusal without an attached program, shared guarded-inode
  capacity accounting, zero-mask guarded-file refusal, trusted-directory open
  for TLS PEM reads, constant-time Ed25519 verification input handling, and an
  accurate parent-permission error.
- **Ring-buffer and fast-path work from rc.3/rc.4:** the 4 MiB events ring,
  counted reservation helper, nine `fentry` fast-path trampolines, bridge
  keep-alive, provenance cache, and state reclamation remain in the object and
  userspace.
- **Live end-to-end tests:** cross-process Agent ↔ WardenCloud runs cover mTLS,
  SSE, signed remote actions, and posture/CIS upload. They pass against the
  local WardenCloud binary; they are not deployment qualification.

## Superseded — Release Candidate 5 (unpublished, historical)

`v0.1.0-rc.5` was an unpublished portable qualification build, artifact
`890af731…`, over the same object `241dd44b…`. It must not be used or cited for
enforcement: aya 0.13 forwarded `CgroupAttachMode::AllowMultiple` as
`bpf_link_create.flags`, the kernel rejected every non-zero value with
`EINVAL`, and the agent attached **no** cgroup egress program. Its five guest
rows (98 PASS / 0 FAIL / 2 SKIP) exercised artifact identity, self-test,
profiles, live observe attach, persistence detection, the inode guard, the
takedown responder, the pre-opened-fd LSM denial, and the XDP `DRV` +
`cgroup_skb` attach test — none of which prove egress denial. Its armed egress
row was a failure. rc.6 supersedes it with corrected attach flags; no rc.5
evidence transfers.

## Superseded — Release Candidate 2 (published 2026-12-12, historical)

`v0.1.0-rc.2` was published as a GitHub **pre-release** with unsigned packages.
Its portable artifact is 8,304,912 bytes, SHA-256
`f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e`, carrying
eBPF object `1343ce72…` (1,672,728 bytes, FNV-1a `e11c42ed061bc706`, 54
entries). It passed the 7-row compatibility harness (119 checks: 115 PASS,
0 FAIL, 4 SKIP), but its 24 h soak **failed** `soak.cpu` at mean 18.45 % and
p95 20.18 % against a 15 % bound. No rc.2 result transfers to the rc.3 object.

## Appendix — Release Candidate 1 release notes (historical, 2026-12-09)

These notes described the superseded `v0.1.0-rc.1` release candidate: an
**experimental, observe-first** Linux host sensor with optional, off-by-default
enforcement. It is kept for lineage only. RC.1 was **not qualified**.
It was rebuilt over `serde_json` 1.0.157 after PR #45 and published as a GitHub
**pre-release** with an annotated `v0.1.0-rc.1` tag on 2026-12-09.

| Item | State at RC.1 |
|---|---|
| Version | `0.1.0-rc.1` (GitHub pre-release; annotated tag `v0.1.0-rc.1`) |
| Dependency basis | Rebuilt over `serde_json` 1.0.157 (PR #45); `Cargo.toml`, `Cargo.lock` and `fuzz/Cargo.lock` all at `0.1.0-rc.1` |
| eBPF object | Unchanged at `253dc6f1…` (1,534,688 bytes, FNV-1a `2ee7d3726011fb4f`); no object rebuild |
| Qualification artifact | `d2dde3fd…`, 7,715,776 bytes, built in Ubuntu 22.04; maximum symbol `GLIBC_2.34` / `OPENSSL_3.0.0` |
| Five-kernel harness | 78 PASS, 0 FAIL, 2 SKIP (Rocky `io_uring`) on 2026-12-09; see `PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` |
| Public repository `SITorch/Warden` | Public |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| Tag / GitHub Release | Annotated tag `v0.1.0-rc.1` and GitHub pre-release, 2026-12-09 |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

### What changed in Release Candidate 1

- Rebased onto public `main` so the release builds over the patched
  `serde_json` 1.0.157 from PR #45, and bumped the package, both lockfiles and
  the example-config banner to `0.1.0-rc.1`.
- Rebuilt one portable artifact in Ubuntu 22.04 (glibc 2.35) so the same bytes
  run on every tested kernel; the host build on Ubuntu 26.04 requires
  `GLIBC_2.39` and is deliberately not shipped.
- Requalified that single artifact on five kernels: Debian 12 `6.1`, Debian 13
  `6.12`, Rocky Linux 9.9 `5.14` (two `io_uring` SKIPs), Ubuntu 22.04 `5.15`,
  and Ubuntu 26.04 `7.0`. Totals: 78 PASS, 0 FAIL, 2 SKIP.
- Fixed the qualification harness victim launcher for hosts whose `/bin/sleep`
  is a renamed uutils multicoreutils multicall: it now probes the copied
  launcher and falls back to a copied interpreter while keeping
  `comm`/`exe` = `wtest-victim`.

### RC.1 release assets (historical)

| Asset | SHA-256 | Size |
| :--- | :--- | ---: |
| `warden-0.1.0-rc.1-linux-x86_64` | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | 7,715,776 B |
| `warden-0.1.0-rc.1.spdx.json` | `7e5c953ab0eeca058412d593634449b5c6792e8260c8e051cf8eee9c76326087` | 68,588 B |
| `SHA256SUMS` | covers both assets above | — |

### RC.1 status boundary (historical)

The RC.1 object (`253dc6f1…`) was exercised on five kernels on 2026-12-09; that
result does not qualify RC.2 (the draft recorded here used `1433eda3…`; the
published object is `1343ce72…`). Narrow armed VM
proofs in the FINAL-02 record belong to a still-earlier object. No host-wide
containment, full-matrix denial, production stability, real backend delivery, or
zero-risk claim was made for RC.1.

---

## Appendix — Beta 2 release notes (historical, 2026-12-02)

These notes described the superseded `v0.1.0-beta.2` source candidate: an
**experimental, observe-first** Linux host sensor with optional, off-by-default
enforcement. It is kept for lineage only. Beta 2 was **not qualified**
and was published source-only. The candidate was merged into public `main` as
`f5f4af2` through PR #33.

| Item | State at Beta 2 |
|---|---|
| Public repository `SITorch/Warden` | Public; latest observed `main` push (`7314184`, 2026-12-05): all four workflow runs completed successfully |
| GitHub Private Vulnerability Reporting | Enabled (API-verified 2026-12-02) |
| PVR notification receipt confirmed | `NOT_TESTED` |
| One harmless end-to-end PVR report | `NOT_TESTED` |
| PR #33 candidate checks | PASS (12/12 checks; historical candidate result) |
| Latest observed `main` CI | PASS (4/4 workflow runs on `7314184`; unprivileged hosted checks only) |
| Tag / GitHub Release | Not created |
| Production qualification | Not achieved |

Beta 2 introduced the 48-program object, zero-content-read taint tracking,
anonymous `mmap` observation, heartbeat mTLS, the hardening set, systemd units,
the preview-first install wizard, GPL-2.0-only license and an SPDX SBOM. Safe
defaults were `mode = observe`, `enforce.arm = false`, kill responders off, and
`[egress] enabled = false`. Beta 2's own BPF object was later replaced; its VM
results do not qualify the current Release Candidate 2 object.

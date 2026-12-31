# WARDEN Public Release Candidate 14 — sanitized live-validation runbook

This runbook is the public-facing replacement for excluded raw validation logs
(`scripts/LIVE_VALIDATION.md`) and superseded operator guides. It describes how
to reproduce only the read-only checks and the narrowly scoped, disposable-VM
checks whose sanitized results are summarized in the PRQ reports below. It does
not contain a raw host log, credential, hostname, account, PID, or private IP.

> **Status boundary:** WARDEN `v0.1.0-rc.14` (Public Release Candidate 14) is
> an unpublished, untagged, unqualified experimental source candidate and not a
> qualified EDR/XDR replacement; no rc.14 tag, package, published artifact or
> qualification record is claimed. It rebuilds the eBPF object with
> verifier-compatible guard programs for Linux 5.14/5.15 and 6.8 (restored
> `guard_fd_inode` sequence-liveness sentinel and `WARDEN_ACCESS_NO_EMIT`
> guard, guarded `warden_guard_file_ioctl` program, flattened bounded
> single-walk `warden_netlink_msg_has_xdp`), fixes the
> `privileged.xdp_cgroup` verifier budget by parsing once into a per-CPU array
> scratch map (`egress_pkt_scratch`, 42 maps) reloaded by the noinline
> observe/exact/LPM phases (existing map names/keys unchanged), adds the
> out-of-process plugin system (`src/plugins/`) and installer hardening, and
> keeps the rc.13 one-command installer, the rc.12 Wave-19 fixes and
> `ProcessIdentityEngine` tombstone-compaction fix.
>
> The current object is the rc.14 embedded eBPF object: 2,190,632 bytes, SHA-256
> `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
> `7cc7028511f5bce3` (`bpf/.built-from` source digest
> `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`; 84
> program sections / 90 program symbols: 75 logical CO-RE eBPF programs
> including 32 observational sensors, 6 `fexit` counters and thirty BPF-LSM
> hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP
> shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines).
>
> An unpublished, unqualified portable candidate binary was built once from this
> tree with Zig 0.14.1 targeting glibc 2.34: `target/release/warden`,
> 11,553,976 bytes, SHA-256
> `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, highest required symbol
> `GLIBC_2.34`, dynamically linked only to `libc.so.6` and `libm.so.6`; no
> `libgcc_s`, `libssl`/`libcrypto` linkage; reporting
> `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`;
> it is not a qualification artifact.
>
> **This object/artifact has not been requalified as a whole**, and production
> remains `NOT QUALIFIED`. On this exact artifact/object the 2026-12-31
> qualification campaign and standalone rows recorded: five-kernel guest
> matrix `PASS` 5/5 in five fresh disposable VMs (each deleted after its row;
> all five deleted; no protected VM touched) — Debian 12 (`6.1.0-60-amd64`),
> Debian 13 (`6.12.122+deb13-amd64`), Rocky Linux 9.9
> (`5.14.0-741.38.1.el9_9.x86_64`), Ubuntu 22.04 (`5.15.0-217-generic`) and
> Ubuntu 24.04 (`6.8.0-163-generic`), each 252 PASS / 0 FAIL / 0 BLOCKED, total
> 1,260 PASS / 0 FAIL / 0 BLOCKED; evidence
> `evidence/rc14-kernel-matrix-71248152/`. Standalone exhaustive egress `PASS`
> 96/0/0, standalone kill-responder edge matrix `PASS` 49/0/0, bare-host `PASS`
> 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot and the pre-registered
> synthetic 24 h soak `PASS` 15/15 criteria
> (`evidence/rc14-soak-24h-rebuilt/`). Campaign Phase 1 runtime `PASS` 3/3,
> Phase 2 posture/CIS `PASS` 5/5, Phase 3 remote actions `PASS` 51/51, Wave-5
> hardening `PASS` 28/28, and the Phase 4 bounded local harness `PASS` smoke
> 47/47 and full 141/141 (3 repeats; official adjudication `NOT_RUN`).
>
> **Phase 2 containment is a genuine product `FAIL`** (`164 PASS / 2 FAIL / 0
> BLOCKED`, exit 1, 1 retained note, cleanup PASS): `contain.egress.tcp4_lifeline`
> and `contain.egress.tcp6_lifeline` failed because an operator extra
> `lifeline_cidrs` egress destination returned `EPERM` instead of `OK` while
> containment was armed (`evidence/rc14-qualification-campaign/`; raw attempts
> and amendment preserved). Fixing it changes the artifact/object/source
> identity and requires full requalification. The earlier five-kernel guest
> matrix ran on the superseded rc.14 artifact `25208d21…` / object `aa3449fd…`
> and failed overall (3 PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED); evidence
> `evidence/rc14-kernel-matrix/` is preserved without transfer. The historical
> `8d7a2ddc…`/11,553,136-byte artifact's matrix PASS
> (`evidence/rc14-kernel-matrix-rebuilt/`), focused validation
> (`evidence/rc14-verifier-fix-validation/`) and aborted soak
> (`evidence/rc14-soak-24h-aborted/`) apply only to that superseded artifact.
> Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
> official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment
> false-positive/availability measurement, the explicit per-guest
> `lsm.socket_create.containment_armed_denied` check and the standalone/bare-host
> thirty-hook matrix remain `NOT_RUN` on the current Release Candidate 14
> object.
>
> **Historical evidence does not transfer.** The historical rc.13 candidate
> (`3e90970e…` / object `45d1cd2f…`, 2,239,312 bytes) had every privileged row
> `NOT_RUN`; no rc.13 soak was started, and its artifact and statements apply
> only to rc.13. The historical rc.12 and rc.11 candidates (`c71522d2…` and
> `aff6aafa…`, both carrying object `45d1cd2f…`) had every privileged row
> `NOT_RUN`; no rc.12 or rc.11 soak was started, and their artifacts and
> statements apply only to rc.12 and rc.11 respectively. The rc.10 artifact
> `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` evidence
> in the historical rc.10 sections below applies only to that artifact/object,
> including its completed 24 h soak **`FAIL`** solely on `soak.memory` (+27.4%
> against the unchanged ≤25% bound; other 14 criteria `PASS`; raw evidence
> under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`). The
> historical rc.9 and rc.8 sections and all earlier evidence likewise apply
> only to their own artifacts/objects and must not be carried forward as
> qualification of the current Release Candidate 14 object. `NOT_RUN`, `SKIP`,
> `FAIL`, `PARTIAL` and `BLOCKED` are never reported as `PASS`.

# Historical — WARDEN Public Release Candidate 13 sanitized live-validation runbook (superseded; retained as historical record only)

This runbook section is retained as the historical rc.13 record. WARDEN
`v0.1.0-rc.13` was an unpublished, untagged, unqualified source candidate. It
kept the rc.12 Wave-19 fixes, hardening and `ProcessIdentityEngine`
tombstone-compaction fix, and added the professional one-command installer
(root `install.sh` bootstrap and hardened inner `packaging/tarball/install.sh`).
Its candidate object was 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; its unpublished, unqualified portable candidate binary was
11,535,288 bytes, SHA-256
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`,
reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a
83cad63398ba88b5)`. Every privileged qualification row on rc.13 was `NOT_RUN`;
no rc.13 soak was started and no rc.13 tag, package, published artifact or
qualification record is claimed.

# Historical — WARDEN Public Release Candidate 12 sanitized live-validation runbook (superseded; retained as historical record only)

This runbook section is retained as the historical rc.12 record. WARDEN
`v0.1.0-rc.12` was an unpublished, untagged, unqualified source candidate. It
carried the rc.11 Wave-19 fixes and hardening plus the `ProcessIdentityEngine`
tombstone-compaction fix in `src/process_identity.rs` addressing the historical
rc.10 `soak.memory` growth. The historical rc.12 candidate object was 2,239,312
bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; its unpublished, unqualified portable candidate binary was
11,535,288 bytes, SHA-256
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`,
reporting `warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a
83cad63398ba88b5)`. Every privileged qualification row on rc.12 was `NOT_RUN`;
no rc.12 soak was started and no rc.12 tag, package, published artifact or
qualification record is claimed.

# Historical — WARDEN Public Release Candidate 11 sanitized live-validation runbook (superseded; retained as historical record only)

This runbook section is retained as the historical rc.11 record. WARDEN
`v0.1.0-rc.11` was an unpublished, untagged, unqualified source candidate
carrying the Wave-19 fixes and hardening. The historical rc.11 candidate object
was 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; its unpublished, unqualified portable candidate binary was
11,534,136 bytes, SHA-256
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`,
reporting `warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a
83cad63398ba88b5)`. Every privileged qualification row on rc.11 was `NOT_RUN`;
no rc.11 soak was started and no rc.11 tag, package, published artifact or
qualification record is claimed.

# Historical — WARDEN Public Release Candidate 9 sanitized live-validation runbook (superseded; retained as historical record only)

This runbook is the public-facing replacement for excluded raw validation logs
(`scripts/LIVE_VALIDATION.md`) and superseded operator guides. It describes how
to reproduce only the read-only checks and the narrowly scoped, disposable-VM
checks whose sanitized results are summarized in the PRQ reports below. It does
not contain a raw host log, credential, hostname, account, PID, or private IP.

> **Status boundary:** WARDEN `v0.1.0-rc.9` is an unpublished, experimental
> source candidate and not a qualified EDR/XDR replacement; no rc.9
> tag, package, published artifact or qualification record is claimed.
> An unpublished, unqualified portable rc.9 candidate binary was built from
> this tree with Zig targeting glibc 2.34 (`target/release/warden`,
> 11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, highest required symbol
> `GLIBC_2.34`); it embeds the current object and is not a qualification
> artifact.
> The current rebuilt working-tree embedded eBPF object is 2,249,120 bytes,
> SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`,
> FNV-1a `c05189a4cf75ef6d` (`bpf/.built-from` source digest
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
> program sections / 90 program symbols: 75 logical CO-RE eBPF programs
> including 32 observational sensors, 6 `fexit` counters and thirty BPF-LSM
> hooks such as the optional `lsm/inode_link`, `lsm/inode_getattr`,
> `lsm/bpf_map`, `lsm/task_alloc`, `lsm/sb_pivotroot`, `lsm/task_kill`,
> `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl`
> and mount guards, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1
> optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry`
> trampolines). It includes the Wave-4 through Wave-8 post-audit hardening,
> P0/P1/P2 master-audit fixes, pinned `rustls`/`ring` TLS replacing OpenSSL
> linkage, the Phase 1c fixed-verb broker boundary, and the phase-decomposed
> `warden_egress_pkt` implementation that fixes the kernel-7.0 verifier
> failure; those source changes do not qualify the object. **This rebuilt object has not been requalified as a whole**,
> and production remains `NOT QUALIFIED`. On the current Release Candidate 9
> object the five guest-kernel rows were separately executed from scratch and all passed
> **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total)** on Debian 12
> `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9
> `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu
> 24.04 `6.8.0-155-generic`, with all 30 BPF-LSM hooks attached on each kernel
> and one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per
> guest not counted as PASS. The standalone exhaustive egress matrix `PASS`
> (96/96) and the standalone kill-responder edge matrix `PASS` (49/49) on one
> Debian 12 guest, bounded to their own surfaces. The bare-host qualification
> row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config
> unchanged on host kernel `7.0.0-15-generic`; the clean-host installer/operator
> row `FAIL`ed its pre-reboot phase on a fresh disposable Debian 13 VM with 57
> PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot `NOT_RUN`)
> on four `systemctl reload` checks because the armed self-cgroup guard blocks
> systemd's reload helper cgroup attach (`status=219/CGROUP`);
> `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records `pass=1524 fail=4
> blocked=0`. The rebuilt object's `warden_egress_pkt` program passed a
> kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed
> 42774 insns`; `evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`; not a
> qualification row). Earlier rc.9 v2 bare-host attempts on the superseded
> rc.9 artifact/object are historical only (`PRQ_05` §0.5). Every remaining
> unexecuted privileged qualification row on the current Release Candidate 9
> object is `NOT_RUN`.
>
> The frozen Release Candidate 8 artifact is an unpublished and unqualified
> portable candidate binary built from `main` at `bb90fb6` inside an Ubuntu
> 22.04.5 container (highest required symbol `GLIBC_2.34`)
> (`target/release/warden`, 9,897,368 bytes, SHA-256
> `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
> `warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`).
> It embeds the historical object
> `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`
> (2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`; 82 program sections / 88 program
> symbols: 73 logical programs including 32 observational sensors, 6 `fexit`
> counters and twenty-eight BPF-LSM hooks, plus 6 cross-kernel ABI variants
> and 9 `fentry` trampolines; superseded `bpf/.built-from` source digest
> `709f8c8c…`). There is no published rc.8 artifact, tag or release. All
> superseded rc.8 builds and objects — including the Wave-4 local binary
> `99fcaf4e…` / object `9dab3b20…`, the earlier host-built candidate
> `a66ac5a5…` (10,050,080 bytes, `GLIBC_2.39`, never qualified),
> loader-rejected `86608833…`, verifier-rejected `dcf413fb…` / object
> `1885a842…` and the other intermediates in `PRQ_05` §1.2.1 — must not be
> paired with the frozen final artifact/object.
>
> **Five guest-kernel rows were executed on that frozen artifact/object and
> passed: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED
> total)** on Debian 12 `6.1.0-58-amd64`, Debian 13 `6.12.121+deb13-amd64`,
> Rocky Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`, Ubuntu 22.04
> `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`. Each row comprises
> 18 guest-row + 14 armed egress + 16 inode-guard + 9 baseline kill-responder +
> 196 twenty-eight-hook LSM checks; one explicit containment-armed
> `lsm/socket_create` line per guest is `NOT_RUN` and not counted as PASS.
> That evidence applies only to the frozen artifact/object and must not be
> carried forward as qualification of the current Release Candidate 9 object.
> On the current rebuilt working-tree object the five guest-kernel rows were
> separately executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265
> PASS total) with all 30 BPF-LSM hooks attached, the
> standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one
> Debian 12 guest, the rebuilt object's `warden_egress_pkt` passed a kernel-7.0
> verifier-load diagnostic (`LOAD OK`, not a qualification row), the bare-host
> qualification row `PASS`ed 57/0/0/0 with host config unchanged, and the
> clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4
> FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot
> `NOT_RUN`; earlier rc.9 v2 bare-host attempts on the superseded rc.9
> artifact/object are historical only; see `PRQ_05` §0.5).
>
> **Every remaining unexecuted qualification row is `NOT_RUN` on the frozen
> artifact/object and on the current Release Candidate 9 object:** real host
> containment, deep remote actions, Phase 2 posture, live WARDEN
> Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak. The
> bare-host row is `NOT_RUN` on the frozen rc.8 artifact/object (while on the
> current rc.9 object it `PASS`ed as recorded above), and the clean-host
> install/service/reload/deadman row is `NOT_RUN` on the frozen rc.8
> artifact/object (while on the current rc.9 object its pre-reboot phase
> `FAIL`ed as recorded above, with post-reboot `NOT_RUN`). `NOT_RUN`, `SKIP`,
> `FAIL` and `BLOCKED` are never reported as `PASS`; production remains
> `NOT QUALIFIED`.
>
> Historical Release Candidate 7 evidence (artifact `a5c297e8…` / object
> `5cec550c…`, 2,063,088 bytes, 64 entries) was itself unqualified and all rows
> were `NOT_RUN`.
>
> Historical Release Candidate 6 evidence (artifact `80828fb0…` / object
> `241dd44b…`, 1,744,440 bytes, 63 entries) describes that prior object only:
> five guest-kernel rows (655 PASS / 0 FAIL / 0 BLOCKED, 131 per guest,
> including a 14/14 armed egress matrix and a 74/74 eight-hook per-hook matrix
> on 5.14, 5.15, 6.1, 6.8 and 6.12), the bare-host row on Ubuntu 26.04.1
> (`7.0.0-15-generic`; 57 PASS / 0 FAIL / 0 BLOCKED with host config isolated;
> the raw host-config attempt was 57 PASS / 1 FAIL, `selftest.exit` on the
> host's pre-existing invalid `/etc/warden/warden.toml`, preserved and not
> counted as PASS; the eight-hook matrix was not run on the bare host), real
> host containment 168 PASS / 0 FAIL / 0 BLOCKED on one Debian 13 disposable VM
> (`6.12.121+deb13-amd64`) via `scripts/qualification/containment_live.py`,
> standalone exhaustive egress 96/96 per guest, standalone kill-responder edge
> matrix 49/49 per guest, and the clean-host install/service/reload/deadman row
> on a fresh Debian 13.8 VM with the reversible scoped tracefs group grant
> (`PRQ_08` §9–§11). The rc.6 24 h soak was `NOT_RUN`; the rc.5 artifact could
> not attach a cgroup egress hook at all (`bpf_link_create` `EINVAL`), so its
> armed egress row was a failure; the rc.3 6 h short soak failed
> `soak.ring_drops` (329 startup events lost); and the rc.2 24 h soak failed
> `soak.cpu` (mean 18.45 %, p95 20.18 %, against a 15 % bound). All historical
> evidence is retained for its own object and must not be carried forward as
> qualification of the current Release Candidate 9 object.
>
> The frozen rc.8 partial qualification covers only the five guest rows above
> on the frozen artifact/object. On the current rc.9 object the five guest
> rows have been separately executed and all passed 253/0/0 each with all 30
> BPF-LSM hooks attached, covering guarded-file and inode denial evidence on
> each kernel; only the standalone egress (96/96) and kill-responder (49/49)
> matrices ran on one Debian 12 guest and are bounded to their own surfaces;
> the bare-host qualification row `PASS`ed 57/0/0/0 with host config unchanged;
> and the clean-host installer/operator row `FAIL`ed its pre-reboot phase
> 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks
> with post-reboot `NOT_RUN` because the armed self-cgroup guard blocks
> systemd's reload helper cgroup attach (see `PRQ_05` §0.4.1 and §0.4.2;
> earlier rc.9 v2 bare-host attempts on the superseded rc.9 artifact/object are
> historical only). Every remaining
> unexecuted row — real host containment, deep remote actions, Phase 2
> posture, 24 h soak and live WardenCloud/SENTINEL delivery —
> is `NOT_RUN` on the current Release Candidate 9 object.
> Complete the remaining matrix rows (containment, remote actions, Phase 2
> posture and a 24 h soak) and fix/requalify the clean-host reload regression
> against the exact current object before claiming live host-wide qualification;
> the rebuilt object's kernel-7.0 `warden_egress_pkt` verifier-load diagnostic
> is not a substitute for the bare-host qualification row (which is recorded in
> `PRQ_05` §0.4.1). Host containment
> and deep remote actions have historical rc.6 evidence only; on rc.8 and
> rc.9 they are `NOT_RUN`. Do not enable `allow_remote_commands` on a host you
> cannot recover through an out-of-band console.

# Historical — WARDEN Public Release Candidate 10 sanitized live-validation runbook (superseded; 24 h soak FAIL; retained as historical record only)

This runbook is the public-facing replacement for excluded raw validation logs
(`scripts/LIVE_VALIDATION.md`) and superseded operator guides. It describes how
to reproduce only the read-only checks and the narrowly scoped, disposable-VM
checks whose sanitized results are summarized in the PRQ reports below. It does
not contain a raw host log, credential, hostname, account, PID, or private IP.

> **Status boundary:** WARDEN `v0.1.0-rc.10` (Public Release Candidate 10) is
> an unpublished, untagged, unqualified experimental source candidate and not
> a qualified EDR/XDR replacement; no rc.10 tag, package, published artifact or
> qualification record is claimed. It carries the product fixes committed at
> `9068737`, pinned `rustls`/`ring` TLS with no OpenSSL linkage, the opt-in
> Phase 1c broker boundary, and phase-decomposed `warden_egress_pkt`.
> Qualification drivers removed legacy-signature overrides so default v2
> enforcement is exercised.
>
> The current rebuilt embedded eBPF object is 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d` (`bpf/.built-from` source digest
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
> program sections / 90 program symbols: 75 logical CO-RE eBPF programs
> including 32 observational sensors, 6 `fexit` counters and thirty BPF-LSM
> hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP
> shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines). An
> unpublished, unqualified portable candidate binary was built once from this
> tree with Zig targeting glibc 2.34 (`target/release/warden`, 11,155,672
> bytes, SHA-256
> `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, highest
> required symbol `GLIBC_2.34`, reporting `warden 0.1.0-rc.10 — eBPF object
> 2249120 bytes (fnv-1a c05189a4cf75ef6d)`); it is not a qualification artifact.
> **This object/artifact has not been requalified as a whole**, and production
> remains `NOT QUALIFIED`.
>
> Executed from scratch on this exact rc.10 artifact/object: the five
> guest-kernel rows all `PASS` **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS
> total)** on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`,
> Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04
> `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`, with all 30
> BPF-LSM hooks attached on each kernel and one explicit `NOT_RUN`
> containment-armed `lsm/socket_create` check per guest not counted as PASS.
> The standalone exhaustive egress matrix `PASS`ed 96/96 and the standalone
> kill-responder edge matrix `PASS`ed 49/49 on one Debian 13 guest, bounded to
> their own surfaces. The bare-host qualification row `PASS`ed 57 PASS / 0
> FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on Debian 13 kernel
> `6.12.122+deb13-amd64`; the clean-host installer/operator row `PASS`ed 84
> PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23 across boot
> IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`)
> on a fresh disposable Debian 13 VM. `evidence/rc10-kernel-matrix/TOTALS.txt`
> records `pass=1551 fail=0 blocked=0`; preserved raw failed intermediate
> attempts are excluded from PASS totals and documented in
> `evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md` with harness-only
> `AMENDMENT-001`/`AMENDMENT-002`.
>
> The rc.10 qualification campaign recorded Phase 1 live WardenCloud E2E 3/3
> rc=0 on Debian 13 against the real WardenCloud binary with default v2
> signature mode; Phase 2 containment original `PARTIAL` (156 PASS / 0 FAIL /
> 4 BLOCKED, retained) and harness-only amendment 4 closeout `PASS` (163 PASS
> / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note); Phase 3 remote actions
> original `PARTIAL` (50 PASS / 0 FAIL / 1 BLOCKED, cleanup PASS, retained)
> and harness-only amendment 5 closeout `PASS` (51/51, cleanup PASS); focused
> posture/CIS amendment 6 (failed attempt 1 timing preserved, final `PASS` 5/5
> cleanup PASS); Wave-5 OS hardening and tracefs amendment 7 (`PASS` 27/27
> cleanup PASS on one disposable UEFI Debian 13 VM); and Phase 4 FPFN 141/141
> units with 0 blocked, 0 mismatch (bounded harness execution evidence only,
> not official Phase 4 TP/FN/TN/FP evidence), all with no artifact/object byte
> changed. Evidence is under `evidence/rc10-qualification-campaign/`.
>
> The 24 h synthetic soak completed **`FAIL`** on the current Release
> Candidate 10 object, solely on `soak.memory` (**+27.4%** against the
> unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB,
> tail slope 478.28 KB/h; other 14 of 15 criteria `PASS`, 1,441 samples,
> actual 86,499 s; run 2026-12-23T22:43:37Z to planned end
> 2026-12-24T22:44:14Z; `docs/release/RC10_SOAK_PLAN.md` pre-registered the
> unchanged criteria). Raw evidence is under
> `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`
> (`SHA256SUMS.txt` verified; raw `RESULT.txt` retains the cosmetic legacy
> `=== RC.2 SOAK RESULT ===` header; full journal not committed, SHA-256
> `a7e4f089…` in `export-environment.txt`; no threshold changed; rc.10
> frozen/unqualified).
>
> **Still `NOT_RUN` on the current Release Candidate 10 object:** live
> production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
> official Phase 4 TP/FN/TN/FP adjudication and 24 h real-environment
> false-positive/availability measurement. The closeout `PASS` rows above are
> bounded to their recorded disposable Debian 13 VM(s), local WardenCloud
> loopback fixture and one-kernel conditions; they are not bare-host,
> physical-hardware or production qualification. Any claim about the current
> object requires fresh executed evidence on its exact artifact/object; the
> frozen rc.9 artifact (`93456cbe…`)
> and rc.8 artifact (`034c7517…` / historical object `de280808…`) and all
> earlier evidence apply only to those historical artifacts/objects and must
> not be carried forward as qualification of current Release Candidate 10
> object. `NOT_RUN`, `SKIP`, `PARTIAL`, `FAIL` and `BLOCKED` are never reported
> as `PASS`; production remains `NOT QUALIFIED`.
>
> **Historical record:** the superseded rc.9 notes, rc.8 and rc.6 evidence,
> rc.2 soak `soak.cpu` failure (mean 18.45 % vs 15 % bound), rc.3
> `soak.ring_drops` failure (329 startup events lost) and rc.5 armed-egress
> attach failure are retained in `PRQ_05`, `PRQ_06`, `PRQ_07`, `PRQ_08` and
> `WARDEN_FINAL_KNOWN_LIMITATIONS.md` for their own artifacts/objects only.
> Do not enable `allow_remote_commands` on a host you cannot recover through
> an out-of-band console.



1. Record the exact commit, distribution, kernel release (`uname -r`),
   architecture, and whether `/sys/kernel/btf/vmlinux` and a `bpf` entry in
   `/sys/kernel/security/lsm` are present.
2. Build with `make check` and `make` on a disposable or isolated evaluation machine. The shipped
   eBPF object is prebuilt; `make bpf` is only needed after changing BPF C
   source.
3. Verify the object and embedded bytes with:
   `cargo test --locked --offline --test embedded_object_is_the_shipped_object --test capability_matrix`.
4. Treat every kernel other than the representative lab kernel as unqualified
   until the verifier accepts, the programs attach, and the counters move. See
   `PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and `PRQ_FINAL_KERNEL_COMPATIBILITY.md`.

## 16. Connect-outcome probes

The `__inet_stream_connect` pair is a kernel-internal probe pair. On a
disposable VM, use a loopback-only TCP client to generate both successful and
refused dials, then confirm that a terminal return produces a connect-result
journal line and that an in-flight `-EINPROGRESS` dial produces none. Do not
infer a connection verdict from a missing line. The measured sample and its
limits are in `PRQ_FINAL_ENFORCEMENT_PROOF.md`.

## 17. Optional cgroup egress qualification

Run only inside an isolated cgroup on a disposable VM. Keep `arm = false` for
shadow counting first; only then set `arm = true` with an exact
`(family, protocol, address, port)` rule. Confirm a matching operation is
refused with `-EPERM`, a non-matching operation is allowed, and the cgroup
`egress_stats` counter moves. This is not a full-host firewall and is disabled
by default. See `PRQ_06_ENFORCEMENT_QUALIFICATION.md` and
`docs/security/warden_phase7_egress_enforcement.md`.

The standalone exhaustive matrix `scripts/qualification/egress_matrix_live.py`
was executed on the rc.10 artifact/object on one Debian 13 guest
(`6.12.122+deb13-amd64`; evidence
`evidence/rc10-kernel-matrix/standalone-egress-deb13/`) and **`PASS`ed 96 PASS /
0 FAIL / 0 BLOCKED**, bounded to the cgroup egress hooks (it does not exercise
the BPF-LSM guarded-file hooks, which are covered by the guest rows). It is `NOT_RUN` on the historical rc.9 and frozen rc.8 artifacts/objects.
Historical Release
Candidate 6 evidence: on artifact `80828fb0…` / object `241dd44b…` it passed
96 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels (480 PASS
total). To reproduce that historical rc.6 matrix as root on a disposable guest
with the exact rc.6 binary staged:
`python3 /root/qual/egress_matrix_live.py /root/qual/egress-evidence --warden-bin /root/qual/warden`
(exit 0 PASS, 1 FAIL, 2 BLOCKED). It uses only a throwaway loopback-only network
namespace, three throwaway cgroup v2 leaves and one throwaway daemon, and
removes them at teardown; it does not touch the guest's primary interface. Its
covered scope and boundaries are listed in `PRQ_05` §1.4: `pkt_arm` remained
false, one `cgroup_path` change/restart cycle ran, and E-09 `map_full` forced
insert is still `NOT_RUN`.

### 17.1 Optional live kill-responder edge matrix

On the rc.10 artifact/object, the standalone
kill-responder edge matrix `scripts/qualification/kill_responder_matrix_live.py`
was executed on one Debian 13 guest (`6.12.122+deb13-amd64`; evidence
`evidence/rc10-kernel-matrix/standalone-kill-responder-deb13/`) and **`PASS`ed
49 PASS / 0 FAIL / 0 BLOCKED**, bounded to the userspace responder. It is
`NOT_RUN` on the historical rc.9 and frozen rc.8 artifacts/objects. In
addition, the 9/9 baseline kill-responder checks ran within each of the five
rc.10 guest rows and passed with all 30 BPF-LSM hooks attached. Historical Release Candidate 6 evidence: on artifact `80828fb0…` /
object `241dd44b…`, `scripts/qualification/kill_responder_matrix_live.py`
passed 49 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels (245 PASS
total). To reproduce that historical rc.6 matrix as root on a disposable guest
with the exact rc.6 binary staged:
`python3 /root/qual/kill_responder_matrix_live.py /root/qual/kill-evidence --warden-bin /root/qual/warden`
(exit 0 PASS, 1 FAIL, 2 BLOCKED). It creates one throwaway cgroup v2 leaf, one
throwaway root-owned work directory (`0711`), throwaway victim/protected-sender/
privilege-raise binaries, a `127.0.0.1`-only listener and one throwaway daemon;
the uid-65534 sender polls a trigger file in `/tmp` because `/root` is not
traversable by that uid. Teardown removes the agent, cgroup, listener, trigger
file and work processes; verify that no such process or cgroup survives. The
PID-reuse, self/init and unproven/unverifiable identity branches are unit-test
only, and this matrix is not a soak or a real-environment false-positive
measurement.

## 18. Inbound-flow probes

Use a loopback-only listener and client. Confirm the accept pair records a
record only when `accept(2)` returns `0`; an `-EAGAIN` call took nothing. Verify
the local port and network-namespace fields against `ss`/`/proc/net` where
readable. The namespace field is important because container netnamespaces are
not visible to a host-only pull path. See `docs/security/warden_coverage_matrix.md`.

## 22. Baseline and listener measurements

Capture a quiet-window baseline before injecting test traffic. Record listener
counts, accepted connections, and measurement windows without copying private
host details. Findings are analytic leads; egress detection does not block
traffic. The sanitized historical measurements are in
`PRQ_02_DOCUMENTATION_CONTRADICTIONS.md` and `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md`.

## 23. Network-volume probes

For each protocol family under test, transfer a known byte count over
loopback, then confirm the corresponding `net_volume` map row and periodic
journal line move. UDP counts are per `sendmsg`/`recvmsg` payload operation,
not packets or wire bytes. IPv6 volume accounting is socket-path accounting,
not all IPv6 wire traffic. See `PRQ_FINAL_ENFORCEMENT_PROOF.md` and
`WARDEN_FINAL_KNOWN_LIMITATIONS.md`.

## 24. Read-only diagnostics

Use `warden --health`, `warden --doctor --check`, and `warden --explain KIND`
to observe what the current process can actually see. These commands do not
attach BPF programs and report `cannot see/…` for attach state, ring-buffer
counters, and the daemon's in-memory policy. See `DESIGN.md` and
`WARDEN_FINAL_OPERATOR_HANDOFF.md`.

## Outage, spool, and recovery checks

Stop the agent before using `--replay-quarantine`. The dead-letter file is
0600 and is archived with a `.replayed.<timestamp>` suffix; it is never
truncated in place. A spool rewrite failure rolls back and preserves surviving
findings. For installation, uninstall, configuration rollback, and health
checks after rollback, use `WARDEN_FINAL_OPERATOR_HANDOFF.md`.

## Remote control, containment and posture checks (historical rc.6 evidence plus rc.10 bounded closeout; production/real endpoints `NOT_RUN`)

The following is **historical Release Candidate 6 evidence only** for artifact
`80828fb0…` / object `241dd44b…`; real host containment, deep remote actions
and Phase 2 posture are `NOT_RUN` on the historical Release Candidate 8
artifact/object `034c7517…` / historical object `de280808…` and on the
historical rc.9 artifact/object. On the current Release Candidate 10 object,
bounded closeout rows passed on disposable Debian 13 VM(s) and the local
WardenCloud loopback fixture with no artifact/object byte change: Phase 2
containment final `PASS` 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1
retained note (original `PARTIAL` 156/0/4 preserved under harness-only
`AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md`); Phase 3 remote actions final
`PASS` 51/51, cleanup PASS (original `PARTIAL` 50/1 preserved under
`AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`); focused posture upload/CIS `PASS`
5/5, cleanup PASS (failed attempt 1 timing preserved under
`AMENDMENT_6_POSTURE_CIS_LIVE.md`); and Wave-5 OS hardening/tracefs `PASS`
27/27 on one disposable UEFI Debian 13 VM (`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`).
Those rows are bounded to their recorded VMs, loopback fixture and one-kernel
conditions; live production WardenCloud/SENTINEL delivery, real host
containment, deep remote actions and Phase 2 posture as production rows remain
`NOT_RUN` on the current Release Candidate 10 object. On the historical rc.6 Debian 13 guest, signed
`kill_process`, `freeze_cgroup`/`thaw_cgroup`, `quarantine_file` and
`fetch_forensics` commands completed WardenCloud round-trips in the automated
live tests (`PRQ_05` §1.3). Historical rc.6 real host containment was exercised
by `scripts/qualification/containment_live.py` on one Debian 13 disposable VM
(`6.12.121+deb13-amd64`): **168 PASS / 0 FAIL / 0 BLOCKED** (real daemon, real
cgroup v2 egress hooks, native XDP on a throwaway veth pair, real WardenCloud
over loopback mTLS/SSE). That rc.6 run was not on the bare host and is not a
soak or qualification proof. Run these only on a disposable VM with
serial/console access and a known lifeline address:

1. Enable `[cloud_control]` with a pinned key and confirm the outbound
   `GET /api/v1/agent/stream` connection, plus poll fallback when the server
   returns `404`.
2. Test `contain_host` with `lifeline_cidrs` containing your management path
   and with `auto_lift_secs` set; verify egress denial, session severing, ack
   delivery, `lift_containment` restoration, and recovery after a daemon restart.
3. To reproduce the historical rc.6 containment row on a fresh disposable VM as root, stage
   the exact rc.6 `warden` binary, the `warden-cloud` binary and
   `scripts/qualification/containment_live.py`, then run
   `python3 /root/qual/containment_live.py /root/qual/containment-evidence --warden-bin /root/qual/warden --cloud-bin /root/qual/warden-cloud`
   (exit 0 PASS, 1 FAIL, 2 BLOCKED). The harness lifts containment through the
   control plane before stopping the daemon, deletes its throwaway netns,
   veth and cgroup, and never touches the primary interface. Note that after a
   local `auto_lift_secs` deadline the agent restores kernel state and traffic
   but does not ACK a cloud lift, so WardenCloud still reports the node
   `contained=true` until an operator sends `lift_containment`.
4. Test `kill_process`, `freeze_cgroup`/`thaw_cgroup`, `quarantine_file` and
   `fetch_forensics` against throwaway targets and confirm that `pid <= 1`, a
   recycled pid, a symlink target, and a path outside the quarantine policy are
   refused.
5. Confirm `POST /api/v1/agent/posture` uploads deltas and a full baseline, and
   that `set_posture` and `scan_posture` are acknowledged.
6. Measure CPU, memory and event-drop behavior with the stream and posture
   loops enabled during the soak; none of this has been measured yet.

## Evidence references

- `PRQ_00_REPOSITORY_BASELINE.md`
- `PRQ_02_DOCUMENTATION_CONTRADICTIONS.md`
- `PRQ_06_ENFORCEMENT_QUALIFICATION.md`
- `PRQ_FINAL_ENFORCEMENT_PROOF.md`
- `PRQ_FINAL_PERFORMANCE_AND_SOAK.md`
- `PRQ_FINAL_SECRET_AND_HISTORY_AUDIT.md`
- `WARDEN_FINAL_KNOWN_LIMITATIONS.md`
- `WARDEN_FINAL_OPERATOR_HANDOFF.md`

## Systemd Hardening, Sysusers & XDP Configuration (`0.1.0-rc.3`)

- **Dedicated Service Account (`systemd/warden.sysusers`):** Install `systemd/warden.sysusers` into `/usr/lib/sysusers.d/warden.conf` and run `systemd-sysusers` so the `warden:warden` system account and group exist before starting the service.
- **Tracefs Read Grant (`systemd/warden-tracefs.service`):** Install this oneshot and its helper `/usr/local/libexec/warden/warden-tracefs-grant` alongside `warden.service`. It remounts `/sys/kernel/tracing` with `gid=warden,mode=0750` so the unprivileged service account can list tracefs and read tracepoint `id` files, which the BPF loader needs before attaching the first sensor. `warden.service` pulls it in with `Wants=`/`After=` (not `Requires=`), so a failed grant still lets the guardian start and fail loudly. It replaces `CAP_DAC_READ_SEARCH`; do **not** add that capability, and do not move the options onto `sys-kernel-tracing.mount` (that mount runs before `systemd-sysusers.service`, and the kernel rejects `gid=<name>` for a group that does not exist yet). Verify with `systemctl status warden-tracefs` and `stat -c '%a %U:%G' /sys/kernel/tracing`, which should read `750 root:warden` after the grant.
- **Grant Lifecycle and Restore:** The helper records the pre-grant tracefs owner/mode once in `/run/warden-tracefs-grant.state` and `ExecStop` restores it, so `systemctl stop warden` and uninstall return tracefs to its original mode instead of leaving `gid=warden` until reboot. `PartOf=warden.service` re-applies the grant on `systemctl restart warden`, and `warden.service` runs `warden-tracefs-grant check` as `warden` before its config pre-check; if an operator or another tool ran `mount -o remount`, that check exits non-zero with `tracefs grant is not active: root gid is … expected …`, and `systemctl restart warden-tracefs.service` (or `systemctl restart warden`) repairs it. Inspect with `systemctl status warden-tracefs` and `/usr/local/libexec/warden/warden-tracefs-grant check`. While the grant is active, every member of the `warden` group can read kernel trace data, which can expose kernel internals useful for a KASLR bypass: keep group membership limited to the service account. See `PRQ_08` §11.
- **Configuration Permissions (`0640 root:warden`):** Keep `/etc/warden/warden.toml` owned by `root:warden` with mode `0640` (preserved automatically during post-rollback safety restores).
- **Deadman Alert Unit (`systemd/warden-deadman@.service`):** `systemd/warden.service` declares `OnFailure=warden-deadman@%n.service`; install the deadman template alongside `warden.service` so unexpected daemon exits trigger out-of-band alerting.
- **XDP Drop-In (`systemd/warden-xdp.conf.example`):** When enabling `[xdp]`, review and install the optional drop-in override from `systemd/warden-xdp.conf.example` for interface-bound XDP capability scoping.

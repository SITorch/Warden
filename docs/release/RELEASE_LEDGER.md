# Warden Release Ledger

This ledger is the canonical mapping between a public version, its git tag or
release, and the exact binary artifact. A version string is an immutable
promise: the same version must never name two different binaries.

An entry in **Published releases** may be cited as a public release. An entry in
**Qualification builds** may be cited as evidence, but must not be published
under a version that already names different bytes.

## Published releases

| Version | Tag / release | Date | Artifact SHA-256 | eBPF object SHA-256 | Kernel matrix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0.1.0-beta.2` | `v0.1.0-beta.2` (source-only; no git tag) | 2026-12-02 | `source-only` | `source-only` | — | published source-only |
| `0.1.0-rc.1` | `v0.1.0-rc.1` (annotated tag; GitHub pre-release) | 2026-12-09 | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels (78 PASS / 0 FAIL / 2 SKIP) | published as pre-release; production NOT QUALIFIED |
| `0.1.0-rc.2` | `v0.1.0-rc.2` (annotated tag; GitHub pre-release) | 2026-12-12 | `f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e` | `1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e` | 7 of 7 rows run (115 PASS / 0 FAIL / 4 SKIP); Rocky 10.3 added post-publication on a rented AVX2 host | published as unsigned pre-release packages (`.deb`, `.rpm`, portable `.tar.gz`); production NOT QUALIFIED |

## Qualification builds

| Version | Date | Artifact SHA-256 | eBPF object SHA-256 | Kernel matrix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0.1.0-rc.14` | 2026-12-31 | `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2` | `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90` | 2026-12-31 qualification campaign and standalone rows on the current artifact/object: five-kernel guest matrix PASS 5/5 in five fresh disposable VMs (all deleted after the run; no protected VM touched) — Debian 12 (`6.1.0-60-amd64`), Debian 13 (`6.12.122+deb13-amd64`), Rocky Linux 9.9 (`5.14.0-741.38.1.el9_9.x86_64`), Ubuntu 22.04 (`5.15.0-217-generic`) and Ubuntu 24.04 (`6.8.0-163-generic`) each 252 PASS / 0 FAIL / 0 BLOCKED (row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 explicit `NOT_RUN` containment-armed line), totals `pass=1260 fail=0 blocked=0`, all harness rc=0, evidence `evidence/rc14-kernel-matrix-71248152/`; standalone exhaustive egress PASS 96/0/0 (`evidence/rc14-standalone-egress-deb13/`), standalone kill-responder edge matrix PASS 49/0/0 (`evidence/rc14-standalone-kill-responder-deb13/`), bare-host PASS 57/0/0/0 (`evidence/rc14-bare-host-rebuilt/`), clean-host PASS 84/0/0/0 across reboot (`evidence/rc14-clean-host-rebuilt/`), synthetic 24 h soak PASS 15/15 pre-registered criteria (`evidence/rc14-soak-24h-rebuilt/`; plan `docs/release/RC14_SOAK_PLAN_REBUILT.md` SHA-256 `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242` unchanged); campaign Phase 1 runtime PASS 3/3, Phase 2 posture/CIS PASS 5/5, Phase 3 remote actions PASS 51/51, Wave-5 hardening PASS 28/28, Phase 4 bounded local harness PASS smoke 47/47 and full 141/141 (3 repeats, 0 blocked, 0 mismatches; official adjudication and external SENTINEL `NOT_RUN`); **Phase 2 containment genuine product FAIL (164 PASS / 2 FAIL / 0 BLOCKED, exit 1, cleanup PASS)** — `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failed on operator extra `lifeline_cidrs` egress blocked while containment was armed (`evidence/rc14-qualification-campaign/phase2-containment/`; raw attempts 1–3 and amendment preserved); live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment false-positive/availability measurement, explicit per-guest `lsm.socket_create.containment_armed_denied` check and standalone/bare-host thirty-hook matrix remain `NOT_RUN`; the earlier matrix on superseded artifact `25208d21…` / object `aa3449fd…` failed 3 PASS / 2 FAIL and the historical `8d7a2ddc…` / 11,553,136-byte artifact matrix PASS (`evidence/rc14-kernel-matrix-rebuilt/`), focused validation (`evidence/rc14-verifier-fix-validation/`) and aborted soak (`evidence/rc14-soak-24h-aborted/`) apply only to superseded artifacts and do not transfer; historical rc.13/rc.12/rc.11 evidence (every privileged row NOT_RUN, no rc.13/rc.12/rc.11 soak), rc.10 evidence (including its completed 24 h soak `FAIL` solely on `soak.memory`, +27.4% vs the unchanged ≤25% bound) and frozen rc.9/rc.8 evidence apply only to those historical artifacts/objects and do not transfer | unpublished, unqualified portable candidate binary built once from the `0.1.0-rc.14` tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage): 11,553,976 B, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`; not tagged, packaged, published or recorded as a qualification artifact; embeds the verifier-fix rc.14 object (2,190,632 B, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3`, source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`; 84 program sections / 90 program symbols / 75 logical programs: 32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines; 42 maps including per-CPU array `egress_pkt_scratch`; working-tree changes: verifier-compatible guard programs for Linux 5.14/5.15 and 6.8 — restored `guard_fd_inode` sequence-liveness sentinel and `WARDEN_ACCESS_NO_EMIT` guard, guarded `warden_guard_file_ioctl`, flattened bounded `warden_netlink_msg_has_xdp` walk — plus the `privileged.xdp_cgroup` verifier-budget fix (per-CPU scratch tuple reloaded by the noinline observe/exact/LPM phases of `warden_egress_pkt`; existing map names/keys unchanged), the out-of-process plugin system (`src/plugins/`) and installer hardening; keeps the rc.13 one-command installer, rc.12 Wave-19 fixes/hardening and `ProcessIdentityEngine` tombstone-debt compaction fix); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.13` | 2026-12-28 | `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a` | `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda` | every privileged qualification row is `NOT_RUN` on this exact artifact/object: five guest-kernel compatibility rows, standalone egress and kill-responder matrices, bare-host row, clean-host installer/operator row, qualification campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment false-positive/availability measurement; historical rc.12/rc.11 evidence (every privileged row NOT_RUN, no rc.12/rc.11 soak), rc.10 evidence (including its completed 24 h soak `FAIL` solely on `soak.memory`, +27.4% vs the unchanged ≤25% bound) and frozen rc.9/rc.8 evidence apply only to those historical artifacts/objects and do not transfer | unpublished, unqualified portable candidate binary built once from the `0.1.0-rc.13` tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage): 11,535,288 B, SHA-256 `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`; not tagged, packaged, published or recorded as a qualification artifact; embeds the unchanged rc.12 object (2,239,312 B, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5`, source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84 program sections / 90 program symbols / 75 logical programs: 32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines; working-tree changes: keeps the rc.12 `ProcessIdentityEngine` tombstone-debt compaction fix and adds the professional one-command installer with prerequisite checks, interactive configuration and safe observe/arm=false defaults, pinned-tarball SHA-256 verification before extraction, payload verification, atomic config writes/backups/rollback and no auto-start or auto-enable); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.12` | 2026-12-28 | `c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b` | `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda` | every privileged qualification row is `NOT_RUN` on this exact artifact/object: five guest-kernel compatibility rows, standalone egress and kill-responder matrices, bare-host row, clean-host installer/operator row, qualification campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment false-positive/availability measurement; historical rc.11 evidence (no privileged row executed), rc.10 evidence (including its completed 24 h soak `FAIL` solely on `soak.memory`, +27.4% vs the unchanged ≤25% bound) and frozen rc.9/rc.8 evidence apply only to those historical artifacts/objects and do not transfer | unpublished, unqualified portable candidate binary built once from the `0.1.0-rc.12` tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage): 11,535,288 B, SHA-256 `c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`, reporting `warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`; not tagged, packaged, published or recorded as a qualification artifact; embeds the unchanged rc.11 object (2,239,312 B, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5`, source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84 program sections / 90 program symbols / 75 logical programs: 32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines; working-tree change: `ProcessIdentityEngine` tombstone-debt compaction before tombstone churn can force a record-table resize, addressing the root cause of the rc.10 `soak.memory` growth, with regression test `records_table_stays_bounded_under_eviction_churn`); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.11` | 2026-12-26 | `aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb` | `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda` | every privileged qualification row is `NOT_RUN` on this exact artifact/object: five guest-kernel compatibility rows, standalone egress and kill-responder matrices, bare-host row, clean-host installer/operator row, qualification campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment false-positive/availability measurement; historical rc.10 evidence (including its completed 24 h soak `FAIL` solely on `soak.memory`, +27.4% vs the unchanged ≤25% bound) and frozen rc.9/rc.8 evidence apply only to those historical artifacts/objects and do not transfer | unpublished, unqualified portable candidate binary built once from the `0.1.0-rc.11` tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage): 11,534,136 B, SHA-256 `aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`, reporting `warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`; not tagged, packaged, published or recorded as a qualification artifact; embeds the rebuilt rc.11 object (2,239,312 B, SHA-256 `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a `83cad63398ba88b5`, source digest `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84 program sections / 90 program symbols / 75 logical programs: 32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines; Wave-19 fixes and hardening: systemd socket activation for opt-in broker/privileged daemons, stack-allocated egress packet state, fail-closed init-namespace TGID derivation, pinned `rustls`/`ring` TLS); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.10` | 2026-12-23 | `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` | `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` | executed from scratch on this artifact/object: five guest-kernel rows `PASS` (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total) on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`, each 18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 thirty-hook BPF-LSM checks with 30 hooks attached (one explicit containment-armed `lsm/socket_create` check per guest `NOT_RUN`, not counted as PASS); standalone exhaustive egress matrix `PASS` (96 / 0 / 0) and standalone kill-responder edge matrix `PASS` (49 / 0 / 0) on Debian 13 `6.12.122+deb13-amd64`; bare-host row `PASS` (57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED, `verdict=PASS`, host config unchanged, Debian 13 host kernel `6.12.122+deb13-amd64`); clean-host installer/operator row `PASS` (84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED; preboot 61 + postboot 23 across reboot boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`) on a fresh disposable Debian 13 VM; reconciled `evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0 blocked=0` (preserved raw failed intermediate attempts — Ubuntu 22.04 attempt 1 250/3/0, bare-host attempt 1 39/0/0 `row_rc=32`, clean-host attempts 1–3 — are excluded from PASS totals and documented in `EXCLUDED-ATTEMPTS.md` with `AMENDMENT-001`/`AMENDMENT-002` harness-only fixes); qualification campaign Phase 1 live WardenCloud E2E 3/3 rc=0; Phase 2 containment original 156 PASS / 0 FAIL / 4 BLOCKED (`PARTIAL`) retained, harness-only `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md` final `PASS` 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note (expected W8-HI-01 `bpftool` map-read denial passes; cloud `contained` flag stays true after local auto-lift until `lift_containment`); Phase 3 remote actions original 50 PASS / 1 BLOCKED (`PARTIAL`) retained, harness-only `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md` final `PASS` 51 PASS / 0 FAIL, cleanup PASS (private mount namespace symlink fixture leaves host `/sys/fs/cgroup` untouched); focused posture/CIS `AMENDMENT_6_POSTURE_CIS_LIVE.md` attempt 1 4 PASS / 1 FAIL (10 s `PROTECT_REFRESH` tick timing, preserved) and final `PASS` 5/5 cleanup PASS (283 dpkg packages, CIS score 70 / 18 checks, `os_hardening` baseline upload, full/delta scans, `CIS-AGENT-1` drift, HTTP 400 invalid profile, restore Observe); Wave-5 OS hardening and tracefs `AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md` final `PASS` 27/27 cleanup PASS on one disposable UEFI Debian 13 VM (Secure Boot enabled, lockdown observed/integrity, IMA active/complete count 81 violations 0 weak `sha1` medium issue, dm-verity unsupported; live verifier `PROFILE_MET`, `--strict` rc 0, `--doctor`, negative policy, 15 fixtures; tracefs pre-grant denial → scoped `0750 root:warden` grant → reset detection → reapply → restore `0700 root:root` → idempotent restore → missing-group refusal, temporary user/group/helper removed); Phase 4 FPFN 141/141 units 0 blocked 0 mismatch (detection raw attack TP 90 / FN 0, enforcement raw attack TP 48 / FN 0, benign raw 39 units / adjudicated 33, informational A13 12 units; harness passes are not official Phase 4 TP/FN/TN/FP evidence); 24 h soak pre-registered unchanged in `docs/release/RC10_SOAK_PLAN.md` completed **`FAIL`** on this exact artifact/object solely on `soak.memory` (+27.4% vs unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; other 14 of 15 criteria `PASS`, 1,441 samples, actual 86,499 s; raw evidence exported read-only under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/` with `SHA256SUMS.txt` verified; raw `RESULT.txt` retains cosmetic legacy `=== RC.2 SOAK RESULT ===` header; full journal not committed, SHA-256 `a7e4f089…` in `export-environment.txt`; no threshold changed; rc.10 frozen/unqualified); live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication and 24 h real-environment false-positive/availability measurement remain `NOT_RUN` (evidence: `evidence/rc10-kernel-matrix/`, `evidence/rc10-qualification-campaign/`) | unpublished, unqualified portable candidate binary built once from the `0.1.0-rc.10` tree (`9068737` plus harness-only changes) with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; 11,155,672 B, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`; reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; not tagged, packaged, published or recorded as a qualification artifact) for the unchanged rebuilt rc.10 embedded object (2,249,120 B, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`, source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84 program sections / 90 program symbols / 75 logical programs: 32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines; product fixes at `9068737`, legacy-signature overrides removed from rc.10 qualification drivers, default v2 enforcement exercised); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.9` | 2026-12-22 | `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4` | `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` | executed from scratch on this final artifact/object: five guest-kernel rows `PASS` (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS / 0 FAIL / 0 BLOCKED total) on Debian 12 `6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`, each comprising 18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 thirty-hook BPF-LSM checks with 30 hooks attached (one explicit containment-armed `lsm/socket_create` check per guest `NOT_RUN`, not counted as PASS); standalone exhaustive egress matrix `PASS` (96 / 0 / 0) and standalone kill-responder edge matrix `PASS` (49 / 0 / 0) on one Debian 12 guest (`evidence/rc9-kernel-matrix-v3/`; `TOTALS.txt` records `pass=1524 fail=4 blocked=0`); bare-host qualification row `PASS` (57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED, `verdict=PASS`, host config unchanged, host kernel `7.0.0-15-generic`, `evidence/rc9-kernel-matrix-v3/bare-host-rc9/`); clean-host installer/operator row `FAIL` pre-reboot (57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED, `verdict=FAIL`, post-reboot `NOT_RUN`) on a fresh disposable Debian 13 VM (`6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`) on four `systemctl reload` checks because the armed self-cgroup guard blocks systemd's reload helper cgroup attach (`status=219/CGROUP`; `evidence/rc9-kernel-matrix-v3/clean-host-rc9/`, `PRQ_05` §0.4.2, `PRQ_08` §12); rebuilt object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed 42774 insns`; `evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`; not a qualification row); real host containment, deep remote actions, Phase 2 posture, live WardenCloud/SENTINEL delivery, E-09 forced insert refusal, clean-host post-reboot and 24 h soak remain `NOT_RUN` (evidence: `evidence/rc9-kernel-matrix-v3/`) | unpublished, unqualified portable candidate binary built from the `0.1.0-rc.9` working tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`) (11,158,400 B, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`; reporting `warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; not tagged, packaged, published or recorded as a qualification artifact) for the final rebuilt rc.9 object (2,249,120 B; 84 program sections / 90 program symbols / 75 logical programs / 30 BPF-LSM hooks / 6 cross-kernel ABI variants / 9 fentry trampolines; P0/P1/P2 audit fixes, pinned `rustls`/`ring` TLS with no OpenSSL linkage, Phase 1c broker boundary, phase-decomposed `warden_egress_pkt`; `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.8` | 2026-12-20 | `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a` | `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932` | five guest-kernel rows PASS (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS / 0 FAIL / 0 BLOCKED total) on Debian 12 `6.1.0-58-amd64`, Debian 13 `6.12.121+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`; bare-host row, standalone exhaustive egress matrix, standalone kill-responder edge matrix, real host containment, deep remote actions, Phase 2 posture, live WardenCloud/SENTINEL delivery, E-09 forced insert refusal, clean-host installer/operator row and 24 h soak all `NOT_RUN` | unpublished, unqualified portable candidate binary built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`) (9,897,368 B, SHA-256 `034c7517…`; not tagged, packaged or published; qualification artifact none) for the frozen final rebuilt rc.8 object (2,321,824 B; 82 program sections / 88 program symbols / 73 logical programs / 28 BPF-LSM hooks / 6 cross-kernel ABI variants / 9 fentry trampolines; integrates Wave 1 through Wave 8 hardening; `bpf/.built-from` source digest `709f8c8c…`; frozen rc.8 record only — the final rebuilt rc.9 working-tree object `c050b2e6…` is unqualified as a whole with five guest-kernel rows `PASS` (253/0/0 each; 1,265 total), standalone egress and kill-responder matrices `PASS` on one Debian 12 guest, kernel-7.0 verifier-load diagnostic `LOAD OK`, bare-host row `PASS` (57/0/0/0), clean-host row `FAIL` (pre-reboot 57/4/0/0), remaining privileged rows `NOT_RUN`, and no qualification artifact row); superseded rc.8 intermediates include Wave-4 local binary `99fcaf4e…` / object `9dab3b20…`, host-built candidate `a66ac5a5…`, loader-rejected `86608833…`, verifier-rejected `dcf413fb…` / object `1885a842…`, intermediate artifacts `b528f1b9…`, `4fb6df36…`, `4b6ecf7b…` / object `8a420213…`, `eecf464b…` / object `17624b5d…` and verifier-failed object `9a94a653…`; NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.7` | 2026-12-17 | `a5c297e8e41c2847a6f25e4c4f2af0f01faf711cf2754097caf2482520887a6d` | `5cec550c4583b104f3b899f00e7616c8cae7ed9c569c59a34b1f36a8ec49e6b9` | every qualification row `NOT_RUN` on this object (five guest kernels, bare host, armed egress, exhaustive egress, nine-hook BPF-LSM matrix, kill-responder, containment, remote actions, live Cloud/SENTINEL delivery, E-09, 24 h soak) | portable qualification build (9,146,784 B, built locally from `ee0f9ee` on `release/rc7`; rebuilt object 64 entries / 52 logical programs / 9 BPF-LSM incl. `lsm/inode_link`; carries RASA wave source fixes); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-beta.2` | 2026-12-07 | `1e19c81b717cff505abdf4766f2096f3153482879603dcc3002ececd5f14e144` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels | qualification-only; NOT FOR PUBLICATION under beta.2 |
| `0.1.0-rc.1` | 2026-12-09 | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels (78 PASS / 0 FAIL / 2 SKIP) | release-candidate build; published as pre-release under `v0.1.0-rc.1` |
| `0.1.0-rc.2` | 2026-12-12 | `f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e` | `1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e` | 7 of 7 rows run (115 PASS / 0 FAIL / 4 SKIP); Rocky 10.3 added post-publication on a rented AVX2 host | portable build (`v9.1` security hardening), 8,304,912 B on Ubuntu 22.04.5, max `GLIBC_2.34`; published as pre-release under `v0.1.0-rc.2`; production NOT QUALIFIED |
| `0.1.0-rc.6` | 2026-12-15 | `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b` | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` | five guest rows (655 PASS / 0 FAIL / 0 BLOCKED; 131 per guest incl. eight-hook 74/74 each); bare-host row on Ubuntu 26.04.1 `7.0.0-15-generic` (57 PASS / 0 FAIL / 0 BLOCKED with host config isolated; raw host-config run 57 PASS / 1 FAIL on pre-existing invalid `/etc/warden/warden.toml` preserved; eight-hook not run on bare host); armed egress 14/14 and exhaustive egress 96/96 on each of 5.14, 5.15, 6.1, 6.8, 6.12 (480 PASS total standalone); real host containment on a Debian 13 disposable VM (168 PASS / 0 FAIL / 0 BLOCKED via `containment_live.py`: cgroup egress + native XDP, throwaway veth, real WardenCloud mTLS/SSE); clean-host install/service/reload/deadman `PASS` on a fresh Debian 13.8 VM with the shipped units incl. the new `warden-tracefs.service` scoped group grant (start, arm, guarded-write denial, SIGHUP disarm/re-arm, rejected invalid reload, invalid-restart deadman, recovery, real-reboot re-arm; pre-grant `FAIL` preserved); 24 h soak `NOT_RUN` (criteria pre-registered unchanged in `RC6_SOAK_PLAN.md`) | portable qualification build (Ubuntu 22.04.5 container, 8,731,536 B, max `GLIBC_2.34`); live control-plane/posture E2E `PASS` on Debian 13; fixes the rc.5 cgroup attach defect; eight-hook matrix and exhaustive egress matrix `PASS` on five guest kernels; real host containment `PASS` on Debian 13 disposable VM; tracefs read supplied by a scoped group grant, not `CAP_DAC_READ_SEARCH`, with a reversible lifecycle (recorded pre-grant owner/mode restored on stop/uninstall, re-applied by a warden restart, pre-start `check`; `PRQ_08` §11); NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.5` | 2026-12-14 | `890af7311abcae5cae1d278895e78d7e799052688095a1823a154370c82e5ec0` | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` | five guest rows (98 PASS / 0 FAIL / 2 SKIP); bare-host row `NOT_RUN`; 24 h soak `NOT_RUN` (70-minute smoke: 15/15 observed criteria PASS, verdict `PARTIAL`) | portable qualification build (Ubuntu 22.04 container, max `GLIBC_2.34`); live control-plane/posture E2E `PASS` on Debian 13; NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.4` | 2026-12-14 | `source-only` | `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` | no matrix row executed; 24 h soak `NOT_RUN` | source-only candidate; NOT FOR PUBLICATION and NOT QUALIFIED |
| `0.1.0-rc.3` | 2026-12-13 | `579f44366ddf1d7a6b0fd5cbe7d23f605a37fd33b681794a5f48297351edf688` | `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3` | five guest rows (93 PASS / 0 FAIL / 2 SKIP); bare-host row `BLOCKED`; 24 h soak `NOT_RUN` (6 h short soak: 15 of 16 PASS, `ring_drops` FAIL) | local portable build; NOT FOR PUBLICATION and NOT QUALIFIED |

## Rules

1. A published version maps to exactly one artifact. Republishing the same
   version with different bytes is forbidden; bump the version instead.
2. `0.1.0-beta.2` was published source-only on 2026-12-02. The 2026-12-07
   binary is a later requalification build and is evidence only; it must not be
   published as `0.1.0-beta.2`.
3. The next public binary must use a new version. `0.1.0-rc.1` is the
   qualification build over `serde_json` 1.0.157 and was published as the
   `v0.1.0-rc.1` pre-release on 2026-12-09; publishing it under a tag requires
   the same artifact bytes recorded here.
4. A release tag must point at a commit whose `PRQ_05` and ledger rows name the
   same artifact and object checksums as the published binary.
5. `0.1.0-rc.2` was published as the `v0.1.0-rc.2` GitHub pre-release on
   2026-12-12 with unsigned `.deb`, `.rpm` and portable `.tar.gz` assets. The
   assets add packaging coverage only: they do not change `PRQ_05`, do not
   qualify the kernel matrix, and do not make the build qualified.
6. `scripts/check_release_ledger.py` enforces these rules in `make docs-check`
   and CI.
7. The rc.2 kernel-matrix column was updated on 2026-12-12 after publication to
   record the Rocky Linux 10.3 row executed on a rented AVX2 host. The tag and
   the release assets were not moved or rebuilt; the artifact and eBPF object
   hashes are unchanged.
8. The rc.2 24 h soak completed on 2026-12-13 and failed the pre-registered CPU
   mean bound (18.45 % > 15 %). It did not change the artifact or object bytes
   and it does not qualify the release; production remains `NOT QUALIFIED`.
   See `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1.
9. `0.1.0-rc.3` is an unpublished portable build. Its local artifact
   `579f4436…` and object `59e6447e…` are recorded so the version cannot later
   name different bytes, but it must not be tagged or published. Five guest
   kernel rows executed on that object (93 PASS / 0 FAIL / 2 SKIP); the
   bare-host row is `BLOCKED` and the 24 h soak is `NOT_RUN` (only a 6 h short
   soak ran, a deviation reported in `RC3_SHORT_SOAK_DEVIATION.md`; it passed
   15 of 16 criteria and failed `soak.ring_drops`, 329 startup events lost).
   The rc.2 matrix and soak results do not transfer.
10. `0.1.0-rc.4` is an unpublished source-only candidate over object `241dd44b…`.
    `0.1.0-rc.5` is an unpublished portable qualification build (`890af731…`)
    over the same object; its five guest-kernel rows ran (98 PASS / 0 FAIL /
    2 SKIP), while the bare-host row and the 24 h soak are `NOT_RUN`. A
    pre-registered 70-minute soak smoke completed with 15 of 15 observed
    criteria `PASS` but its verdict is `PARTIAL` (the 12-hour memory tail does
    not exist in 70 minutes), as reported in `RC5_SOAK_SMOKE_DEVIATION.md`.
    rc.5 integrates new userspace control-plane, containment and posture code:
    the live control-plane and posture tests passed on Debian 13, but real
    host containment, live freeze/thaw and the eight-hook armed matrix remain
    `NOT_RUN`. Neither version may be tagged or published under its version
    string, and no earlier evidence transfers.
11. `0.1.0-rc.6` is an unpublished portable qualification build
    (`80828fb0…`) over the same object `241dd44b…`. It exists because the rc.5
    binary could not attach any cgroup egress hook: aya 0.13 forwarded
    `CgroupAttachMode` as `bpf_link_create.flags`, the kernel rejected every
    non-zero value with `EINVAL`, and the agent enforced nothing. rc.6 requests
    flags 0 at all three attach sites; the object bytes are unchanged. Five
    guest rows ran on the rc.6 artifact (655 PASS / 0 FAIL / 0 BLOCKED,
    131 per guest, including a 14/14 armed egress matrix and a 74/74
    eight-hook per-hook matrix on each of five kernels). The bare-host row ran
    on the Ubuntu 26.04.1 host kernel `7.0.0-15-generic`: the initial run
    against the host's pre-existing invalid `/etc/warden/warden.toml` was
    57 PASS / 1 FAIL (`selftest.exit`) and is preserved, not counted as PASS; a
    clean-config execution with `/etc/warden` isolated in a private mount
    namespace passed 57 PASS / 0 FAIL / 0 BLOCKED (host file unchanged; the
    eight-hook matrix was not run on the bare host). The live signed
    `freeze_cgroup`/`thaw_cgroup` round-trip passed on the Debian 13 guest. The
    eight-hook armed matrix is `PASS` on the five guest kernels. Real host
    containment passed 168 PASS / 0 FAIL / 0 BLOCKED on one Debian 13
    disposable VM (`6.12.121+deb13-amd64`) via
    `scripts/qualification/containment_live.py` (real cgroup v2 egress hooks,
    native XDP on a throwaway veth pair, real WardenCloud mTLS/SSE); it was not
    run on the bare host, and after a local `auto_lift_secs` deadline the cloud
    node `contained` flag stays `true` until `lift_containment`. The standalone
    exhaustive cgroup egress matrix (`scripts/qualification/egress_matrix_live.py`)
    also passed 96 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels
    (480 PASS total standalone, loopback-only throwaway namespaces; `pkt_arm`
    false, one `cgroup_path` change/restart cycle, E-09 forced `map_full`
    insert still `NOT_RUN`, blocked by the shipped capacity guards: a live
    probe showed over-capacity configs are refused at `--check` before attach,
    and dynamic entries are evicted before the insert loop, so no natural
    full-map insert is reachable on this object). The standalone kill-responder edge matrix
    (`scripts/qualification/kill_responder_matrix_live.py`) passed
    49 PASS / 0 FAIL / 0 BLOCKED on each of the same five guest kernels (245
    PASS total standalone): safe defaults with every `respond.kill_*` false,
    repeated takedown, unprotected control, protected-sender `action=refused`,
    `SIGHUP` disarm/re-arm proven by behaviour, and live
    `process_creation`/`network_connect`/`privilege_change`/`file_tamper` kills;
    PID-reuse/self/init/unproven identity branches remain unit-test-only. The
    24 h soak is `NOT_RUN` and its criteria are pre-registered unchanged in
    `RC6_SOAK_PLAN.md`; E-09 insert-refusal telemetry and live SENTINEL
    delivery remain open, and default safety remains `PARTIAL` because post-arm
    reboot persistence is observed for the guarded file but not yet for egress
    or kill-responder arming. The clean-host
    install/service/reload/deadman row is `PASS` on the shipped units. The
    first attempt on the pre-grant `warden.service` is preserved as `FAIL`: on a
    clean Debian 13.8 VM the service exited 1 with `tracefs not found` because
    `/sys/kernel/tracing` is `0700 root:root` and `User=warden` lacks
    `CAP_DAC_READ_SEARCH`; the deadman unit alerted on every failed attempt, and
    a diagnostic drop-in adding that capability made the same lifecycle pass.
    That diagnostic is not a qualification. The fix is a scoped group grant:
    the new `systemd/warden-tracefs.service` oneshot remounts tracefs with
    `gid=warden,mode=0750`, which makes the existing `0440` tracepoint `id`
    files group-readable and the root directory group-traversable without adding
    any DAC capability; `warden.service` pulls it in with `Wants=`/`After=`
    (not `Requires=`, so a failed grant still lets the guardian start and fail
    loudly). On a second fresh Debian 13.8 VM the shipped wizard installed
    `warden.service` (`149a8048…`), `warden-tracefs.service` (`a13c0e66…`) and
    `warden-deadman@.service` (`54ad8297…`); both units came up `active`, the
    guardian armed, a root write to the guarded inode was denied with an
    unchanged SHA-256, `SIGHUP` disarm (3,061 ms) allowed the write and re-arm
    (2,070 ms) denied it again, an invalid reload was rejected while the armed
    policy survived, an invalid restart ended `Result=exit-code` with four
    deadman alerts, recovery re-armed, and after a real reboot (`6a72ea3f…`)
    both units were up, the grant was re-applied, `arm=true` held and the write
    was denied. `CapEff` was `000000c000281020` with no DAC capability in the
    bounding set, and `/etc/shadow`, `/proc/1/mem` and `/root` stayed denied for
    `warden`. The mechanism was also measured on Debian 12 (`6.1.0-58-amd64`)
    and Ubuntu 22.04 (`5.15.0-208-generic`). The grant is scoped to tracefs and
    does not satisfy the separate open claim to read guarded `0600` application
    files as `warden`. The rc.5
    rows and the rc.5 artifact `890af731…` must not be cited for egress
    enforcement, and rc.6 may not be tagged or published under its version
    string.
12. The `warden-tracefs.service` grant was revised on 2026-12-16 without any
    source or object change; artifact `80828fb0…` and object `241dd44b…` are
    unchanged. The first unit had no `ExecStop`, so a stop or uninstall left
    `gid=warden` on tracefs until reboot, and an unrelated remount reset the
    options without a rerun of the `RemainAfterExit` unit on
    `systemctl restart warden`. The new helper
    `/usr/local/libexec/warden/warden-tracefs-grant` (`a98ffdad…`) records the
    pre-grant owner/mode once in `/run/warden-tracefs-grant.state` and restores
    it; `ExecStop` calls `restore`, `PartOf=warden.service` re-applies the grant
    on a warden restart, `warden.service` runs the helper's `check` as `warden`
    before its config pre-check, and uninstall stops the units and restores the
    mount before deleting the helper. Unit hashes are now
    `warden.service` `53a33484…` (13,115 B) and `warden-tracefs.service`
    `1a082a02…` (3,573 B). Because the unit changed, the clean-host row was
    re-run on a fresh Debian 13.8 VM and is recorded in `PRQ_08` §11; the
    earlier row remains valid only for the units it ran (§10). While active the
    grant lets the `warden` group read kernel trace data, an accepted residual
    risk recorded in `WARDEN_FINAL_KNOWN_LIMITATIONS.md` row 50. This does not
    qualify the release; production remains `NOT QUALIFIED`.
13. `0.1.0-rc.7` is an unpublished candidate built from `ee0f9ee` on branch
    `release/rc7`, with artifact `a5c297e8…` (9,146,784 B) and rebuilt eBPF
    object `5cec550c…` (2,063,088 B, FNV-1a `69891dbc0257a604`; 64 entries /
    52 logical programs / 9 BPF-LSM hooks including `lsm/inode_link`). It fixes
    the RASA wave source issues (BPF lifecycle authorization, kernelfs mount
    exemptions, verified sticky-origin and ancestor-name classification, atomic
    staged quarantine rollback/cleanup). Every privileged, containment, live
    Cloud/SENTINEL, E-09 and 24 h soak row is `NOT_RUN` on this object; it must
    not be tagged or published, production remains `NOT QUALIFIED`, and the
    historical rc.1, rc.2, rc.3, rc.5 and rc.6 evidence, including the rc.2
    `soak.cpu` FAIL and the rc.3 `soak.ring_drops` FAIL, remains immutable and
    does not transfer to rc.7.
14. `0.1.0-rc.8` is an unpublished source candidate that integrates the Wave-3
    through Wave-8 hardening packages. Its final unpublished, unqualified
    portable candidate binary was built from `main` at `bb90fb6` inside an
    Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`)
    (`target/release/warden`, 9,897,368 B, SHA-256
    `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`,
    reporting `warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a
    a0bc87a7299d31ab)`; not tagged, packaged, released or recorded as a
    qualification artifact) for the final rebuilt eBPF object
    `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`
    (2,321,824 B, FNV-1a `a0bc87a7299d31ab`; 82 program sections / 88 symbols /
    73 logical programs / 28 BPF-LSM hooks / 6 cross-kernel ABI variants / 9
    fentry fast-path trampolines; `bpf/.built-from` source digest
    `709f8c8cf2067a60682a97e6017a26da33f20282bdd606b7316c44edcdbeb449`). Five
    guest-kernel rows were executed on this exact artifact/object and passed
    253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED total)
    on Debian 12 `6.1.0-58-amd64`, Debian 13 `6.12.121+deb13-amd64`, Rocky
    Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`, Ubuntu 22.04
    `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`, each comprising
    18 guest-row + 14 armed egress + 16 inode-guard + 9 baseline
    kill-responder + 196 twenty-eight-hook LSM checks; one explicit
    containment-armed `lsm/socket_create` check per guest is `NOT_RUN` and not
    counted as PASS. Every remaining qualification row — bare host, standalone
    exhaustive egress matrix, standalone kill-responder edge matrix, real host
    containment, deep remote actions, Phase 2 posture, live
    Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host
    install/service/reload/deadman row and 24 h soak — is `NOT_RUN` on this
    candidate binary/object. It must not be tagged or published, production
    remains `NOT QUALIFIED`, and the historical rc.1, rc.2, rc.3, rc.5, rc.6 and
    rc.7 evidence remains immutable for its own artifacts and objects and does
    not transfer to rc.8. Earlier rc.8 builds and objects — including host-built
    candidate `a66ac5a5…`, loader-rejected `86608833…`, verifier-rejected
    `dcf413fb…` / object `1885a842…`, intermediate artifacts `b528f1b9…`,
    `4fb6df36…`, Wave-4 local binary `99fcaf4e…` / object `9dab3b20…`,
    `4b6ecf7b…` / object `8a420213…`, `eecf464b…` / object `17624b5d…` and
    verifier-failed object `9a94a653…` — are superseded and must not be paired
    with this frozen final artifact or object.
15. `0.1.0-rc.9` is the unpublished, untagged, unqualified source candidate
    carrying the P0/P1/P2 master-audit fixes, the OpenSSL-to-`rustls`/`ring`
    migration (no custom crypto), the Phase 1c fixed-verb broker boundary, and
    the phase-decomposed `warden_egress_pkt` implementation that fixes the
    kernel-7.0 verifier failure. Its final rebuilt embedded eBPF object is
    2,249,120 B, SHA-256
    `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
    `c05189a4cf75ef6d`, source digest
    `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
    program sections / 90 symbols / 75 logical programs (32 observational
    sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
    2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
    variants and 9 `fentry` trampolines). The unpublished, unqualified portable
    candidate binary built from this tree with Zig targeting glibc 2.34
    (highest required symbol `GLIBC_2.34`) is 11,158,400 B, SHA-256
    `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`; it is not tagged, packaged, published or recorded as a
    qualification artifact. This rebuilt object/binary has **not been
    requalified as a whole**. On the current Release Candidate 9 object the
    five guest-kernel rows were separately executed from scratch and all `PASS`
    (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total) with all 30 BPF-LSM
    hooks attached on each kernel and one explicit `NOT_RUN` containment-armed
    `lsm/socket_create` check per guest; the standalone egress matrix `PASS`
    (96/96) and the standalone kill-responder edge matrix `PASS` (49/49) on one
    Debian 12 guest (`evidence/rc9-kernel-matrix-v3/`; `TOTALS.txt` records
    `pass=1524 fail=4 blocked=0`), bounded to their own surfaces. The bare-host
    qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with
    host config unchanged on host kernel `7.0.0-15-generic`
    (`evidence/rc9-kernel-matrix-v3/bare-host-rc9/`). The clean-host
    installer/operator row `FAIL`ed its pre-reboot phase on a fresh disposable
    Debian 13 VM (`6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`)
    with 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot
    `NOT_RUN`) on four `systemctl reload` checks because the armed self-cgroup
    guard blocks systemd's reload helper cgroup attach (`status=219/CGROUP`;
    `evidence/rc9-kernel-matrix-v3/clean-host-rc9/`, `PRQ_05` §0.4.2,
    `PRQ_08` §12). The rebuilt object's `warden_egress_pkt` passed a kernel-7.0
    verifier-load diagnostic (`LOAD OK: warden_egress_pkt`, `processed 42774
    insns`; not a qualification row). Earlier rc.9 v2 bare-host attempts on the
    superseded rc.9 artifact/object are historical only (`PRQ_05` §0.5). Every
    remaining unexecuted privileged qualification row is `NOT_RUN`, and no rc.9
    tag, package, published artifact or qualification record is claimed. The frozen
    `0.1.0-rc.8` artifact/object row `034c7517…` / `de280808…` with its five
    guest-kernel rows remains evidence for that frozen historical
    artifact/object only and must not be carried forward.
16. `0.1.0-rc.10` is the unpublished, untagged, unqualified source candidate
    built once from the tree at `9068737` plus the rc.10 qualification harness
    changes (legacy-signature overrides removed from the rc.10 qualification
    drivers so default v2 enforcement is exercised). Its portable candidate
    binary is 11,155,672 B, SHA-256
    `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`,
    reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a
    c05189a4cf75ef6d)`; its embedded rebuilt object is unchanged from rc.9:
    2,249,120 B, SHA-256
    `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
    `c05189a4cf75ef6d`, source digest
    `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
    program sections / 90 symbols / 75 logical programs / 30 BPF-LSM hooks.
    Executed from scratch on this exact artifact/object: five guest-kernel rows
    `PASS` (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total) on Debian 12,
    Debian 13, Rocky Linux 9.9, Ubuntu 22.04 and Ubuntu 24.04; standalone egress
    matrix `PASS` (96/96) and standalone kill-responder edge matrix `PASS`
    (49/49) on Debian 13; bare-host row `PASS` (57 PASS / 0 FAIL / 0 BLOCKED /
    0 SKIPPED, host config unchanged, Debian 13 kernel `6.12.122+deb13-amd64`);
    clean-host installer/operator row `PASS` (84 PASS / 0 FAIL / 0 BLOCKED / 0
    SKIPPED; preboot 61 + postboot 23 across reboot boot IDs
    `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`)
    on a fresh disposable Debian 13 VM; reconciled
    `evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0
    blocked=0`. Preserved raw failed intermediate attempts (Ubuntu 22.04
    attempt 1 250/3/0; bare-host attempt 1 39/0/0 with `row_rc=32`; clean-host
    attempts 1–3) are excluded from PASS totals and retained with
    `AMENDMENT-001-harness-log-waits.md` and
    `AMENDMENT-002-cleanhost-journal-pipefail.md`; the fixes were
    qualification-harness-only and changed no artifact/object bytes. The rc.10
    qualification campaign executed Phase 1 live WardenCloud E2E (3/3 rc=0),
    Phase 2 containment (original 156 PASS / 0 FAIL / 4 BLOCKED, overall
    `PARTIAL`, retained; closeout `PASS` 163 PASS / 0 FAIL / 0 BLOCKED, cleanup
    `PASS`, 1 retained note via harness-only
    `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md`), Phase 3 remote actions
    (original 50 PASS / 1 BLOCKED, cleanup `PASS`, overall `PARTIAL`, retained;
    closeout `PASS` 51 PASS / 0 FAIL, cleanup `PASS` via harness-only
    `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`), focused Phase 2 posture/CIS
    (`AMENDMENT_6_POSTURE_CIS_LIVE.md`: failed timing attempt 1 preserved,
    final `PASS` 5/5), Wave-5 OS hardening and tracefs
    (`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`: `PASS` 27/27 on one
    disposable UEFI Debian 13 VM), and Phase 4 FPFN (141/141 units, 0 blocked,
    0 mismatch: detection raw attack TP 90 / FN 0; enforcement raw attack TP
    48 / FN 0; benign raw 39 units / adjudicated 33; informational A13 12
    units; harness passes are not official Phase 4 TP/FN/TN/FP evidence).
    These closeout rows are bounded to their recorded disposable Debian 13
    VM(s), local WardenCloud loopback fixture and loopback/one-kernel
    conditions; they are not bare-host, physical-hardware or
    production-endpoint qualification. Live production
    WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
    Phase 4 TP/FN/TN/FP adjudication and the 24 h real-environment
    false-positive/availability measurement remain `NOT_RUN` on the current
    Release Candidate 10 object. The 24 h synthetic soak
    (`docs/release/RC10_SOAK_PLAN.md`) completed **`FAIL`** on this exact
    artifact/object, solely on `soak.memory` (+27.4% against the unchanged
    ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail
    slope 478.28 KB/h; other 14 of 15 criteria `PASS`, 1,441 samples, actual
    86,499 s; run 2026-12-23T22:43:37Z to planned end 2026-12-24T22:44:14Z).
    Raw evidence is exported under
    `evidence/rc10-qualification-campaign/rc10-soak-24h/result/` (16 files,
    `SHA256SUMS.txt` verified; raw `RESULT.txt` retains the shared analyzer's
    stale legacy `=== RC.2 SOAK RESULT ===` header, unedited). No threshold,
    criterion, analyzer, tool, artifact/object or SBOM byte changed. The rc.10
    candidate is **frozen**, NOT FOR PUBLICATION and NOT QUALIFIED; rc.9 and
    earlier evidence remains historical for its own artifact/object and does
    not transfer.
17. `0.1.0-rc.10` closeout evidence under
    `evidence/rc10-qualification-campaign/` (amendments 4–7, closeout
    directories `phase2-containment-closeout/`,
    `phase3-remote-actions-closeout/`, `phase2-posture-cis-closeout/`,
    `wave5-os-hardening-tracefs-closeout/`, soak start
    `rc10-soak-24h/start/`, and completed soak result
    `rc10-soak-24h/result/`) was produced with harness-only changes and no
    artifact/object byte change; original raw failed/earlier attempts are
    preserved. The 24 h soak result is **`FAIL`** solely on `soak.memory`
    (+27.4% vs unchanged ≤25% bound; other 14 criteria `PASS`; raw
    `RESULT.txt` retains the legacy rc.2 header label and was not edited; full
    journal not committed). No threshold was changed and rc.10 is frozen.
    Production remains `NOT QUALIFIED`; no push, tag or publication has been
    performed.

18. `0.1.0-rc.11` is the unpublished, untagged, unqualified source candidate
    built from this working tree. Its rebuilt embedded eBPF object is
    2,239,312 B, SHA-256
    `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
    `83cad63398ba88b5`, source digest
    `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
    program sections / 90 symbols / 75 logical programs (32 observational
    sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
    2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
    variants and 9 `fentry` trampolines). It carries the Wave-19 fixes and
    hardening: systemd socket activation for the opt-in broker and
    privileged-identity daemons (`warden-bpf.socket`, `warden-priv.socket`),
    stack-allocated egress packet state passed to the noinline helpers,
    init-namespace TGID derivation from `NStgid` with fail-closed zero-identity
    guards, and pinned `rustls`/`ring` TLS with no custom crypto. The
    unpublished, unqualified portable candidate binary built once from this
    tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol
    `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no
    `libgcc_s`/`libssl`/`libcrypto` linkage) is 11,534,136 B, SHA-256
    `aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`,
    reporting `warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a
    83cad63398ba88b5)`; it is not tagged, packaged, published or recorded as a
    qualification artifact. **Every privileged qualification row is `NOT_RUN`
    on this exact rc.11 artifact/object**: five guest-kernel compatibility
    rows, standalone egress and kill-responder matrices, bare-host row,
    clean-host installer/operator row, qualification campaign Phases 1–4,
    live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
    official Phase 4 TP/FN/TN/FP adjudication, 24 h synthetic soak and 24 h
    real-environment false-positive/availability measurement. Historical
    rc.10, rc.9, rc.8 and earlier evidence — including the rc.10 completed
    24 h soak `FAIL` solely on `soak.memory` (+27.4% against the unchanged ≤25%
    bound) — applies only to its own prior artifact/object and does not
    transfer to rc.11. No rc.11 tag, package, published artifact or
    qualification record is claimed; production remains `NOT QUALIFIED`.

19. `0.1.0-rc.12` is the unpublished, untagged, unqualified source candidate
    built from this working tree. Its embedded eBPF object is unchanged from
    rc.11: 2,239,312 B, SHA-256
    `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
    `83cad63398ba88b5`, source digest
    `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
    program sections / 90 symbols / 75 logical programs (32 observational
    sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
    2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
    variants and 9 `fentry` trampolines). It keeps the Wave-19 fixes and adds
    the `ProcessIdentityEngine` tombstone-debt compaction fix in
    `src/process_identity.rs` (`compact_records_if_needed()` before tombstone
    churn forces the records HashMap to resize past its 8,192-record bound),
    addressing the root cause of the historical rc.10 24 h `soak.memory`
    growth (`FAIL` solely on `soak.memory`, +27.4% vs the unchanged ≤25%
    bound), with regression test
    `records_table_stays_bounded_under_eviction_churn`. The unpublished,
    unqualified portable candidate binary built once from this tree with Zig
    0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`;
    dynamically linked only to `libc.so.6` and `libm.so.6`; no
    `libgcc_s`/`libssl`/`libcrypto` linkage) is 11,535,288 B, SHA-256
    `c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`,
    reporting `warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a
    83cad63398ba88b5)`; it is not tagged, packaged, published or recorded as a
    qualification artifact. **Every privileged qualification row is `NOT_RUN`
    on this exact rc.12 artifact/object**, including the 24 h soak; the rc.12
    fixes invalidate prior qualification and require fresh evidence. Historical
    rc.11/rc.10/rc.9/rc.8 and earlier evidence — including the rc.10 completed
    24 h soak `FAIL` — applies only to its own prior artifact/object and does
    not transfer to rc.12. No rc.12 tag, package, published artifact or
    qualification record is claimed; production remains `NOT QUALIFIED`.

20. `0.1.0-rc.13` is the unpublished, untagged, unqualified source candidate
    built from this working tree. Its embedded eBPF object is unchanged from
    rc.12: 2,239,312 B, SHA-256
    `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
    `83cad63398ba88b5`, source digest
    `1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`; 84
    program sections / 90 symbols / 75 logical programs (32 observational
    sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
    2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
    variants and 9 `fentry` trampolines). It keeps the rc.12 Wave-19 fixes,
    hardening and the `ProcessIdentityEngine` tombstone-debt compaction fix in
    `src/process_identity.rs` (regression test
    `records_table_stays_bounded_under_eviction_churn`), and adds the
    professional one-command installer: root `install.sh` bootstrap with
    prerequisite checks (Linux/x86_64, glibc ≥ 2.34, kernel ≥ 5.14, BTF,
    cgroup v2, systemd, tools/disk/existing-install/SELinux/AppArmor),
    pinned-tarball SHA-256 verification before extraction, payload verification,
    interactive configuration choices with safe defaults (`balanced`,
    `observe`, bridge/heartbeat off, service not enabled or started),
    non-interactive flags, atomic configuration writes with verified backups
    and rollback, secret-safe prompts, and explicit `--enable-service` only;
    the inner `packaging/tarball/install.sh` preserves an existing
    configuration unless `--replace-config` is given with a verified backup and
    validates configuration with `warden --config-validate --strict` (never
    touching host runtime paths for validation). The unpublished, unqualified
    portable candidate binary built once from this tree with Zig 0.14.1
    targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically
    linked only to `libc.so.6` and `libm.so.6`; no
    `libgcc_s`/`libssl`/`libcrypto` linkage) is 11,535,288 B, SHA-256
    `3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`,
    reporting `warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a
    83cad63398ba88b5)`; it is not tagged, packaged, published or recorded as a
    qualification artifact. **Every privileged qualification row is `NOT_RUN`
    on this exact rc.13 artifact/object**, including the 24 h soak; the rc.13
    changes invalidate prior qualification and require fresh evidence.
    Historical rc.12/rc.11/rc.10/rc.9/rc.8 and earlier evidence — including the
    rc.10 completed 24 h soak `FAIL` solely on `soak.memory` (+27.4% against
    the unchanged ≤25% bound) — applies only to its own prior artifact/object
    and does not transfer to rc.13. No rc.13 tag, package, published artifact
    or qualification record is claimed; production remains `NOT QUALIFIED`.

21. `0.1.0-rc.14` is the unpublished, untagged, unqualified source candidate
    built from this working tree. Its embedded eBPF object is rebuilt for Linux
    5.14/5.15 and 6.8 verifier compatibility: 2,190,632 B, SHA-256
    `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`,
    FNV-1a `7cc7028511f5bce3`, source digest
    `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`;
    84 program sections / 90 symbols / 75 logical programs (32 observational
    sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
    2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
    variants and 9 `fentry` trampolines; 42 maps including per-CPU array
    `egress_pkt_scratch`). It adds verifier-compatible guard programs for
    5.14/5.15 and 6.8 (restored `guard_fd_inode` sentinel and
    `WARDEN_ACCESS_NO_EMIT`, guarded `warden_guard_file_ioctl`, flattened
    bounded `warden_netlink_msg_has_xdp` walk), the `privileged.xdp_cgroup`
    verifier-budget fix (canonical parsed tuple reloaded by the noinline
    observe/exact/LPM phases), the out-of-process plugin system
    (`src/plugins/`), and installer hardening; it keeps the rc.13 one-command
    installer, rc.12 Wave-19 fixes/hardening and the
    `ProcessIdentityEngine` tombstone-debt compaction fix in
    `src/process_identity.rs`. The unpublished, unqualified portable candidate
    binary built once from this tree with Zig 0.14.1 targeting glibc 2.34
    (highest required symbol `GLIBC_2.34`; dynamically linked only to
    `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage) is
    11,553,976 B, SHA-256
    `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`,
    reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a
    7cc7028511f5bce3)`; it is not tagged, packaged, published or recorded as a
    qualification artifact.

    **The 2026-12-31 qualification campaign and standalone rows on this exact
    artifact/object recorded:** the full five-kernel guest matrix PASSed 5/5
    (252 PASS / 0 FAIL / 0 BLOCKED per guest; 1,260 PASS / 0 FAIL / 0 BLOCKED
    total) in five fresh disposable VMs (all deleted after the run; no
    protected VM touched): Debian 12 (`6.1.0-60-amd64`), Debian 13
    (`6.12.122+deb13-amd64`), Rocky Linux 9.9 (`5.14.0-741.38.1.el9_9.x86_64`),
    Ubuntu 22.04 (`5.15.0-217-generic`) and Ubuntu 24.04
    (`6.8.0-163-generic`), each breakdown row 18 / egress 14 / inode_guard 16 /
    kill_responder 9 / lsm_hook 195 PASS + 1 explicit `NOT_RUN`
    containment-armed line, all harness rc=0; evidence
    `evidence/rc14-kernel-matrix-71248152/`. Standalone exhaustive egress
    PASSed 96/0/0 (`evidence/rc14-standalone-egress-deb13/`), standalone
    kill-responder edge matrix PASSed 49/0/0
    (`evidence/rc14-standalone-kill-responder-deb13/`), bare-host PASSed
    57/0/0/0 (`evidence/rc14-bare-host-rebuilt/`), clean-host PASSed 84/0/0/0
    across reboot (`evidence/rc14-clean-host-rebuilt/`), and the pre-registered
    synthetic 24 h soak PASSed all 15/15 criteria
    (`evidence/rc14-soak-24h-rebuilt/`; plan
    `docs/release/RC14_SOAK_PLAN_REBUILT.md` SHA-256
    `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242`
    unchanged). Campaign Phase 1 runtime PASSed 3/3, Phase 2 posture/CIS
    PASSed 5/5, Phase 3 remote actions PASSed 51/51, Wave-5 hardening PASSed
    28/28, and the Phase 4 bounded local harness PASSed smoke 47/47 and full
    141/141 (3 repeats, 0 blocked, 0 mismatches; official adjudication and
    external SENTINEL remain `NOT_RUN`).

    **Phase 2 containment is a genuine product `FAIL`** (`164 PASS / 2 FAIL /
    0 BLOCKED`, exit 1, 1 retained note, cleanup PASS;
    `evidence/rc14-qualification-campaign/phase2-containment/`):
    `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failed
    because an operator extra `lifeline_cidrs` egress destination returned
    `EPERM` instead of `OK` while containment was armed; ingress and cloud
    exact-tuple lifelines passed. Raw attempts 1–3 (missing `bpftool`,
    96/3/0, 157/7/0) and `AMENDMENT_PHASE2_CONTAINMENT.md` are preserved under
    `evidence/rc14-qualification-campaign/`. Fixing the behavior changes the
    artifact/object/source identity and requires full requalification. Live
    production WardenCloud/SENTINEL delivery, E-09 forced `map_full` insert
    refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h real-environment
    measurement, the explicit per-guest `lsm.socket_create.containment_armed_denied`
    check (5 total) and the standalone/bare-host thirty-hook matrix remain
    `NOT_RUN` on this artifact/object.

    The earlier five-kernel matrix on the superseded artifact `25208d21…` /
    object `aa3449fd…` failed overall (3 PASS / 2 FAIL; Debian 13 and Rocky
    Linux 9.9 failing solely on `privileged.xdp_cgroup` verifier
    `ENOSPC`/`StorageFull`) and is preserved without transfer at
    `evidence/rc14-kernel-matrix/`. The historical `8d7a2ddc…` 11,553,136-byte
    artifact's matrix PASS (`evidence/rc14-kernel-matrix-rebuilt/`), focused
    validation (`evidence/rc14-verifier-fix-validation/`) and aborted soak
    (`evidence/rc14-soak-24h-aborted/`, stopped at 42,300 s with RSS +50.0%)
    apply only to that superseded artifact and do not transfer. Historical
    rc.13/rc.12/rc.11/rc.10/rc.9/rc.8 and earlier evidence — including the
    rc.10 completed 24 h soak `FAIL` solely on `soak.memory` (+27.4% against
    the unchanged ≤25% bound) — applies only to its own prior artifact/object
    and does not transfer to rc.14. No rc.14 tag, package, published artifact
    or qualification record is claimed; production remains `NOT QUALIFIED`.

# WARDEN-PRQ-01 — Phase 5 Kernel / Distribution Compatibility Matrix

status=`NOT_QUALIFIED — Release Candidate 14 source candidate (unpublished, untagged, unqualified): current artifact 71248152… (11,553,976 bytes) embeds object 78e64fe5… (2,190,632 bytes); the 2026-12-31 qualification campaign on this artifact/object produced five-kernel guest matrix PASS 5/5 (252 PASS / 0 FAIL / 0 BLOCKED per guest; 1,260 / 0 / 0 total; evidence/rc14-kernel-matrix-71248152/), standalone exhaustive egress PASS 96/0/0, standalone kill-responder edge matrix PASS 49/0/0, bare-host PASS 57/0/0/0, clean-host PASS 84/0/0/0 across reboot, synthetic 24 h soak PASS 15/15 criteria (evidence/rc14-soak-24h-rebuilt/), Phase 1 runtime 3/3 PASS, Phase 2 posture/CIS 5/5 PASS, Phase 3 remote actions 51/51 PASS, Wave-5 28/28 PASS and Phase 4 bounded local harness 141/141 PASS; Phase 2 containment final result is FAIL (164 PASS / 2 FAIL / 0 BLOCKED) with genuine product failures contain.egress.tcp4_lifeline and contain.egress.tcp6_lifeline (operator extra lifeline_cidrs egress blocked); live production WardenCloud/SENTINEL delivery, official Phase 4 TP/FN/TN/FP adjudication, E-09 forced map_full live insert refusal, 24 h real-environment false-positive/availability measurement, the explicit per-guest containment-armed lsm.socket_create check and the standalone/bare-host thirty-hook matrix remain NOT_RUN on the current Release Candidate 14 artifact/object; production remains NOT QUALIFIED; historical 8d7a2ddc… (11,553,136 bytes) and all earlier rc.14/rc.13/rc.12/rc.11/rc.10/rc.9/rc.8 and earlier evidence applies only to its own artifacts/objects and does not transfer`

version warden 0.1.0-rc.14

artifact 71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2

The current candidate is `warden 0.1.0-rc.14`, an **unpublished, untagged and
unqualified** source candidate. Its embedded eBPF object is rebuilt for
verifier compatibility on Linux 5.14/5.15 and 6.8 and for the
`privileged.xdp_cgroup` verifier budget failure: 2,190,632 bytes, object
SHA-256
`78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
`7cc7028511f5bce3` (84 program sections / 90 program symbols: 75 logical
programs, 6 cross-kernel ABI variants, 9 `fentry` trampolines; 32 observational
sensors, 6 `fexit` volume counters, thirty BPF-LSM guarded-file/process-
hardening hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional
XDP shield; 42 maps). The rebuild adds a per-CPU array scratch map
(`egress_pkt_scratch`) so `warden_egress_pkt` parses once and the noinline
observe/exact/LPM phases reload one canonical packet tuple; existing map
names, keys and layouts are unchanged. Its `bpf/.built-from` source digest is
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`. The rc.14
working tree also adds verifier-compatible guard programs for Linux 5.14/5.15
and 6.8 (restored `guard_fd_inode` sequence-liveness sentinel and
`WARDEN_ACCESS_NO_EMIT` guard, guarded `warden_guard_file_ioctl` program, and a
flattened bounded single-walk `warden_netlink_msg_has_xdp`), the out-of-process
plugin system (`src/plugins/`: manifest validation, bounded protocol, host
supervisor, example plugins and webhook notifier) and installer hardening; it
keeps the rc.13 one-command installer, the rc.12 Wave-19 fixes and hardening,
and the `ProcessIdentityEngine` tombstone-debt compaction fix in
`src/process_identity.rs` (regression test
`records_table_stays_bounded_under_eviction_churn`). The current unpublished,
unqualified portable candidate binary built from this tree with Zig 0.14.1
targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked
only to `libc.so.6` and `libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto`
linkage) is `target/release/warden`, 11,553,976 bytes, SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, reporting
`warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`.
It is not tagged, packaged, published or recorded as a qualified release
artifact. The earlier `8d7a2ddc…` binary (11,553,136 bytes) is historical and
superseded; it embedded the same object and source digest but does not transfer
qualification to the current artifact.

The 2026-12-31 campaign, matrix, standalone, bare-host, clean-host and
synthetic soak rows executed on the current `71248152…` artifact / `78e64fe5…`
object are recorded in §1.2.3, §1.2.4 and §1.3. Phase 2 containment remains a
genuine product **`FAIL`**: `contain.egress.tcp4_lifeline` and
`contain.egress.tcp6_lifeline` failed because an operator extra `lifeline_cidrs`
egress destination was blocked while containment was armed (final `164 PASS /
2 FAIL / 0 BLOCKED`, exit 1; `evidence/rc14-qualification-campaign/phase2-containment/`;
raw attempts and amendments preserved). Fixing that behavior changes the
artifact/object/source digest and requires full requalification. The earlier
five-kernel guest matrix on the superseded rc.14 object `aa3449fd…` / artifact
`25208d21…` failed overall (3 PASS / 2 FAIL) and is preserved as historical
evidence in §1.2.1 and `evidence/rc14-kernel-matrix/`. The `8d7a2ddc…`
five-kernel matrix PASS is historical in §1.2.2 and
`evidence/rc14-kernel-matrix-rebuilt/`. Historical rc.13 (candidate artifact
`3e90970e…` and unchanged object `45d1cd2f…`), rc.12 (candidate artifact
`c71522d2…` and unchanged object `45d1cd2f…`), rc.11 (candidate artifact
`aff6aafa…` and unchanged object `45d1cd2f…`) candidates, rc.10 evidence
(including its five guest-kernel rows, standalone matrices, bare-host and
clean-host rows, campaign Phases 1–4 closeout and its completed 24 h soak
`FAIL` solely on `soak.memory`), frozen rc.9/rc.8 evidence and all earlier
evidence apply only to those historical artifacts/objects and must not be
carried forward as qualification of the current Release Candidate 14 object.

## 1. Release Candidate 14 current candidate (unpublished, untagged, unqualified; completed 2026-12-31 campaign with Phase 2 containment FAIL; production NOT QUALIFIED)

### 1.1 Identity and build boundary

| Item | State |
| :--- | :--- |
| Version | `0.1.0-rc.14` (unpublished, untagged source candidate; not a qualified release artifact) |
| Portable candidate binary | Current unpublished, unqualified portable candidate binary built from this tree with Zig 0.14.1 targeting glibc 2.34 (highest required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and `libm.so.6`; no `libgcc_s`/`libssl`/`libcrypto` linkage): `target/release/warden`, 11,553,976 bytes, SHA-256 `71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`; not tagged, packaged or published. The prior `8d7a2ddc…` 11,553,136-byte binary is historical and does not transfer |
| Embedded eBPF object | Verifier-fix rebuild for 5.14/5.15 and 6.8 compatibility and `warden_egress_pkt` verifier budget: 2,190,632 bytes, object SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3`; 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines); 42 maps including new per-CPU array `egress_pkt_scratch`; existing map names/keys/layouts unchanged |
| Provenance stamp | `bpf/.built-from` source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` |
| Source changes | Verifier-compatible guard programs for Linux 5.14/5.15 and 6.8 (restored `guard_fd_inode` sentinel + `WARDEN_ACCESS_NO_EMIT`, guarded `warden_guard_file_ioctl`, flattened bounded `warden_netlink_msg_has_xdp` walk), root-cause fix for `privileged.xdp_cgroup` verifier ENOSPC (per-CPU scratch tuple across `warden_egress_pkt` parse/observe/exact/LPM phases), out-of-process plugin system (`src/plugins/`), installer hardening; keeps rc.13 one-command installer, rc.12 Wave-19 fixes/hardening, `ProcessIdentityEngine` tombstone-debt compaction fix and the daemon RSS/soak work represented by the current candidate binary |
| Qualification artifact | None published or recorded as a qualified release artifact. The current `71248152…` artifact completed the 2026-12-31 local/disposable-VM campaign and synthetic soak with a genuine Phase 2 containment `FAIL` (two lifeline checks) and remaining `NOT_RUN` rows (§1.2, §1.2.3, §1.2.4); production remains **`NOT QUALIFIED`** |

The host default `cargo build --release --locked` build on this host still
requires `GLIBC_2.39`; it is a host-built local build only and is not the
recorded portable candidate artifact. The recorded candidate binary was built
once from the same tree with Zig 0.14.1 targeting `x86_64-linux-gnu.2.34`. This
is a build-provenance statement only, not qualification. Any artifact or object
change invalidates this rc.14 identity and requires all qualification evidence
to be rerun from scratch on the new pair.

### 1.2 Qualification rows on the current Release Candidate 14 artifact/object

| Row | Status | Boundary |
| :--- | :--- | :--- |
| Five guest-kernel rows (Debian 12, Debian 13, Rocky Linux 9.9 / 5.14, Ubuntu 22.04 / 5.15, Ubuntu 24.04 / 6.8) | `PASS` 5/5 rows (252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 PASS / 0 FAIL / 0 BLOCKED total) | Executed 2026-12-31 in five fresh disposable VMs (all deleted after the run; no protected VM touched) with the current testbins (§1.3.1): `guest_row.sh` 18, `phase6_privileged_validation.sh` 14, `inode_guard_live.sh` 16, `kill_responder_live.sh` 9 and `lsm_hook_matrix.py` 195 PASS + 1 explicit `NOT_RUN` containment-armed line per guest; all harness rc=0. Evidence `evidence/rc14-kernel-matrix-71248152/` (§1.2.3) |
| Phase 1 live WardenCloud E2E runtime tests | `PASS` 3/3, rc=0 | `live_cloud_e2e`, `live_cloud_freeze_thaw`, `phase2_posture_e2e` on one disposable Debian 13 VM against the local WardenCloud binary; `evidence/rc14-qualification-campaign/phase1-e2e/`. Local qualification runtime evidence only, not production delivery |
| Phase 2 containment (`contain_host` / `lift_containment`) | **`FAIL` 164 PASS / 2 FAIL / 0 BLOCKED**, exit 1, 1 retained note, cleanup PASS | Genuine product failures `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline`: operator extra `lifeline_cidrs` egress was blocked with `EPERM` during containment; ingress and cloud exact-tuple lifelines passed. Raw attempts 1–3 preserved under `evidence/rc14-qualification-campaign/phase2-containment-attempts/`; amendment `AMENDMENT_PHASE2_CONTAINMENT.md`; final evidence `phase2-containment/`. No assertion relaxed; fixing requires new artifact/object/source digest and full requalification |
| Phase 2 posture upload and CIS audit | `PASS` 5/5, cleanup PASS | One disposable Debian 13 VM and local WardenCloud fixture; `evidence/rc14-qualification-campaign/phase2-posture-cis/` |
| Phase 3 deep remote actions | `PASS` 51/51, cleanup PASS, rc=0 | Local WardenCloud loopback fixture on one disposable Debian 13 VM; raw attempts `phase3-remote-actions-attempts/` preserved (attempt 1 30 PASS / 21 FAIL, attempt 2 49 PASS / 2 FAIL), amendment `AMENDMENT_PHASE3_REMOTE_ACTIONS.md`; final `phase3-remote-actions/` |
| Wave-5 OS hardening + tracefs live | `PASS` 28/28, cleanup PASS, rc=0 | One disposable UEFI Debian 13 VM; raw attempt 1 25 PASS / 2 FAIL preserved at `wave5-hardening-attempt1/`, amendment `AMENDMENT_WAVE5_HARDENING.md`; final `wave5-hardening/`. Report-only attestation: Warden never enrolls keys, edits bootloaders/kernel command lines, writes IMA policy or changes dm-verity tables |
| Phase 4 bounded local FP/FN harness | `PASS` smoke 47/47 and full 141/141 (3 repeats; 0 blocked, 0 mismatches, cleanup/pins PASS, rc=0); official adjudication `NOT_RUN` | Full: detection 90 TP / 0 FN, adjudicated benign 33 TN / 0 FP, enforcement 48 TP / 0 FN, shadow allowed 24/24, A13 12/12; `evidence/rc14-qualification-campaign/phase4-fpfn-full/`, amendment `AMENDMENT_PHASE4_FPFN.md`; smoke attempt 1 preserved. Bounded harness evidence only; external SENTINEL and official Phase 4 TP/FN/TN/FP adjudication are `NOT_RUN` |
| Full cgroup egress test matrix | `PASS` guest-row 14/14 per guest (70 total); standalone exhaustive `PASS` 96/0/0 | Standalone on one disposable Debian 13 guest `6.12.122+deb13-amd64`, evidence `evidence/rc14-standalone-egress-deb13/`; guest-row `phase6_privileged_validation.sh` 14/14 per guest in `evidence/rc14-kernel-matrix-71248152/`. E-09 forced `map_full` insert remains `NOT_RUN`; not a host-wide firewall or soak claim |
| Armed kill responder matrix | `PASS` guest-row baseline 9/9 per guest (45 total), bare-host baseline 9/9, standalone edge matrix `PASS` 49/0/0 | Standalone edge matrix on one disposable Debian 13 guest `6.12.122+deb13-amd64`, evidence `evidence/rc14-standalone-kill-responder-deb13/`; PID-reuse, self/init and unproven/unverifiable identity branches remain unit-test-only; bare-host standalone edge matrix `NOT_RUN` |
| Bare-host qualification row | `PASS` 57/0/0/0, host config unchanged | One fresh disposable Debian 13 VM `w-rc14-bare-deb13` on kernel `6.12.122+deb13-amd64`; evidence `evidence/rc14-bare-host-rebuilt/`. The 57-check row does not include the thirty-hook LSM matrix |
| Clean-host install/service/reload/deadman row | `PASS` 84/0/0/0 (preboot 61 + postboot 23) across reboot | One fresh disposable Debian 13 VM; boot IDs `4e657301-c4fe-4e59-bc72-4505b9f1cc03` → `02ec36bb-7ec9-4021-aab1-a731c8bb664c`; evidence `evidence/rc14-clean-host-rebuilt/` |
| Per-hook BPF-LSM armed matrix (thirty hooks) | Guest-row matrix `PASS` 195 per guest + 1 explicit `NOT_RUN` containment-armed line per guest (975 PASS total); standalone/bare-host matrix `NOT_RUN` | `lsm_hook_matrix.py` ran in all five guest rows (all 30 hooks attached; explicit `lsm.socket_create.containment_armed_denied` remains `NOT_RUN` per guest and is not counted as PASS; `evidence/rc14-kernel-matrix-71248152/`); no standalone or bare-host thirty-hook matrix has been run |
| Canonical 24 h synthetic soak | `PASS` all 15/15 criteria | Pre-registered plan `docs/release/RC14_SOAK_PLAN_REBUILT.md` SHA-256 `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242` unchanged; one disposable Debian 13 VM `w-rc14-soak-rebuilt-deb13`; evidence `evidence/rc14-soak-24h-rebuilt/` and `docs/release/RC14_SOAK_RESULT.md`. Synthetic local sink only; not real-environment measurement or qualification |
| Live production WardenCloud/SENTINEL delivery | `NOT_RUN` / `BLOCKED` | No authorized production endpoint, tenant, credentials, CA, egress permission or test-data permission; local loopback fixture runs are not production delivery |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` | Not executed on the rc.14 object; blocked by shipped capacity guards; requires a different object or injected diagnostic outside frozen paths |
| Official Phase 4 TP/FN/TN/FP adjudication | `NOT_RUN` / unresolved | No independent adjudication workflow, rule, credentials or evidence-class authorization exists; bounded local harness counts are not official TP/FN/TN/FP evidence |
| 24 h real-environment false-positive/availability measurement | `NOT_RUN` | No real-environment target, deployment or credentials supplied beyond the synthetic soak |
| Tracefs grant long-duration exposure | `NOT_RUN` | Wave-5 verified the grant lifecycle on one disposable VM; no long-duration exposure/soak measurement of tracefs group access |

`NOT_RUN`, `BLOCKED`, `SKIP`, `PARTIAL`, `ABORTED` and `FAIL` are never counted
as `PASS`. Historical Release Candidate 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2,
1 and Beta 2 records below are retained as historical evidence for their own
artifacts/objects only and do not transfer to rc.14.

### 1.2.1 Superseded Release Candidate 14 object/artifact five-kernel guest matrix (executed 2026-12-29; FAIL overall; preserved record)

This record belongs to the **superseded** rc.14 object `aa3449fd…` / artifact
`25208d21…` from before the verifier-budget fix and is not qualification of
the current rebuilt object `78e64fe5…` / artifact `8d7a2ddc…`. It is preserved
unchanged as raw historical evidence.

Executed on the then-current rc.14 artifact `25208d21…` / object `aa3449fd…` in
five fresh disposable VMs (one row per guest; all five disposable VMs were
deleted after the run; no protected VM was touched; no rerun was attempted).
Each row ran `guest_row.sh`, `phase6_privileged_validation.sh` (14 checks),
`inode_guard_live.sh` (16), `kill_responder_live.sh` (9) and
`lsm_hook_matrix.py` (195 PASS + 1 explicit `NOT_RUN` per guest). Evidence:
`evidence/rc14-kernel-matrix/` (`ARTIFACT.txt`, `TESTBINS.txt`, `TOTALS.txt`,
and per-guest `ENVIRONMENT.txt`, `GUEST-CONFIG.txt`, `ROW.txt`, `RESULT.txt`,
`rc.txt` and harness logs).

| Guest | Kernel | Active LSM | Verdict | Breakdown | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Debian 12 | `6.1.0-59-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix/w-rc14m-deb12/` |
| Debian 13 | `6.12.122+deb13-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` | `FAIL` 251 / 1 FAIL / 0 BLOCKED | row 17 PASS + 1 FAIL (`privileged.xdp_cgroup`), egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; `row_rc=1`, other rc=0 | `evidence/rc14-kernel-matrix/w-rc14m-deb13/` (raw failure `xdp_cgroup_privileged.out` preserved) |
| Rocky Linux 9.9 | `5.14.0-741.38.1.el9_9.x86_64` | `lockdown,capability,landlock,yama,selinux,bpf` | `FAIL` 251 / 1 FAIL / 0 BLOCKED | row 17 PASS + 1 FAIL (`privileged.xdp_cgroup`), egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; `row_rc=1`, other rc=0 | `evidence/rc14-kernel-matrix/w-rc14m-rocky9/` (full raw failure `xdp_cgroup_privileged.out` preserved) |
| Ubuntu 22.04 | `5.15.0-217-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix/w-rc14m-ubu22/` |
| Ubuntu 24.04 | `6.8.0-163-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix/w-rc14m-ubu24/` |

Both failures are the same diagnostic: `privileged.xdp_cgroup`
(`xdp_drv_attaches_to_veth_and_cgroup_skb_attaches_to_isolated_cgroup`)
panicked at `tests/xdp_cgroup_privileged.rs:120` while loading
`warden_egress_pkt`, with verifier `ENOSPC`/`StorageFull` (`LoadError
io_error Os code 28 StorageFull "No space left on device"`). The Rocky raw
verifier log ends `processed 1000001 insns (limit 1000000)
max_states_per_insn 42 total_states 10879 peak_states 8978 mark_read 955`;
the Debian 13 raw capture is truncated mid-verifier-log by the capture
pipeline with the `ENOSPC` headline preserved. The runner's exact summary is
`evidence/rc14-kernel-matrix/TOTALS.txt`: `pass=1258 fail=2 blocked=0`, overall
`FAIL`. No assertion was weakened and no rerun was attempted. On Ubuntu
22.04/24.04 the guests required adding `bpf` to the GRUB `lsm=` list and
rebooting (`CONFIG_BPF_LSM=y`, default LSM list omitted `bpf`) plus `gcc`,
`libc6-dev`, `util-linux` and `iproute2`; each guest's `ENVIRONMENT.txt`
records this setup.

### 1.2.2 Historical `8d7a2ddc…` Release Candidate 14 artifact five-kernel guest matrix (executed 2026-12-29; PASS 5/5; superseded; does not transfer)

This historical matrix was executed on the superseded rc.14 artifact
`8d7a2ddc…` / object `78e64fe5…` (artifact SHA-256
`8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d`, object
SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`)
in five fresh disposable VMs, one guest at a time. The object/source tree is
unchanged, but the artifact bytes are superseded by `71248152…`; this record
is historical and does not transfer to the current artifact (§1.2.3). All four portable privileged
testbins were rebuilt from this tree with Zig 0.14.1 targeting glibc 2.34 and
staged in `target/rc14-fix-portable-testbin/` (§1.3.1). Each row ran
`guest_row.sh`, `phase6_privileged_validation.sh` (14 checks),
`inode_guard_live.sh` (16), `kill_responder_live.sh` (9) and
`lsm_hook_matrix.py` (195 PASS + 1 explicit `NOT_RUN` containment-armed line).
Every disposable VM was deleted after its row; all five disposable VMs were
deleted after the run; no protected VM was touched. Evidence:
`evidence/rc14-kernel-matrix-rebuilt/` (`ARTIFACT.txt`, `TESTBINS.txt`,
`TOTALS.txt`, and per-guest `ENVIRONMENT.txt`, `GUEST-CONFIG.txt`, `ROW.txt`,
`RESULT.txt`, `rc.txt` and harness logs).

| Guest | Kernel | Active LSM | Verdict | Breakdown | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Debian 12 | `6.1.0-59-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-rebuilt/w-rc14r-deb12/` |
| Debian 13 | `6.12.122+deb13-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-rebuilt/w-rc14r-deb13/` |
| Rocky Linux 9.9 | `5.14.0-741.38.1.el9_9.x86_64` | `lockdown,capability,landlock,yama,selinux,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-rebuilt/w-rc14r-rocky9/` |
| Ubuntu 22.04 | `5.15.0-217-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-rebuilt/w-rc14r-ubu22/` |
| Ubuntu 24.04 | `6.8.0-163-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-rebuilt/w-rc14r-ubu24/` |

The runner's exact summary is `evidence/rc14-kernel-matrix-rebuilt/TOTALS.txt`:
`pass=1260 fail=0 blocked=0` (five rows × 252 PASS; the explicit `NOT_RUN`
containment-armed line in each guest's `lsm_hook_matrix.py` run is not counted
as PASS). Guest image fingerprints: Debian bookworm `34ee07cc954f`, Debian
trixie `1d21d5842992`, Rocky Linux 9 `f1de0aa6aaa0`, Ubuntu jammy
`3232607404e1`, Ubuntu noble `b0a977cdaf12`; all guests ran with 2 vCPU / 1536
MiB RAM under profile `rc11-qual`. Setup recorded in each guest's
`ENVIRONMENT.txt`: Debian 12 and 13 had `lsm=bpf` active by default; Rocky Linux
9.9 was created with `incus init` + `incus config device add ... agent disk
source=agent:config`, had `lsm=bpf` active by default, and installed `gcc`,
`glibc-devel`, `util-linux`, `iproute` and `python3`; Ubuntu 22.04 and 24.04 had
`CONFIG_BPF_LSM=y` but omitted `bpf` from the default LSM list, so
`lsm=lockdown,capability,landlock,yama,apparmor,bpf` was added to
`GRUB_CMDLINE_LINUX_DEFAULT`, `grub.cfg` regenerated and the VM rebooted, plus
`gcc`, `libc6-dev`, `util-linux`, `iproute2` and `python3` installed. The
standalone exhaustive egress matrix, standalone kill-responder edge matrix,
bare-host row and clean-host row remain `NOT_RUN` on this artifact/object.

### 1.2.3 Current `71248152…` Release Candidate 14 artifact five-kernel guest matrix (executed 2026-12-31; PASS 5/5)

Executed on the current rc.14 artifact `71248152…` / object `78e64fe5…`
(artifact SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`, object
SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`)
in five fresh disposable VMs, one guest at a time, all deleted after the run;
no protected VM was touched. Each row ran `guest_row.sh`, `phase6_privileged_validation.sh`
(14 checks), `inode_guard_live.sh` (16), `kill_responder_live.sh` (9) and
`lsm_hook_matrix.py` (195 PASS + 1 explicit `NOT_RUN` containment-armed line)
using the current testbins in §1.3.1. Evidence:
`evidence/rc14-kernel-matrix-71248152/` (`ARTIFACT.txt`, `TESTBINS.txt`,
`HARNESSES.sha256`, `NOT_RUN.txt`, `TOTALS.txt`, and per-guest
`ENVIRONMENT.txt`, `GUEST-CONFIG.txt`, `ROW.txt`, `RESULT.txt`, `rc.txt` and
harness logs). An earlier attempt on a pin mismatch is preserved at
`evidence/rc14-kernel-matrix-71248152-attempt1-pin-mismatch/` and is not
counted.

| Guest | Kernel | Active LSM | Verdict | Breakdown | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Debian 12 | `6.1.0-60-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-71248152/w-rc14q-deb12/` |
| Debian 13 | `6.12.122+deb13-amd64` | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-71248152/w-rc14q-deb13/` |
| Rocky Linux 9.9 | `5.14.0-741.38.1.el9_9.x86_64` | `lockdown,capability,landlock,yama,selinux,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-71248152/w-rc14q-rocky9/` |
| Ubuntu 22.04 | `5.15.0-217-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-71248152/w-rc14q-ubu22/` |
| Ubuntu 24.04 | `6.8.0-163-generic` | `lockdown,capability,landlock,yama,apparmor,bpf` | `PASS` 252 / 0 FAIL / 0 BLOCKED | row 18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 `NOT_RUN`; all harness rc=0 | `evidence/rc14-kernel-matrix-71248152/w-rc14q-ubu24/` |

`evidence/rc14-kernel-matrix-71248152/TOTALS.txt` records
`pass=1260 fail=0 blocked=0`. The explicit `NOT_RUN` line in every guest is
`lsm.socket_create.containment_armed_denied` (`CFG_CONTAINMENT_ARM is set only
through the signed containment control path; not engaged by this local
harness`), recorded in `NOT_RUN.txt` (1 per guest, 5 total) and never counted
as PASS.

### 1.2.4 Current `71248152…` campaign, standalone, bare-host, clean-host and soak evidence (2026-12-31)

All rows below were executed on the current artifact/object, in fresh
disposable VMs deleted after evidence export; no protected VM was touched.

| Evidence row | Result | Location / notes |
| :--- | :--- | :--- |
| Phase 1 runtime E2E | `PASS` 3/3, rc=0 | `evidence/rc14-qualification-campaign/phase1-e2e/`; `live_cloud_e2e`, `live_cloud_freeze_thaw`, `phase2_posture_e2e` against local WardenCloud binary (`43535c9f…`, unchanged) |
| Phase 2 containment | **`FAIL` 164 PASS / 2 FAIL / 0 BLOCKED**, exit 1, 1 retained note, cleanup PASS | `evidence/rc14-qualification-campaign/phase2-containment/`; genuine product failures `contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` (extra `lifeline_cidrs` egress `EPERM` while contained); attempts 1 (BLOCKED missing bpftool), 2 (96/3/0), 3 (157/7/0) and final preserved under `phase2-containment-attempts/`; amendment `AMENDMENT_PHASE2_CONTAINMENT.md` |
| Phase 2 posture / CIS | `PASS` 5/5, cleanup PASS | `evidence/rc14-qualification-campaign/phase2-posture-cis/` |
| Phase 3 remote actions | `PASS` 51/51, cleanup PASS, rc=0 | `evidence/rc14-qualification-campaign/phase3-remote-actions/`; raw attempts preserved under `phase3-remote-actions-attempts/`; amendment `AMENDMENT_PHASE3_REMOTE_ACTIONS.md` |
| Wave-5 hardening / tracefs | `PASS` 28/28, cleanup PASS, rc=0 | `evidence/rc14-qualification-campaign/wave5-hardening/`; attempt 1 (25 PASS / 2 FAIL) preserved; amendment `AMENDMENT_WAVE5_HARDENING.md` |
| Phase 4 bounded local FP/FN | Smoke `PASS` 47/47; full `PASS` 141/141 (3 repeats), 0 blocked, 0 mismatches, cleanup/pins PASS, rc=0 | `evidence/rc14-qualification-campaign/phase4-fpfn-full/`; detection 90 TP / 0 FN, adjudicated benign 33 TN / 0 FP, enforcement 48 TP / 0 FN, shadow allowed 24/24, A13 12/12 (18 journal events, 0 sink events); smoke attempt 1 preserved; amendment `AMENDMENT_PHASE4_FPFN.md`; official adjudication and external SENTINEL `NOT_RUN` |
| Standalone exhaustive egress | `PASS` 96 / 0 FAIL / 0 BLOCKED | `evidence/rc14-standalone-egress-deb13/` on Debian 13 `6.12.122+deb13-amd64` |
| Standalone kill-responder edge matrix | `PASS` 49 / 0 FAIL / 0 BLOCKED | `evidence/rc14-standalone-kill-responder-deb13/` on Debian 13 `6.12.122+deb13-amd64` |
| Bare-host row | `PASS` 57 / 0 FAIL / 0 BLOCKED / 0 SKIPPED, host config unchanged | `evidence/rc14-bare-host-rebuilt/`; disposable Debian 13 VM `w-rc14-bare-deb13`, kernel `6.12.122+deb13-amd64`; no thirty-hook LSM matrix in this row |
| Clean-host installer/operator row | `PASS` 84 / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23) across reboot | `evidence/rc14-clean-host-rebuilt/`; boot IDs `4e657301-c4fe-4e59-bc72-4505b9f1cc03` → `02ec36bb-7ec9-4021-aab1-a731c8bb664c` |
| Synthetic 24 h soak | `PASS` all 15/15 criteria | `evidence/rc14-soak-24h-rebuilt/` and `docs/release/RC14_SOAK_RESULT.md`; plan hash `8acfbbab…` unchanged; 1,441 samples, actual 86,442 s, 319,193/319,193 delivered, 0 LOST, memory +6.0% final (max +18.03%) |
| Historical `8d7a2ddc…` soak | `ABORTED` before completion (not PASS/FAIL qualification) | `evidence/rc14-soak-24h-aborted/STOP_NOTE.md`; stopped at 42,300 s with RSS +50.0% vs ≤25% bound; applies only to superseded artifact |

### 1.3 Qualification harness and soak state for current Release Candidate 14 artifact/object (2026-12-31)

Current matrix, standalone, bare-host, clean-host, campaign and soak evidence
was produced on the current `71248152…` artifact / `78e64fe5…` object. The
tracked scripts do not all pin the current artifact in their committed
defaults: `run_guest_matrix.sh`, `egress_matrix_live.py`,
`kill_responder_matrix_live.py` and `containment_live.py` still carry the
historical `8d7a2ddc…` default; `lsm_hook_matrix.py` has a working-tree
(uncommitted) update to `71248152…`; `scripts/soak/run-soak.sh` pins
`71248152…`. Current evidence records the exact harness/script hashes used
(`evidence/rc14-kernel-matrix-71248152/HARNESSES.sha256`; campaign
`DRIVER.sha256` files; standalone `run.log` identity checks). This is a
truthful reproducibility boundary, not a claim that all tracked defaults were
committed at `71248152…`.

| Harness / document | Release Candidate 14 pin / execution state |
| :--- | :--- |
| `scripts/qualification/run_guest_matrix.sh` | Tracked default still requires historical `8d7a2ddc…` / object `78e64fe5…`; not used as-is for the current matrix |
| `scripts/qualification/run_guest_matrix_rc14_rebuilt.sh` | Untracked wrapper pinned to `71248152…` / object `78e64fe5…`; SHA-256 `d6e8161cbb8f96eff816f99ce8d4bbf88eecdc7d5debf0b04d4d27fbdf9a746d`; executed the five-guest matrix PASS 5/5 (`evidence/rc14-kernel-matrix-71248152/HARNESSES.sha256`) |
| `scripts/qualification/guest_row.sh` | Expects SHA/object/version passed by orchestrator; SHA-256 `4ad243a2…`; executed in all five current guest rows (18 PASS each) and bare-host row |
| `scripts/qualification/lsm_hook_matrix.py` | Working-tree (unstaged) update sets `EXPECTED_SHA` to `71248152…`; SHA-256 `611721ee9aececb835950b9434000b3fc9e927bd57bc6bd667da3b4096b324f2`; executed in all five current guest rows (195 PASS + 1 explicit `NOT_RUN` per guest; `evidence/rc14-kernel-matrix-71248152/HARNESSES.sha256`); standalone/bare-host thirty-hook matrix `NOT_RUN` |
| `scripts/qualification/egress_matrix_live.py` | Tracked `EXPECTED_SHA` default remains historical `8d7a2ddc…`; standalone egress evidence run recorded expected/got `71248152…` (`evidence/rc14-standalone-egress-deb13/run.log`, `summary.txt`: 96 PASS / 0 FAIL / 0 BLOCKED); guest-row armed egress 14/14 per guest |
| `scripts/qualification/kill_responder_matrix_live.py` | Tracked `EXPECTED_SHA` default remains historical `8d7a2ddc…`; standalone kill-responder evidence run recorded expected/got `71248152…` (`evidence/rc14-standalone-kill-responder-deb13/run.log`, `summary.txt`: 49 PASS / 0 FAIL / 0 BLOCKED); guest-row baseline 9/9 per guest |
| `scripts/qualification/containment_live.py` | Tracked `EXPECTED_WARDEN_SHA` default remains historical `8d7a2ddc…`; campaign used evidence driver copy `evidence/rc14-qualification-campaign/drivers/containment_live.py` pinned to `71248152…` (SHA-256 `ddfeb985e98b3f762abc134a5bf018d650d4f7d205b1947bd41a0588231f5dfb`, matching `phase2-containment/DRIVER.sha256`); final containment run **`FAIL` 164/2/0** |
| `scripts/qualification/phase2_posture_live.py`, `phase3_remote_actions.py`, `wave5_hardening_live.py`, `phase4_fpfn.py` | Evidence driver copies in `evidence/rc14-qualification-campaign/drivers/` pinned to `71248152…` (SHA-256 `12da4a4c…`, `fc40a8d2…`, `842f39ed…`, `2e7a78ab…` respectively, matching each `DRIVER.sha256`/amendment); executed PASS as recorded in §1.2.4 |
| `scripts/qualification/inode_guard_live.sh`, `kill_responder_live.sh`, `scripts/phase6_privileged_validation.sh` | Historical bounded-wait/identity comments retained; executed in all five current guest rows (16/16, 9/9, 14/14 PASS each; `HARNESSES.sha256`) and bare-host row |
| `scripts/qualification/run_bare_host_rc14.sh` | Untracked wrapper pinned to `71248152…` / object `78e64fe5…`; executed bare-host 57/0/0/0 (`evidence/rc14-bare-host-rebuilt/`) |
| `scripts/qualification/run_bare_host_rc13.sh` / `run_bare_host_rc12.sh` | Historical rc.13/rc.12 wrappers retained unchanged; not used for rc.14 |
| `scripts/soak/run-soak.sh` | `EXPECTED_SHA` pinned to `71248152…`; executed synthetic 24 h soak PASS 15/15 (evidence `evidence/rc14-soak-24h-rebuilt/`) |
| `docs/release/RC14_SOAK_PLAN_REBUILT.md` | Pre-registered plan for `71248152…`, SHA-256 `8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242`, unchanged; see outcome `docs/release/RC14_SOAK_RESULT.md` |
| `docs/release/RC14_SOAK_PLAN.md` | Historical plan for superseded `8d7a2ddc…`; its attempted soak `ABORTED` and is preserved under `evidence/rc14-soak-24h-aborted/`; not used for current soak |
| `docs/release/qualification-prep/` | Preparation package updated to current rc.14 identity; the four blocked items (production delivery, E-09, official Phase 4 adjudication, real-environment measurement) remain `NOT_RUN`/unresolved; historical statements retained as historical only |
| Privileged test binaries | Current testbins (§1.3.1) staged for the five guest rows and bare-host row; historical `8d7a2ddc…` testbins remain in `evidence/rc14-kernel-matrix-rebuilt/TESTBINS.txt` only |

#### 1.3.1 Current Release Candidate 14 privileged test binaries used for the guest and bare-host rows

| Binary | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `freeze_thaw_privileged` | 908,280 | `6b2f2bd61046f32311a05b6f380c476c1ea11d9f32d7c6bf1bd938c44b79ccde` |
| `preopened_fd_guard` | 3,902,456 | `10acce2269680c6b5033276d088b2db4abde7503c991ce31a3e3a7bf9514af29` |
| `rc2_network_and_lsm_matrix` | 2,407,040 | `a9d6811da71038f11c2592088ae6f5e9944b05d9896ce5b59d57cbc10585e95c` |
| `xdp_cgroup_privileged` | 3,514,504 | `96bc7c96c9722ca8049eae74665a258e7d30c6fa08662257c4f5a252ed4e8be3` |

## 1.4 Historical Release Candidate 13 record (2026-12-28; superseded; every row NOT_RUN)

This rc.13 record is historical only. The rc.13 candidate was `warden
0.1.0-rc.13` (unpublished, untagged, unqualified); its embedded object was
2,239,312 bytes, object SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` (unchanged
from rc.12). Its unpublished, unqualified portable candidate binary was
`target/release/warden`, 11,535,288 bytes, SHA-256
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, reporting
`warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.
It kept the rc.12 Wave-19 fixes, hardening and `ProcessIdentityEngine`
tombstone-compaction fix, and added the professional one-command installer
(root `install.sh` bootstrap and hardened inner `packaging/tarball/install.sh`).
Every privileged qualification row on the rc.13 artifact/object was `NOT_RUN`;
no rc.13 qualification campaign or soak was started. Its qualification harnesses
and `scripts/soak/run-soak.sh` were repinned to the rc.13 artifact
`3e90970e…`, its bare-host wrapper was
`scripts/qualification/run_bare_host_rc13.sh`, and its soak pre-registration was
`docs/release/RC13_SOAK_PLAN.md`, all retained unchanged as historical records.
Its four staged test binaries in `target/rc13-portable-testbin/` were
`preopened_fd_guard` 3,955,000 bytes
`13946e11d00864c34fe0f60c923bee6fd717b8479701ec878b1fedc970fa2beb`,
`xdp_cgroup_privileged` 3,563,176 bytes
`95d0b5490d8e2dd211b27c35fda7aac5e0be47cbe0f6484567c5f2e3f6b0b69a`,
`rc2_network_and_lsm_matrix` 2,407,000 bytes
`cce5736c646c03557d6cf38cd7445bbd069a4b002432020a1b40c10236fe984f` and
`freeze_thaw_privileged` 908,280 bytes
`b872005601730c351814ccf5c5c6d7dd916da61eb80831b3c9348767ff06cfc2`.

## 1.5 Historical Release Candidate 12 record (2026-12-28; superseded; every row NOT_RUN)

This rc.12 record is historical only. The rc.12 candidate was `warden
0.1.0-rc.12` (unpublished, untagged, unqualified); its embedded object was
2,239,312 bytes, object SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`. It
carried the `ProcessIdentityEngine` tombstone-debt compaction fix addressing
the root cause of the historical rc.10 24 h `soak.memory` growth. Its
unpublished, unqualified portable candidate binary was `target/release/warden`,
11,535,288 bytes, SHA-256
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`, reporting
`warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.
Every privileged qualification row on the rc.12 artifact/object was `NOT_RUN`;
no rc.12 qualification campaign or soak was started. Its four staged test
binaries in `target/rc12-portable-testbin/` were `preopened_fd_guard`
3,955,000 bytes
`e95ded2b26304a9705ca53fbe889f302fdb11af1a2353f3ac005cf3a3bfb6065`,
`xdp_cgroup_privileged` 3,563,176 bytes
`8507b55473673c3c5cd35bc5c16b09531c07e608fe3c33121ef1f07c9aa5d975`,
`rc2_network_and_lsm_matrix` 2,407,000 bytes
`43d182a524dec059e4ac9a1eb4eb0eea27e316b654d3732606aa716bf9b05a99` and
`freeze_thaw_privileged` 908,280 bytes
`3394b0ed420ad76efec4051710529bd32592d25a26d285e7f508a799db401fb1`; its
soak pre-registration was `docs/release/RC12_SOAK_PLAN.md` and its bare-host
wrapper `scripts/qualification/run_bare_host_rc12.sh`, both retained unchanged.

## 1.6 Historical Release Candidate 11 record (2026-12-26; superseded 2026-12-28; every row NOT_RUN)

This rc.11 record is historical only. The rc.11 candidate was `warden
0.1.0-rc.11` (unpublished, untagged, unqualified); its embedded object was
2,239,312 bytes, object SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`, source digest
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6`. Its
unpublished, unqualified portable candidate binary was `target/release/warden`,
11,534,136 bytes, SHA-256
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`, reporting
`warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`.
Every privileged qualification row on the rc.11 artifact/object was `NOT_RUN`
(five guest-kernel rows; standalone egress and kill-responder matrices;
thirty-hook BPF-LSM matrix; bare-host row; clean-host installer/operator row;
campaign Phases 1–4; live production WardenCloud/SENTINEL delivery; E-09
forced `map_full` live insert refusal; official Phase 4 TP/FN/TN/FP
adjudication; 24 h synthetic soak; 24 h real-environment
false-positive/availability measurement). Its four staged test binaries in
`target/rc11-portable-testbin/` were `preopened_fd_guard` 3,955,000 bytes
`e2f46bf30c24b59c1500f9eb072fefe0175456653433a2507c47db45d6954be1`,
`xdp_cgroup_privileged` 3,563,176 bytes
`2d680f67a0ac946b1c73b5a8fd575961fe55605fe23361e969d64f80ee480c6b`,
`rc2_network_and_lsm_matrix` 2,404,568 bytes
`b1a9151966d47d4ac11811d4669a373742d58c843394242364a5a6376430168b` and
`freeze_thaw_privileged` 908,280 bytes
`8fdd659b6d51066205fe4c43e2f40fc3aa4f2222d209d0c46743afa3e4552a4e`; its
soak pre-registration was `docs/release/RC11_SOAK_PLAN.md` and its bare-host
wrapper `scripts/qualification/run_bare_host_rc11.sh`, both retained unchanged.

## 2. Historical Release Candidate 10 matrix (frozen record; superseded by Release Candidate 11, unpublished, unqualified; five guest rows, standalone egress/kill-responder, bare-host and clean-host PASS; campaign closeout under amendments 4–7 with bounded PASS rows; 24 h soak FAIL on `soak.memory` only; production/Phase 4/real-env rows NOT_RUN)

### 0.1 Identity and build boundary

| Item | State |
| :--- | :--- |
| Version | `0.1.0-rc.10` (unpublished, untagged source candidate; not a qualification artifact) |
| Portable candidate binary | Unpublished, unqualified build once from this tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`): `target/release/warden`, 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, reporting `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; no `libssl`/`libcrypto` linkage; not tagged, packaged or published |
| Embedded eBPF object | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines) |
| Provenance stamp | `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; object bytes unchanged from rc.9 |
| Source changes | Product fixes at `9068737` (quarantine path, network verdict filtering, crypto boundary); legacy-signature overrides removed from rc.10 qualification drivers so default v2 enforcement is exercised; qualification-harness-only edits otherwise |
| Qualification artifact | None recorded. This unpublished candidate binary/object has not been qualified. Executed on this exact artifact/object: five guest-kernel rows (`PASS` 253/0/0 each; 1,265 total); standalone egress matrix (`PASS` 96/96) and standalone kill-responder edge matrix (`PASS` 49/49) on Debian 13; bare-host row (`PASS` 57/0/0/0, host config unchanged); clean-host installer/operator row (`PASS` 84/0/0, preboot 61 + postboot 23); qualification campaign Phase 1 E2E (3/3 rc=0), Phase 2 containment final (`PASS` 163/0/0, cleanup PASS, 1 retained note; original 156/0/4 `PARTIAL` retained), Phase 3 remote actions final (`PASS` 51/0, cleanup PASS; original 50/1 `PARTIAL` retained), focused posture/CIS (`PASS` 5/5, cleanup PASS; failed attempt 1 timing preserved), Wave-5 OS hardening/tracefs (`PASS` 27/27, cleanup PASS on one UEFI VM), Phase 4 (`141/141` units, 0 mismatch; bounded harness evidence only). 24 h soak completed **`FAIL`** solely on `soak.memory` (+27.4% against the unchanged ≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; other 14 criteria `PASS`, 1,441 samples, actual 86,499 s; raw evidence under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; rc.10 frozen); live production delivery, E-09 forced insert refusal, official Phase 4 adjudication and 24 h real-environment false-positive/availability measurement are `NOT_RUN` |

The host default `cargo build --release --locked` build requires `GLIBC_2.39`
because Rust std weakly references `pidfd_getpid` and `pidfd_spawnp`; that
host build is not the recorded portable candidate. The recorded candidate
binary was built once from the same tree with Zig `cc -target
x86_64-linux-gnu.2.34` as the target linker and reports the embedded object
size and FNV-1a digest above. This is a build-provenance statement only, not
qualification. Any artifact or object change invalidates this artifact's
rc.10 identity and requires all qualification evidence rerun from scratch on
the new pair.

### 0.2 Qualification rows on the current Release Candidate 10 object

| Row | Status | Evidence |
| :--- | :--- | :--- |
| Five guest-kernel rows (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04) | `PASS` — 253 PASS / 0 FAIL / 0 BLOCKED per guest (1,265 PASS / 0 FAIL / 0 BLOCKED total) | Executed from scratch on this exact rc.10 artifact/object; evidence under `evidence/rc10-kernel-matrix/w-rc10v1-deb12`, `…-deb13`, `…-rocky9`, `…-ubu22`, `…-ubu24`. All 30 BPF-LSM hooks attached on each kernel; 18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 thirty-hook LSM checks per guest, plus one explicit `NOT_RUN` containment-armed `lsm/socket_create` line per guest not counted as PASS |
| Armed egress attach | `PASS` within each guest row (14/14 per guest) and within the standalone egress matrix | Executed on this exact rc.10 artifact/object; see §0.4 |
| Standalone exhaustive egress matrix (`egress_matrix_live.py`) | `PASS` — 96 PASS / 0 FAIL / 0 BLOCKED | Executed on this exact rc.10 artifact/object on Debian 13 `6.12.122+deb13-amd64`; bounded to cgroup egress hooks only; evidence under `evidence/rc10-kernel-matrix/standalone-egress-deb13/` |
| Per-hook BPF-LSM armed matrix (`lsm_hook_matrix.py`, thirty hooks) | `PASS` — 196 PASS / 0 FAIL / 0 BLOCKED per guest, plus one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest | Executed within each guest row on this exact rc.10 artifact/object; all 7 base guarded-file hooks and all 21 critical additive LSM hooks plus optional `file_receive`/`inode_getattr` attached (30 hooks total) |
| Standalone kill-responder edge matrix (`kill_responder_matrix_live.py`) | `PASS` — 49 PASS / 0 FAIL / 0 BLOCKED | Executed on this exact rc.10 artifact/object on Debian 13 `6.12.122+deb13-amd64`; bounded to userspace responder; evidence under `evidence/rc10-kernel-matrix/standalone-kill-responder-deb13/` |
| Bare-host qualification row (Debian 13 host kernel `6.12.122+deb13-amd64`) | `PASS` — 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED; host config unchanged | Executed on this exact rc.10 artifact/object in disposable VM `w-rc10v1-bare`; evidence under `evidence/rc10-kernel-matrix/bare-host-rc10/` (`RESULT.txt`, `HOST.txt`, `ROW.txt`, `TOTALS.txt`, raw logs). See §0.4 |
| Clean-host installer/operator row (fresh Debian 13 VM, `6.12.122+deb13-amd64`) | `PASS` — 84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23 across reboot) | Executed on this exact rc.10 artifact/object on fresh disposable VM `w-rc10v1-clean`; boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`; evidence under `evidence/rc10-kernel-matrix/clean-host-rc10/`. See §0.4 |
| Qualification campaign Phase 1 — live WardenCloud E2E (`live_cloud_e2e`, `live_cloud_freeze_thaw`, `phase2_posture_e2e`) | `PASS` — 3/3 runtime tests rc=0 on Debian 13 `w-rc10v1-deb13` | `evidence/rc10-qualification-campaign/phase1-e2e/`; default-config v2 signature, real WardenCloud binary `cc634129…`; evidence class qualification; not production delivery |
| Qualification campaign Phase 2 — containment live | Original `PARTIAL` retained (156 PASS / 0 FAIL / 4 BLOCKED; cleanup PASS); final closeout **`PASS` — 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note** | Original under `evidence/rc10-qualification-campaign/phase2-containment/` (four environmental `bpftool map show rc=255` rows). Harness-only `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md` (no artifact/object change; raw attempts 1–3 preserved) recognizes expected W8-HI-01 `warden_owned_maps` / `lsm/bpf_map` denial as PASS and adds live diagnostics/log assertions; final row under `phase2-containment-closeout/`. 1 retained note: cloud `contained` stays true after local deadline auto-lift until `lift_containment`. Bounded to one disposable Debian 13 VM and loopback fixture; not official Phase 4 TP/FN/TN/FP evidence |
| Qualification campaign Phase 3 — remote actions live | Original `PARTIAL` retained (50 PASS / 0 FAIL / 1 BLOCKED; cleanup PASS); final closeout **`PASS` — 51 PASS / 0 FAIL, cleanup PASS** | Original under `evidence/rc10-qualification-campaign/phase3-remote-actions/` (sole blocked cgroupfs symlink fixture). Harness-only `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md` (no artifact/object change) adds live symlink-component refusal in a private mount namespace without touching host `/sys/fs/cgroup`; final row under `phase3-remote-actions-closeout/`. Bounded to one VM and loopback fixture; not official Phase 4 TP/FN/TN/FP evidence |
| Focused Phase 2 posture upload / CIS audit live | **`PASS` — 5/5, cleanup PASS** (attempt 1 4 PASS / 1 FAIL preserved) | `evidence/rc10-qualification-campaign/phase2-posture-cis-closeout/`, harness-only `AMENDMENT_6_POSTURE_CIS_LIVE.md`; attempt 1 scan raced the daemon's 10 s `PROTECT_REFRESH` tick (harness timing). Verifies 283 real dpkg packages with four versions cross-checked, CIS score 70 over 18 checks, real `os_hardening` baseline upload, full/delta scans, persisted `CIS-AGENT-1` drift (`warn` Observe → `pass` Enforce/egress armed), invalid-profile HTTP 400 refusal, restore Observe. One disposable Debian 13 VM and loopback fixture; no production endpoint or 24 h real-environment measurement.
| Wave-5 OS hardening and tracefs grant lifecycle live | **`PASS` — 27/27, cleanup PASS** on one disposable UEFI Debian 13 VM | `evidence/rc10-qualification-campaign/wave5-os-hardening-tracefs-closeout/`, `AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`. Real Secure Boot enabled, lockdown observed/integrity, IMA active/complete count 81 violations 0 weak `sha1` (medium issue), dm-verity unsupported; live verifier `PROFILE_MET`, `--strict` rc 0, `--doctor` baseline and negative policy; 15 fixtures; tracefs pre-grant denial → scoped `0750 root:warden` grant → remount-reset detection → reapply → restore `0700 root:root` → idempotent restore → missing-group refusal; temporary user/group/helper removed and tracefs restored. One VM, report-only attestation; not a soak or Hardened-tier production claim |
| Qualification campaign Phase 4 — FPFN metrics | Executed 141/141 units; 0 blocked; 0 mismatch; cleanup OK; raw accounting: detection attack TP 90 / FN 0, enforcement attack TP 48 / FN 0, benign raw 39 units / adjudicated 33, informational A13 12 units | `evidence/rc10-qualification-campaign/phase4-fpfn/custom/metrics.json` (`schema=warden.rc10.phase4.metrics.v1`); 8 policies config-check rc=0, smoke 47/47 rc=0; bounded harness execution evidence only — **not official Phase 4 TP/FN/TN/FP evidence**; official Phase 4 adjudication requirement/claims and independent workflow unresolved, no official TP/FN/TN/FP count claimed |
| Live production WardenCloud/SENTINEL delivery | `NOT_RUN` | No authorized production endpoint, tenant, credentials, CA or egress permission; not executed. Local loopback fixture campaign runs are not production delivery |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` | Not executed on this rc.10 artifact/object; capacity guards make a natural full-map insert unreachable |
| Official Phase 4 TP/FN/TN/FP adjudication | `NOT_RUN` / unresolved | No independent adjudication workflow, rule, credentials or evidence class authorization exists; harness counts are not official TP/FN/TN/FP numbers |
| 24 h real-environment false-positive/availability measurement | `NOT_RUN` | No real-environment target/credentials supplied; no real-environment false-positive or availability claim |
| 24 h synthetic soak | **`FAIL`** — `soak.memory` only; other 14 criteria `PASS` | `docs/release/RC10_SOAK_PLAN.md` pre-registered fixed criteria/tools unchanged; ran 2026-12-23T22:43:37Z (sampling epoch 0 `2026-12-23T22:44:14Z`) to planned end `2026-12-24T22:44:14Z` (actual 86,499 s, 1,441 samples) in `w-rc10-closeout-deb13`; `soak.memory` baseline 56,484 KB → final 71,964 KB (**+27.4%** vs ≤25%), max 73,184 KB, tail slope 478.28 KB/h; analyzer `OVERALL: FAIL`; raw evidence (16 files, `SHA256SUMS.txt` verified) under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; `RESULT.txt` retains shared analyzer's stale legacy `=== RC.2 SOAK RESULT ===` header (cosmetic, unedited); full journal not committed (SHA-256 `a7e4f089…` in `export-environment.txt`); no threshold changed; rc.10 frozen |

`NOT_RUN`, `BLOCKED`, `SKIP` and `PARTIAL` are never counted as `PASS`.
Production remains **`NOT QUALIFIED`**.

### 0.3 Qualification harness and soak preregistration for Release Candidate 10

The rc.10 qualification drivers were updated for this artifact/object (and
legacy-signature overrides removed so default v2 enforcement is exercised); a
rebuilt artifact/object requires repinning and a fresh run from scratch:

| Harness / document | Release Candidate 10 pin / state |
| :--- | :--- |
| `scripts/qualification/run_guest_matrix.sh` | Requires artifact SHA-256 `9a08ad49…`, object SHA-256 `c050b2e6…` and version `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)` before pushing any harness; executed on five guests, each `PASS` 253/0/0 (§0.4) |
| `scripts/qualification/guest_row.sh` | Generic version regex with rc.10 pins; executed inside each of the five guest rows; amended log-wait bounds per `AMENDMENT-001` |
| `scripts/qualification/lsm_hook_matrix.py` | Default `EXPECTED_SHA` repinned to `9a08ad49…`; thirty-hook matrix executed inside each guest row, `PASS` 196/0/0 with 30 hooks attached and one explicit `NOT_RUN` containment-armed `socket_create` check |
| `scripts/qualification/egress_matrix_live.py` | Default `EXPECTED_SHA` repinned to `9a08ad49…`; executed standalone on Debian 13, `PASS` 96/96 |
| `scripts/qualification/kill_responder_matrix_live.py` | Default `EXPECTED_SHA` repinned to `9a08ad49…`; executed standalone on Debian 13, `PASS` 49/49 |
| `scripts/qualification/containment_live.py` | Default `EXPECTED_WARDEN_SHA` repinned to `9a08ad49…`; enrollment `agent_version` is `0.1.0-rc.10`; campaign Phase 2 original `PARTIAL` retained and harness-only amendment 4 closeout `PASS` 163/0/0 cleanup PASS 1 retained note (amended script SHA-256 `da95f090913a19fb9ac189538da5500370f7588c49b32aa8c333961cf53fe25b`; §0.4, §0.5) |
| `scripts/qualification/inode_guard_live.sh` | rc.10 pins; amended bounded log waits (`AMENDMENT-001`; post-edit SHA-256 `49478fa66ee1ccf1aed913c94d673085cfba7cd67b9a4a04c773ae492928fada`) |
| `scripts/phase6_privileged_validation.sh` | rc.10 pins; amended bounded log waits (`AMENDMENT-001`; post-edit SHA-256 `cd12606dfa7a1d0c4504fc5e2b8ebfd66c9f3110ef51df055774424bf85a53ea`) |
| `scripts/qualification/run_bare_host_rc10.sh` | rc.10 bare-host wrapper pinned to `9a08ad49…` / object `c050b2e6…` / rc.10 version string and the four rc.10 test-binary hashes below; creates `/etc/warden` mountpoint when absent on a fresh VM; post-edit SHA-256 `e89e8767afc3905c7b05c622803439d5cdaeea3aea44a27e10a85744a507beda`. Executed on this final artifact/object: `PASS` 57/0/0/0 with host config unchanged (§0.4) |
| `cleanhost-rc10-run.sh` / `cleanhost-rc10-postboot.sh` | rc.10 clean-host drivers; amended journal checks avoid `pipefail`/SIGPIPE false failures (`AMENDMENT-002`); post-edit SHA-256 `1af0526de07ee0cec941d032dd643ea7ec0632a80b2707d496d5d7612f8d57bc` / `fb920d77633b88c038554cff9bfa0f2ffc70d75baaecf02cc1ebb991f96fc080`; executed `PASS` 84/0/0 (§0.4) |
| `docs/release/RC10_SOAK_PLAN.md` | Pre-registers the 24 h soak on this exact rc.10 artifact/object with fixed tool hashes (`run-soak.sh` `1dc3dc15…`, `analyze.py` `3a4475eb…`, `workload.sh` `7a85d377…`, `sink.py` `a722d69e…`, `soak.toml` `349da53e…`) and `RC2_SOAK_PLAN.md` §4 criteria unchanged; run completed `FAIL` solely on `soak.memory` (+27.4% vs unchanged ≤25% bound; 14 of 15 criteria `PASS`, 1,441 samples, actual 86,499 s; raw evidence under `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; rc.10 frozen, unqualified). Earlier soak plans remain historical pre-registrations |
| `evidence/rc10-qualification-campaign/drivers/phase3_remote_actions.py` | Amended per `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md` (SHA-256 `280dce65e9bdc61c66ca467219a55b6d2e75bfb1f7d6ddc9590a4fe127e3b56e`); final closeout `PASS` 51/51 cleanup PASS; original 50/1 preserved |
| `evidence/rc10-qualification-campaign/drivers/phase2_posture_live.py` | Focused posture/CIS driver (`AMENDMENT_6_POSTURE_CIS_LIVE.md`, SHA-256 `43e8d0b22ea8bb307c1e8002baaf38118ef099e55ea4c1ceffc812381bc9f483`); attempt 1 timing failure preserved; final `PASS` 5/5 cleanup PASS |
| `evidence/rc10-qualification-campaign/drivers/wave5_hardening_live.py` | Wave-5 OS hardening + tracefs live driver (`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`, SHA-256 `42993c443b2e45a186c56e67da56dc0acb5b015ff51798ebc931e6507bf5b00f`); live `PASS` 27/27 cleanup PASS on one disposable UEFI Debian 13 VM; no shipped script/product/artifact changed |

The four privileged test binaries built from the same rc.10 tree with the same
Zig glibc-2.34 linker and staged in `target/rc10-portable-testbin/` (not
committed) are pinned as follows; each requires no symbol newer than
`GLIBC_2.34`:

| Test binary | Bytes | SHA-256 |
| :--- | ---: | :--- |
| `preopened_fd_guard` | 3,928,456 | `cd22dc8eb420461aa0175f85a097a96302fd4db7b62b109c1e9398cc1cbe20ad` |
| `xdp_cgroup_privileged` | 3,572,968 | `0458516e5df5790f1fcc9bfb8942b0f0a5202fe006d46c19b27aa3e5d6ebd0bc` |
| `rc2_network_and_lsm_matrix` | 2,283,680 | `a99a79c2275c57d1aca6acd6d3e770a403da2bed15967008b2b79838c9b7dc4f` |
| `freeze_thaw_privileged` | 908,280 | `1caaac6be61e5b119ba7b941744f58bd77fec1b4c450532f5322936d7c4c1771` |

The three rc.10 qualification campaign E2E test binaries are pinned in
`evidence/rc10-qualification-campaign/phase1-e2e/ARTIFACT.txt`:
`live_cloud_e2e` `21061d64e9eb753d4e89b5b397f16dbcef81e21714e077d19a56f20203b1a720`,
`live_cloud_freeze_thaw` `73467d34c48f81b4428fa018610283e5730b2943e1c58b5ffa04c6ea3b08dafb`,
`phase2_posture_e2e` `1154d61d3af00906785360e1b7f676693365b954bfddecf3a0ce67b579fb40e8`.

Repinning a harness is preparation only: it creates no qualification row and
no evidence. Rows executed on this exact artifact/object are recorded in §0.4
with their raw evidence; every remaining unexecuted privileged row in §0.2 is
`NOT_RUN` until an operator executes it on a privileged disposable guest/VM or
bare host and records the raw output against this exact artifact/object. Any
rebuild invalidates these pins and requires repinning and a fresh run from
scratch.

### 0.4 Executed evidence on the current Release Candidate 10 object

All five guest rows ran `scripts/qualification/run_guest_matrix.sh` against
`target/release/warden` after the orchestrator verified artifact SHA-256
`9a08ad49…`, object SHA-256 `c050b2e6…` and the rc.10 version string. Each
guest had `bpf` active in its boot LSM list; `/proc/cmdline` and the full guest
identity are recorded in each evidence directory's `ENVIRONMENT.txt` and
`GUEST-CONFIG.txt`. The guest rows were executed on fresh disposable VMs
(attempt 1 for Ubuntu 22.04 was preserved as a harness-timing failure and rerun
from scratch; see §0.5).

| Guest | Kernel | Image fingerprint (SHA-256) | Row verdict | Pass / Fail / Blocked |
| :--- | :--- | :--- | :--- | ---: |
| Debian 12 (`w-rc10v1-deb12`) | `6.1.0-59-amd64` | `dba56c7cf13708af94791ada1998fcb117c83996f2828f8e70d8269eacc4f98f` | `PASS` | 253 / 0 / 0 |
| Debian 13 (`w-rc10v1-deb13`) | `6.12.122+deb13-amd64` | `66057419f2a4ca7c7a36e1c01e2f9010b7a0dcf6ac169b4901547f581ee15aff` | `PASS` | 253 / 0 / 0 |
| Rocky Linux 9.9 (`w-rc10v1-rocky9`) | `5.14.0-741.37.1.el9_9.x86_64` | `15716ab41247f382e3ff89b9a617e3aa7df28f859c71d06c603448f3ae10e9de` | `PASS` | 253 / 0 / 0 |
| Ubuntu 22.04 (`w-rc10v1-ubu22`) | `5.15.0-208-generic` | `ec48986f85a2e1b8e62fa402bf22f4b7b464891b111e928e123d7f0dc1531565` | `PASS` | 253 / 0 / 0 |
| Ubuntu 24.04 (`w-rc10v1-ubu24`) | `6.8.0-155-generic` | `de9ce364e8589e7e95b9c276a6420bb80e019f1ffd939ac2477b9827bfbc42d4` | `PASS` | 253 / 0 / 0 |
| **Total** | — | — | **`PASS`** | **1,265 / 0 / 0** |

Within every guest the harness passes 18/18 `row.log` (four real privileged
test binaries), 14/14 `egress.log`, 16/16 `inode_guard.log`, 9/9
`kill_responder.log` and 196/196 executed lines in `lsm_hook.log`, with
`row_rc=0 egress_rc=0 inode_guard_rc=0 kill_responder_rc=0 lsm_hook_rc=0`.
Each `lsm_hook.log` confirms all 7 base guarded-file hooks, all 21 critical
additive LSM hooks and optional `file_receive`/`inode_getattr` attached (30
hooks total), and carries one explicit `NOT_RUN |
lsm.socket_create.containment_armed_denied` line not counted as `PASS`.
`evidence/rc10-kernel-matrix/TOTALS.txt` records the reconciled
`pass=1551 fail=0 blocked=0` (1,265 guest + 96 egress + 49 kill responder + 57
bare-host + 84 clean-host).

The standalone matrices ran on the fresh Debian 13 guest (`w-rc10v1-deb13`,
`6.12.122+deb13-amd64`, glibc 2.41) and are bounded to their own surfaces:
the egress matrix exercises only cgroup egress hooks (covered by the guest rows
for LSM guarded-file hooks) and passed 96/0/0; the kill-responder matrix
exercises the userspace responder only and passed 49/0/0.

**Bare-host row — `PASS`.** The rc.10 bare-host wrapper
`scripts/qualification/run_bare_host_rc10.sh` was executed on the disposable
Debian 13 VM `w-rc10v1-bare` (`6.12.122+deb13-amd64`, glibc 2.41,
`lsm=lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`,
cgroup2 present, `unprivileged_bpf_disabled=2`). It recorded 57 PASS / 0 FAIL /
0 BLOCKED / 0 SKIPPED with `host_config_unchanged=YES` (`host_config`
absent before and after; evidence under
`evidence/rc10-kernel-matrix/bare-host-rc10/` with `HOST.txt`, `ROW.txt`,
`RESULT.txt`, `TOTALS.txt`, `ARTIFACT.txt`, raw logs). The row comprises
`guest_row.sh` 18 + `phase6_privileged_validation.sh` 14 + `inode_guard_live.sh`
16 + `kill_responder_live.sh` 9; the thirty-hook `lsm_hook_matrix.py` is not
part of this 57-check row.

**Clean-host installer/operator row — `PASS`.** On a fresh disposable Debian 13
VM (`w-rc10v1-clean`, `6.12.122+deb13-amd64`, glibc 2.41, systemd, image
`66057419…`) the shipped wizard installed the exact rc.10 artifact and all
shipped units; preboot recorded 61 PASS / 0 FAIL / 0 BLOCKED and postboot
recorded 23 PASS / 0 FAIL / 0 BLOCKED (`verdict=PASS`, total 84/0/0). The
reboot changed boot ID `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` →
`2f773b37-1ff8-435b-b74f-51d449238642`; the service was enabled/active, tracefs
grant re-applied `0 989 750`, current boot journal reported `ARMED`, root read
denied, authorized uid 65534 allowed, guarded file SHA-256 unchanged, no
deadman alert, `Result=success`, and uninstall restored tracefs `700
root:root`, removed units/binary/helper, kept policy and accounts. Evidence is
under `evidence/rc10-kernel-matrix/clean-host-rc10/` (drivers, hashes,
`cleanhost.log`, `postboot.log`, `RESULT.txt`, `HOST.txt`, `ARTIFACT.txt`,
`raw/`).

**Qualification campaign Phase 1–4 and closeout (amendments 4–7; no
artifact/object byte changed).** Under
`evidence/rc10-qualification-campaign/`: Phase 1 live WardenCloud E2E ran
`live_cloud_e2e` (1/1, 0.93 s), `live_cloud_freeze_thaw` (1/1, 2.01 s) and
`phase2_posture_e2e` (1/1, 1.34 s), all rc=0, on `w-rc10v1-deb13` against the
real WardenCloud binary `cc634129…` with default v2 signature mode. Phase 2
containment original run logged `pass=156 fail=0 blocked=4`, cleanup PASS,
overall `PARTIAL` (four environmental `bpftool map show rc=255` blocked rows),
retained under `phase2-containment/`; harness-only
`AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md` and attempts 1–3 are preserved
and the final closeout run (`phase2-containment-closeout/containment4/`)
logged **163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note**
(cloud `contained` flag stays true after local deadline auto-lift until
`lift_containment`). Phase 3 remote actions original run logged `total=51`
with 50 PASS / 1 BLOCKED, cleanup PASS, overall `PARTIAL` (sole blocked
cgroupfs symlink fixture), retained under `phase3-remote-actions/`;
harness-only `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md` adds the live
symlink-component refusal in a private mount namespace (host `/sys/fs/cgroup`
untouched) and the final closeout run (`phase3-remote-actions-closeout/`)
logged **51 PASS / 51, cleanup PASS, overall PASS**. Focused posture/CIS
(`phase2-posture-cis-closeout/`, `AMENDMENT_6_POSTURE_CIS_LIVE.md`) preserves
attempt 1 (4 PASS / 1 FAIL; scan raced the daemon's 10 s `PROTECT_REFRESH`
tick) and final run **5 PASS / 5, cleanup PASS** over 283 real dpkg packages
(four versions cross-checked), CIS score 70 over 18 checks, real
`os_hardening` baseline upload, full/delta scans, persisted `CIS-AGENT-1`
drift, invalid-profile HTTP 400 refusal and restore to Observe. Wave-5 OS
hardening and tracefs (`wave5-os-hardening-tracefs-closeout/`,
`AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`) logged **27 PASS / 27,
cleanup PASS** on one disposable UEFI Debian 13 VM: real Secure Boot enabled,
lockdown observed/integrity, IMA active/complete count 81 violations 0 weak
`sha1` (medium issue), dm-verity unsupported; live verifier `PROFILE_MET`,
`--strict` rc 0, `--doctor` baseline and negative policy, 15 fixtures; tracefs
pre-grant denial, scoped `0750 root:warden` grant, remount-reset detection,
reapply, restore `0700 root:root`, idempotent restore and missing-group
refusal; temporary user/group/helper removed and no shipped script/product/
artifact changed. Phase 4 FPFN ran 8 policies config-check rc=0, smoke 47/47
rc=0 and full 141/141 units with 0 blocked, 0 mismatch, cleanup OK;
`metrics.json` records detection raw attack TP 90 / FN 0, enforcement raw
attack TP 48 / FN 0, benign raw 39 units / adjudicated 33, informational A13
12 units. These Phase 4 counts are bounded harness execution evidence only,
not official Phase 4 TP/FN/TN/FP evidence; official Phase 4 adjudication
remains unresolved and no official TP/FN/TN/FP claim is made. The 24 h soak
pre-registered in `docs/release/RC10_SOAK_PLAN.md` completed **`FAIL`** on this
exact artifact/object, solely on `soak.memory` (+27.4% against the unchanged
≤25% bound: baseline 56,484 KB → final 71,964 KB, max 73,184 KB, tail slope
478.28 KB/h); the other 14 criteria `PASS` (1,441 samples, 86,499 s actual,
2026-12-23T22:43:37Z start, sampling epoch 0 `2026-12-23T22:44:14Z`, planned
end `2026-12-24T22:44:14Z`). Raw evidence is under `rc10-soak-24h/result/`
(`SHA256SUMS.txt` verified; raw `RESULT.txt` retains the shared analyzer's
stale legacy `=== RC.2 SOAK RESULT ===` header; full journal not committed,
SHA-256 `a7e4f089…` in `export-environment.txt`); no threshold or criterion was
changed and rc.10 is frozen/unqualified. Live production WardenCloud/SENTINEL
delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication
and the 24 h real-environment
false-positive/availability measurement remain `NOT_RUN` in §0.2. The closeout
`PASS` rows are bounded to their recorded disposable Debian 13 VM(s), local
loopback fixture and one-kernel conditions; they are not bare-host,
physical-hardware or production-endpoint qualification.

### 0.5 Preserved raw failed attempts and harness amendments (not counted as PASS)

The following raw failed intermediate attempts are preserved byte-for-byte
under `evidence/rc10-kernel-matrix/` and excluded from the reconciled PASS
totals (`EXCLUDED-ATTEMPTS.md`):

- `w-rc10v1-ubu22-attempt1-harness-timeout/`: 250 PASS / 3 FAIL / 0 BLOCKED.
  Fresh Ubuntu 22.04 guest booted with only CPU0 online (`nproc=1`), so the
  daemon event-loop tick took ~16 s and fixed 10–12 s harness waits expired
  before counters/findings flushed. Harness-only bounded polling amendment
  recorded in `AMENDMENT-001-harness-log-waits.md` (`inode_guard_live.sh`,
  `phase6_privileged_validation.sh`, `guest_row.sh`, `run_guest_matrix.sh`
  post-edit hashes recorded there); rerun on a fresh 2-vCPU guest passed
  253/0/0.
- `bare-host-rc10-attempt1-missing-mountpoint/`: 39 PASS / 0 FAIL / 0 BLOCKED,
  `row_rc=32`, `verdict=FAIL`; fresh VM lacked `/etc/warden`, so the wrapper's
  private tmpfs mount failed before `guest_row.sh`. Harness-only wrapper fix
  (create empty mountpoint when absent; fix `PRETTY_NAME` extraction; wrapper
  post-edit SHA-256 `e89e8767…`); rerun passed 57/0/0/0.
- `clean-host-rc10-attempt1-staging-path/`: BLOCKED pre-install on a harness
  staging-path precondition; corrected and rerun on a fresh VM.
- `clean-host-rc10-attempt2-postboot-pipefail/`: preboot 61/0/0, postboot
  22 PASS / 1 FAIL / 0 BLOCKED; `journalctl ... | grep -q` under `pipefail`
  produced a SIGPIPE false failure even though the snapshot journal recorded
  `ARMED`. Harness-only fix recorded in
  `AMENDMENT-002-cleanhost-journal-pipefail.md`; rerun passed 84/0/0.
- `clean-host-rc10-attempt3-staging-dir-perms/`: preboot 59 PASS / 2 FAIL /
  0 BLOCKED; `tar ... .` copied staging-directory mode 0775 onto `/root/qual`
  and Warden correctly refused the group-writable config ancestor. Harness-only
  staging metadata correction; rerun passed 84/0/0.

Qualification-campaign preservation and closeout amendments (all harness-only,
no artifact/object byte changed; evidence under
`evidence/rc10-qualification-campaign/`):

- `phase2-containment/` original `PARTIAL` 156 PASS / 0 FAIL / 4 BLOCKED is
  retained; `phase2-containment-closeout/attempts/attempt1-vsock-interrupted/`,
  `attempt2-pre-amendment-156-0-4/` and
  `attempt3-intermediate-163-0-0/` are preserved, and `containment4/` is the
  final `PASS` 163/0/0, cleanup PASS, 1 retained note, documented in
  `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md` (`containment_live.py` SHA-256
  `da95f090913a19fb9ac189538da5500370f7588c49b32aa8c333961cf53fe25b`).
- `phase3-remote-actions/` original `PARTIAL` 50 PASS / 1 BLOCKED is retained;
  `phase3-remote-actions-closeout/run/` is the final `PASS` 51/51 cleanup
  PASS, documented in `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`
  (`phase3_remote_actions.py` SHA-256
  `280dce65e9bdc61c66ca467219a55b6d2e75bfb1f7d6ddc9590a4fe127e3b56e`).
- `phase2-posture-cis-closeout/attempts/attempt1-pre-timing-fix/` preserves
  the 4 PASS / 1 FAIL timing failure; `phase2-posture-cis-closeout/run/` is
  the final `PASS` 5/5 cleanup PASS, documented in
  `AMENDMENT_6_POSTURE_CIS_LIVE.md` (`phase2_posture_live.py` SHA-256
  `43e8d0b22ea8bb307c1e8002baaf38118ef099e55ea4c1ceffc812381bc9f483`).
- `wave5-os-hardening-tracefs-closeout/` is the final `PASS` 27/27 cleanup
  PASS on one disposable UEFI Debian 13 VM, documented in
  `AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`
  (`wave5_hardening_live.py` SHA-256
  `42993c443b2e45a186c56e67da56dc0acb5b015ff51798ebc931e6507bf5b00f`);
  temporary user/group/helper removed, tracefs restored, no shipped script,
  product or artifact changed.
- `rc10-soak-24h/start/` preserves soak staging/config/start evidence at
  `2026-12-23T22:43:37Z` (sampling epoch 0 `2026-12-23T22:44:14Z`, planned
  end `2026-12-24T22:44:14Z`), and `rc10-soak-24h/result/` holds the exported
  raw completed-run output (16 files, `SHA256SUMS.txt` verified). The run
  completed **`FAIL`** solely on `soak.memory` (+27.4% vs unchanged ≤25% bound;
  other 14 criteria `PASS`); raw `RESULT.txt` retains the legacy rc.2 header
  label. Full journal is not committed (SHA-256 `a7e4f089…` in
  `export-environment.txt`). No threshold or criterion was changed; rc.10 is
  frozen.

No artifact or object byte changed during these amendments. Frozen rc.9
evidence (`evidence/rc9-kernel-matrix-v3/`, `evidence/rc9-pre-fix-campaign/`)
and frozen rc.8 evidence (`evidence/rc8-kernel-matrix/`) remain untouched and
historical for their own artifacts/objects; the rc.9 matrix below is retained
only as historical record and must not be carried forward as qualification of
the current Release Candidate 10 object.

## 0H. Historical Release Candidate 9 matrix (2026-12-22 record; superseded by Release Candidate 10; not current qualification) — unpublished, unqualified; five guest rows, standalone egress/kill-responder and bare-host PASS, clean-host FAIL, remaining rows NOT_RUN

### 0.1 Identity and build boundary

| Item | State |
| :--- | :--- |
| Version | `0.1.0-rc.9` (unpublished, untagged source candidate; not a qualification artifact) |
| Portable candidate binary | Unpublished, unqualified build from this tree with Zig targeting glibc 2.34 (highest required symbol `GLIBC_2.34`): `target/release/warden`, 11,158,400 bytes, SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, reporting `warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`; not tagged, packaged or published |
| Embedded eBPF object | 2,249,120 bytes, SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a `c05189a4cf75ef6d`; 84 program sections / 90 program symbols / 75 logical programs (32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines) |
| Provenance stamp | `bpf/.built-from` source digest `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` |
| Source changes | P0/P1/P2 master-audit fixes, pinned `rustls` = 0.23.46 / `ring` = 0.17.14 TLS (no custom crypto; no OpenSSL linkage), Phase 1c fixed-verb responder and privileged-identity broker (`--broker`/`--priv-broker`, opt-in; default daemon startup remains local), and a phase-decomposed `warden_egress_pkt` orchestrator over four `noinline` BPF subprograms sharing a fixed per-CPU scratch tuple (`egress_pkt_state_map`) to keep the kernel-7.0 verifier state-space within limit |
| Qualification artifact | None recorded. This unpublished candidate binary/object has not been qualified. Executed on this exact artifact/object: five guest-kernel rows (`PASS` 253/0/0 each; 1,265 total), standalone egress matrix (`PASS` 96/96), standalone kill-responder edge matrix (`PASS` 49/49), bare-host row (`PASS` 57/0/0/0, host config unchanged), clean-host installer/operator row (`FAIL`: pre-reboot 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED, post-reboot `NOT_RUN`), and a kernel-7.0 verifier-load diagnostic for `warden_egress_pkt` (`LOAD OK`, not a qualification row). Every remaining unexecuted privileged row below is `NOT_RUN` |

The host default `cargo build --release --locked` build of this tree required
`GLIBC_2.39` because Rust std weakly references `pidfd_getpid` and
`pidfd_spawnp`; that host build was not acceptable as the portable candidate.
The recorded candidate binary was therefore rebuilt from the same tree with Zig
`cc -target x86_64-linux-gnu.2.34` as the target linker, verified to require no
symbol newer than `GLIBC_2.34`, and it reports the embedded object size and
FNV-1a digest above. This is a build-provenance statement only, not
qualification.

### 0.2 Qualification rows on the current Release Candidate 9 object

| Row | Status | Evidence |
| :--- | :--- | :--- |
| Five guest-kernel rows (Debian 12, Debian 13, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04) | `PASS` — 253 PASS / 0 FAIL / 0 BLOCKED per guest (1,265 PASS / 0 FAIL / 0 BLOCKED total) | Executed from scratch on this exact rc.9 artifact/object; evidence under `evidence/rc9-kernel-matrix-v3/w-rc9v3-deb12`, `…-deb13`, `…-rocky9`, `…-ubu22`, `…-ubu24`. All 30 BPF-LSM hooks attached on each kernel; 18 guest-row + 14 armed egress + 16 inode guard + 9 baseline kill responder + 196 thirty-hook LSM checks per guest, plus one explicit `NOT_RUN` containment-armed `lsm/socket_create` line per guest not counted as PASS |
| Armed egress attach | `PASS` within the standalone egress matrix and within each guest row (14/14 armed-egress checks per guest) | Executed on this exact rc.9 artifact/object; see §0.4 |
| Standalone exhaustive egress matrix (`egress_matrix_live.py`) | `PASS` — 96 PASS / 0 FAIL / 0 BLOCKED | Executed on this exact rc.9 artifact/object on Debian 12 `6.1.0-59-amd64`; bounded to cgroup egress hooks only; evidence under `evidence/rc9-kernel-matrix-v3/standalone-egress-deb12/` |
| Per-hook BPF-LSM armed matrix (`lsm_hook_matrix.py`, thirty hooks) | `PASS` — 196 PASS / 0 FAIL / 0 BLOCKED per guest, plus one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per guest | Executed within each guest row on this exact rc.9 artifact/object; all 7 base guarded-file hooks and all 21 critical additive LSM hooks plus optional `file_receive`/`inode_getattr` attached (30 hooks total) |
| Standalone kill-responder edge matrix (`kill_responder_matrix_live.py`) | `PASS` — 49 PASS / 0 FAIL / 0 BLOCKED | Executed on this exact rc.9 artifact/object on Debian 12 `6.1.0-59-amd64`; evidence under `evidence/rc9-kernel-matrix-v3/standalone-kill-responder-deb12/` |
| Bare-host row (Ubuntu 26.04.1 host kernel `7.0.0-15-generic`) | `PASS` — 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED; host config unchanged | Executed on this exact rc.9 artifact/object; evidence under `evidence/rc9-kernel-matrix-v3/bare-host-rc9/` (`RESULT.txt`, `HOST.txt`, `ROW.txt`, `TOTALS.txt`, raw logs). The v2 bare-host attempts were executed only on the superseded rc.9 artifact/object `20e2c071…` / `95cbbe10…` and are historical (§0.5). See §0.4.1 |
| Kernel 7.0 `cgroup_skb/egress` (`warden_egress_pkt`) verifier check | `RESOLVED` by diagnostic load on this rebuilt object; not a qualification row | Privileged disposable container sharing host kernel `7.0.0-15-generic`: `load_one` returned `LOAD OK: warden_egress_pkt`; `processed 42774 insns (limit 1000000) max_states_per_insn 26 total_states 2118 peak_states 1247 mark_read 0`. Evidence under `evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`. This proves the rebuilt object's program loads on kernel 7.0; it is not a bare-host qualification row and does not replace the blocked bare-host row |
| Real host containment (`containment_live.py`) | `NOT_RUN` | Requires a privileged disposable VM |
| Deep remote actions | `NOT_RUN` | Not executed on this rc.9 artifact/object |
| Phase 2 posture upload and CIS audit | `NOT_RUN` | Not executed on this rc.9 artifact/object |
| Live WardenCloud/SENTINEL delivery | `NOT_RUN` | No authorized endpoint, tenant or credential; not executed |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` | Not executed on this rc.9 artifact/object; capacity guards make a natural full-map insert unreachable, and a forced-insert decision remains pending |
| Clean-host install/service/reload/deadman | `FAIL` — pre-reboot 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`); post-reboot `NOT_RUN` | Executed on this exact rc.9 artifact/object on a fresh disposable Debian 13 VM (`w-clean-rc9`, `6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`): install, units, tracefs grant, capabilities, armed denial, restart/deadman recovery passed; all four `systemctl reload` checks failed because the armed self-cgroup guard returns `-EPERM` when systemd's reload helper attaches to `/system.slice/warden.service` (`status=219/CGROUP`). Evidence under `evidence/rc9-kernel-matrix-v3/clean-host-rc9/` (`cleanhost.log`, `RESULT.txt`, `HOST.txt`, `ARTIFACT.txt`, `FAILURE.txt`, `raw/`). Post-reboot phase is `NOT_RUN` because the pre-reboot row failed. See §0.4.2 |
| 24 h soak | `NOT_RUN` | Not executed on this rc.9 artifact/object |

`NOT_RUN`, `BLOCKED`, `SKIP` and `PARTIAL` are never counted as `PASS`.
Production remains **`NOT QUALIFIED`**.

### 0.3 Qualification harness and soak preregistration for Release Candidate 9

The working-tree qualification harnesses were repinned from the superseded
rc.9 artifact/object to this final unpublished rc.9 candidate so a future run
cannot silently test the wrong bytes:

| Harness / document | Release Candidate 9 pin / state |
| :--- | :--- |
| `scripts/qualification/run_guest_matrix.sh` | Requires artifact SHA-256 `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, object SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` and version `warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)` before pushing any harness; records these pins in `ARTIFACT.txt` |
| `scripts/qualification/guest_row.sh` | Generic rc regex; the orchestrator passes the exact rc.9 version string. Executed on five guest kernels; every guest row `PASS` with all four privileged test binaries and the BPF-LSM hooks attached (§0.4) |
| `scripts/qualification/lsm_hook_matrix.py` | Default `EXPECTED_SHA` repinned to `93456cbe…`; thirty-hook matrix executed inside each guest row, `PASS` 196/0/0 with all 30 hooks attached and one explicit `NOT_RUN` containment-armed `socket_create` check |
| `scripts/qualification/egress_matrix_live.py` | Default `EXPECTED_SHA` repinned to `93456cbe…`; executed standalone on Debian 12, `PASS` 96/96 |
| `scripts/qualification/kill_responder_matrix_live.py` | Default `EXPECTED_SHA` repinned to `93456cbe…`; executed standalone on Debian 12, `PASS` 49/49 |
| `scripts/qualification/containment_live.py` | Default `EXPECTED_WARDEN_SHA` repinned to `93456cbe…`; enrollment `agent_version` is `0.1.0-rc.9`; not yet run on this artifact |
| `scripts/qualification/inode_guard_live.sh` | rc.9 log-target regex widened from `warden\]` to `warden(::[a-z_]+)*\]` so broker-wrapped log lines (`warden::daemon]`) satisfy both waits; content assertions unchanged, no waiver |
| `scripts/qualification/run_bare_host_rc9.sh` | Corrected rc.9 bare-host wrapper pinned to `93456cbe…` / object `c050b2e6…` / rc.9 version string and the four rc.9 privileged test-binary hashes below, with scratch configs under root-owned `/run` and a scratch `cron.d` bind-mounted over `/etc/cron.d`; default evidence path `evidence/rc9-kernel-matrix-v3/bare-host-rc9/`. Executed on this final artifact/object: `PASS` 57/0/0/0 with host config unchanged (§0.4.1). The v2 bare-host attempts were executed only on the superseded rc.9 artifact/object and are historical (§0.5). The rc.8 wrapper remains as historical record only |
| `docs/release/RC9_SOAK_PLAN.md` | Pre-registers the 24 h soak on this exact rc.9 artifact/object with fixed tool hashes and unchanged `RC2_SOAK_PLAN.md` §4 criteria; state is `NOT_RUN`. `docs/release/RC8_SOAK_PLAN.md` remains the historical rc.8 pre-registration only |

The four privileged test binaries built from the same rc.9 tree with the same
Zig glibc-2.34 linker and staged in `target/rc9-portable-testbin/` (not
committed) are pinned as follows; each requires no symbol newer than
`GLIBC_2.34`:

| Test binary | Bytes | SHA-256 |
| :--- | ---: | :--- |
| `preopened_fd_guard` | 3,928,456 | `8167d62c2657d01c5fb82748321c0969dc7ae3646800573aa02e5a2a6d318f43` |
| `xdp_cgroup_privileged` | 3,572,968 | `1d4441f02454e8bae1faa62fc7425057ce4caff2578715474d179990ec0aabae` |
| `rc2_network_and_lsm_matrix` | 2,266,536 | `99f1a377d43f4384d4be61d9cdc2fe8a3466a7263b82641b8f3a4b9d78965b81` |
| `freeze_thaw_privileged` | 908,280 | `a32153945205715d7e630aa35dece6f584d5c84c68c9cfa5f360bc4cc063d601` |

Repinning a harness is preparation only: it creates no qualification row and
no evidence. Rows executed on this exact artifact/object are recorded in §0.4
with their raw evidence; every remaining unexecuted privileged row in §0.2 is
`NOT_RUN` until an operator executes it on a privileged disposable guest/VM or
bare host and records the raw output against this exact artifact/object. Any
rebuild invalidates these pins and requires repinning and a fresh run from
scratch.

### 0.4 Executed evidence on the current Release Candidate 9 object

All five guest rows ran `scripts/qualification/run_guest_matrix.sh` against
`target/release/warden` after the orchestrator verified artifact SHA-256
`93456cbe…`, object SHA-256 `c050b2e6…` and the rc.9 version string. Each guest
had `bpf` active in its boot LSM list; `/proc/cmdline` and the full guest
identity are recorded in each evidence directory's `ENVIRONMENT.txt` and
`GUEST-CONFIG.txt`. The guest rows were rerun from scratch on fresh VMs for this
final artifact/object; Rocky Linux 9.9 and the Ubuntu guests had `gcc` installed,
and Ubuntu 22.04/24.04 had `bpf` enabled in the boot LSM list before the final
row run.

| Guest | Kernel | Image fingerprint (SHA-256) | Row verdict | Pass / Fail / Blocked |
| :--- | :--- | :--- | :--- | ---: |
| Debian 12 (`w-rc9v3-deb12`) | `6.1.0-59-amd64` | `be2fd1737c6cfadc8bbf6f2bc89b6397bbaddc06b2fb5673817d44d2dae4940b` | `PASS` | 253 / 0 / 0 |
| Debian 13 (`w-rc9v3-deb13`) | `6.12.122+deb13-amd64` | `f7ac8187f8c71466fc8d3830ad6b393a3a7d51e437c4df96c82ee6b7e8d10cce` | `PASS` | 253 / 0 / 0 |
| Rocky Linux 9.9 (`w-rc9v3-rocky9`) | `5.14.0-741.37.1.el9_9.x86_64` | `15716ab41247f382e3ff89b9a617e3aa7df28f859c71d06c603448f3ae10e9de` | `PASS` | 253 / 0 / 0 |
| Ubuntu 22.04 (`w-rc9v3-ubu22`) | `5.15.0-208-generic` | `373af0f28bb5ee437ec78ed2479723d630d0d59e2789a61cffdc9a061cfa4efa` | `PASS` | 253 / 0 / 0 |
| Ubuntu 24.04 (`w-rc9v3-ubu24`) | `6.8.0-155-generic` | `a28d44679ceec20ecd7b6adb2e03a8cb4c14842605713d771f68699411325c7f` | `PASS` | 253 / 0 / 0 |
| **Total** | — | — | **`PASS`** | **1,265 / 0 / 0** |

Guest environments: Debian 12 (`glibc 2.36`, `gcc 12.2.0`, Python `3.11.2`,
`lsm=…,apparmor,tomoyo,bpf`), Debian 13 (`glibc 2.41`, `gcc 14.2.0`, Python
`3.13.5`, `lsm=…,apparmor,tomoyo,bpf,ipe,ima,evm`), Rocky Linux 9.9 (`glibc
2.34`, `gcc 11.5.0`, Python `3.9.25`, `lsm=…,selinux,bpf`), Ubuntu 22.04
(`glibc 2.35`, `gcc 11.4.0`, Python `3.10.12`, boot cmdline explicitly
`lsm=lockdown,capability,landlock,yama,apparmor,bpf`) and Ubuntu 24.04 (`glibc
2.39`, `gcc 13.3.0`, Python `3.12.3`, boot cmdline explicitly
`lsm=lockdown,capability,landlock,yama,apparmor,bpf`). Within every guest the
harness passes 18/18 `row.log` (four real privileged test binaries), 14/14
`egress.log`, 16/16 `inode_guard.log`, 9/9 `kill_responder.log` and 196/196
executed lines in `lsm_hook.log`, with `row_rc=0 egress_rc=0 inode_guard_rc=0
kill_responder_rc=0 lsm_hook_rc=0` recorded in `ROW.txt`. Each `lsm_hook.log`
confirms all 7 base guarded-file hooks attached, all 21 critical additive LSM
hooks attached, and the optional `file_receive`/`inode_getattr` hooks attached
(30 hooks total), and carries one explicit `NOT_RUN |
lsm.socket_create.containment_armed_denied` line (armed containment is driven
only through the signed containment control path and is not engaged by this
local harness); that line is not counted as `PASS`. All five guests were
deleted after evidence capture and no warden process remained.
`evidence/rc9-kernel-matrix-v3/TOTALS.txt` records `pass=1524 fail=4 blocked=0`
across the v3 rows (1,265 guest checks + 96 standalone egress + 49 standalone
kill responder + 57 bare-host PASS; clean-host 57 PASS / 4 FAIL).

The standalone matrices ran on the fresh Debian 12 guest
(`w-rc9v3-deb12`, `6.1.0-59-amd64`, glibc 2.36, gcc 12.2.0, Python 3.11.2,
image fingerprint
`be2fd1737c6cfadc8bbf6f2bc89b6397bbaddc06b2fb5673817d44d2dae4940b`) and are
bounded to their own surfaces: the egress matrix exercises only cgroup egress
hooks and does not exercise the BPF-LSM guarded-file hooks (covered by the
guest rows); the kill-responder matrix exercises the userspace responder only.
The egress matrix passed 96/0/0 and the kill-responder edge matrix passed
49/0/0 (`evidence/rc9-kernel-matrix-v3/standalone-egress-deb12/` and
`standalone-kill-responder-deb12/`); neither result substitutes for the guest
rows or for any remaining `NOT_RUN` row.

The kernel-7.0 verifier-load diagnostic ran in a privileged disposable container
sharing the host kernel `7.0.0-15-generic` and loaded the rebuilt object's
`warden_egress_pkt` program: `load_one` returned `LOAD OK: warden_egress_pkt`,
with `processed 42774 insns (limit 1000000) max_states_per_insn 26 total_states
2118 peak_states 1247 mark_read 0`. Evidence is under
`evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`; the container was
deleted afterward. This is a diagnostic of the rebuilt object, **not** a
qualification row and not a substitute for the bare-host row.

#### 0.4.1 Bare-host row on host kernel `7.0.0-15-generic` (`PASS`)

The rc.9 bare-host qualification row is **`PASS`** on the available Ubuntu
26.04.1 host (`7.0.0-15-generic`, `lsm=lockdown,capability,landlock,yama,
apparmor,bpf,ima,evm`, glibc 2.43, cgroup2 present,
`unprivileged_bpf_disabled=2`, host `/etc/warden/warden.toml` SHA-256
`ef393c7b5d569d3b0e8869b5fbb86a88909311315a12cbaad6f6dda906f33f83`), using the
corrected wrapper `scripts/qualification/run_bare_host_rc9.sh` against this
exact final artifact/object (`artifact_sha256=93456cbe…`; `ROW.txt`). The row
reported `57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED`, `verdict=PASS`, with
`host_config_unchanged=YES` and the host configuration hash unchanged before
and after. It comprises `guest_row.sh` 18 + `phase6_privileged_validation.sh`
14 + `inode_guard_live.sh` 16 + `kill_responder_live.sh` 9. The thirty-hook
`lsm_hook_matrix.py` is not part of this 57-check row (it ran inside each of
the five guest rows on the same artifact/object). Evidence is under
`evidence/rc9-kernel-matrix-v3/bare-host-rc9/` (`RESULT.txt`, `HOST.txt`,
`ROW.txt`, `TOTALS.txt`, `ARTIFACT.txt`, `rc.txt`, `row.log`, `egress.log`,
`inode_guard.log`, `kill_responder.log`); no leftover process, cgroup or
scratch directory remained after the run. This is one host kernel, not whole
qualification.

The earlier rc.9 bare-host attempts were executed only on the **superseded**
artifact `20e2c071…` / object `95cbbe10…`, are preserved as historical record
under `evidence/rc9-kernel-matrix-v2-attempt1-bare-host-fail/` and
`evidence/rc9-kernel-matrix-v2/bare-host-rc9/`, and are not evidence for the
current artifact/object (see §0.5). On that superseded object, attempt 1 was
40 PASS / 13 FAIL / 2 BLOCKED because scratch configs under `/home/<operator>`
were correctly rejected by `secure_fs`, and attempt 2 was 55 PASS / 2 FAIL /
0 BLOCKED / 0 SKIPPED with `sensor.persistence_live` failing from the tmpfs
`/etc/cron.d` mask and `privileged.xdp_cgroup` failing the kernel-7.0 verifier
instruction limit. The preserved frozen rc.8 bare-host evidence
(`evidence/rc8-kernel-matrix/bare-host-rc8/`) also recorded 40 PASS / 13 FAIL /
2 BLOCKED on this host kernel and remains frozen historical evidence for rc.8;
it is not modified.

#### 0.4.2 Clean-host installer/operator row on a fresh Debian 13 VM (`FAIL`)

The rc.9 clean-host installer/operator row was executed on a fresh disposable
Debian 13 VM (`w-clean-rc9`, `6.12.122+deb13-amd64`, systemd
`257 (257.13-1~deb13u1)`, glibc 2.41, `lsm=lockdown,capability,landlock,yama,
apparmor,tomoyo,bpf,ipe,ima,evm`, fresh `boot_id`). The shipped wizard
installed the exact rc.9 artifact and all five shipped units; preflight,
artifact identity/no-libssl, policy checks, installer guards, unit equality,
`0640 root:warden` config/`broker-ids.env`, broker units installed-not-enabled,
default local attach, `systemd-analyze verify`, service start/enable/ARMED,
tracefs grant `0 989 750`, grant state `0600`, warden tracefs read/`shadow`
denial, capability drops (`CapEff=0000008000080020`, `CapBnd=000000c000281020`,
`CapAmb=0`), `--check` as root and `warden`, `--self-test`, armed root
read/write/unlink `EPERM`, authorised uid 65534 read, unchanged guarded-file
SHA-256, HIGH denial record, invalid-restart `Result=exit-code` with 8 deadman
alerts, and valid restart recovery/ARMED/denial all passed.

The **pre-reboot phase `FAIL`ed**: `57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED`
(`verdict=FAIL`; post-reboot `NOT_RUN` because the pre-reboot row failed).
The four failing checks are `cleanhost.reload.disarm_applied`,
`cleanhost.reload.disarm_restores_access`, `cleanhost.reload.rearm_applied`
and `cleanhost.reload.valid_restored`: every `systemctl reload warden.service`
failed with
`warden.service: Failed to attach to cgroup /system.slice/warden.service: Operation not permitted`
and `Control process exited, code=exited, status=219/CGROUP`. Root cause is a
real rc.9 armed self-cgroup guard regression: `src/guard.rs`
`enroll_self_cgroup_control_guards()` guards Warden's own `cgroup.kill`,
`cgroup.freeze` and `cgroup.procs` with `deny_intents=WRITE` and
`WARDEN_GUARD_ALLOW_INIT`, while `guard_inode_decide()` in
`bpf/warden.bpf.c` honours `ALLOW_INIT` only when the writing task's tgid is
1 or matches Warden's own tgid. `systemd/warden.service` uses
`ExecReload=/bin/kill -HUP $MAINPID`; before exec'ing the helper, systemd
attaches its reload child to `/system.slice/warden.service/cgroup.procs`, and
that child's tgid is neither 1 nor Warden's, so the armed guard returns
`-EPERM`. A direct root write of its own pid to that `cgroup.procs` while armed
also returned `EPERM` (`rc=2`), and the journal recorded
`high endpoint:access_denied action=observed pid=1135`. Because SIGHUP was
never delivered, the adjacent `rearm_denies`, `invalid_rejected`,
`invalid_stays_active` and `invalid_keeps_guard` PASS classifications are
nominal, not proof of reload handling. Fixing the regression requires a new
object/artifact and full requalification. Evidence is under
`evidence/rc9-kernel-matrix-v3/clean-host-rc9/` (`cleanhost.log`, `RESULT.txt`,
`HOST.txt`, `ARTIFACT.txt`, `FAILURE.txt`, `raw/reload-*.out`,
`raw/preboot-journal.txt`, `raw/preboot-systemctl.txt`,
`raw/reload-rootcause.txt`, `raw/capabilities.txt`, and the driver scripts
under `drivers/`). The disposable VM was deleted after evidence capture.

### 0.5 Superseded rc.9 evidence (historical only; not current qualification)

The following rc.9 artifacts, objects, test binaries and evidence directories
were superseded by the final rebuild and are retained only as historical
record. They must not be cited as current evidence or paired with the final
object:

- Superseded rc.9 artifact `20e2c07197f7dce7bcbd64aa186863247830e125a6972eb6df966139455cb3d8`
  (11,150,272 bytes) with embedded object
  `95cbbe104b0cc11d0d7a89fc5c7d53e7edbf2aa103a684923d27033c977c68d9`
  (2,237,928 bytes, FNV-1a `305e5310b1e2ea06`, source digest
  `9a5766f1dd43f29d101dcb3868dfcc18deb53d5f7ccf50c372c725a98d543dec`) and
  test binaries `preopened_fd_guard` `a511eb5a…` / `xdp_cgroup_privileged`
  `276da36c…`.
- `evidence/rc9-kernel-matrix-v2/` recorded five guest rows PASS (253/0/0 each;
  1,265 total), standalone egress PASS (96/96) and kill-responder PASS (49/49),
  plus a bare-host row FAIL (55/2/0/0) on the superseded object. The earlier
  `evidence/rc9-kernel-matrix-v2-attempt1-deb12/` recorded 251 PASS / 2 FAIL
  before the inode-guard log-target regex fix and was rerun from scratch;
  `evidence/rc9-kernel-matrix-v2-attempt1-bare-host-fail/` recorded 40 PASS /
  13 FAIL / 2 BLOCKED from the wrapper config-ownership bug. None is evidence
  for the final object.
- Earlier rc.9 evidence `evidence/rc9-kernel-matrix/` and
  `evidence/rc9-kernel-matrix-attempt{1,2}-deb12/` pinned an even earlier
  artifact `637b55a6…` / object `932a655f…` (2,398,328 bytes, FNV-1a
  `696d745eedf04ddf`) and included missing-prerequisite attempts; it is
  historical for that object only.

Any older addendum or document paragraph that describes rc.9 v2 evidence
remains historical for that superseded object and must not be carried forward
as qualification of the current Release Candidate 9 object.

## 1. Release Candidate 8 candidate (frozen historical record only; five guest rows PASS, remaining rows NOT_RUN)

### 1.1 Method and harness boundary

The frozen Release Candidate 8 embedded eBPF object was 2,321,824 bytes,
SHA-256 `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`,
FNV-1a `a0bc87a7299d31ab` (82 program sections / 88 program symbols / 73
logical programs / 28 BPF-LSM hooks / 6 cross-kernel ABI variants / 9 `fentry`
trampolines). The unpublished, unqualified portable candidate binary built from
`main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol
`GLIBC_2.34`) is 9,897,368 bytes, SHA-256
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`. Its
privileged test binaries built from the same tree are:

| Test binary | Bytes | SHA-256 |
|---|---:|---|
| `preopened_fd_guard` | 4,158,544 | `3ef5dde8295b5830f00d3d1529fa499ce2c8e04ba66362ab854f705584d37c63` |
| `xdp_cgroup_privileged` | 3,618,928 | `cbd43559a82d0a978c1989dd210d22613eb412f24cb33cb6dff65d356b557067` |
| `rc2_network_and_lsm_matrix` | 2,217,976 | `600fa6759e29ca06435d92aec4e9fe2872aa0e051e8eaea6b71ccdec03b64612` |
| `freeze_thaw_privileged` | 869,648 | `eef9060c3a9ea558e2af8d29327256624cdb5024e2da57ab1058c20a5c1449f1` |

The qualification harnesses (`scripts/qualification/guest_row.sh`,
`scripts/phase6_privileged_validation.sh`,
`scripts/qualification/inode_guard_live.sh`,
`scripts/qualification/kill_responder_live.sh`,
`scripts/qualification/lsm_hook_matrix.py`, `run_guest_matrix.sh`,
`containment_live.py`, `egress_matrix_live.py`,
`kill_responder_matrix_live.py`) and the pre-registered soak plan
(`docs/release/RC8_SOAK_PLAN.md`) were pinned to the frozen rc.8 candidate
artifact `034c7517…` / object `de280808…` for that record; the five guest rows
were executed against that exact artifact. The working-tree harnesses and soak
driver were later repinned for the rc.9 candidate (see §0.3 and
`docs/release/RC9_SOAK_PLAN.md`), so these historical rc.8 statements are not
current harness pins. The standalone exhaustive egress matrix,
`containment_live.py`, `kill_responder_matrix_live.py`, bare-host and 24 h soak
were not run on the rc.8 artifact. Reusing the same scripts on a later rebuild
requires a fresh explicit run; no row result transfers by similarity of source
or object shape.

**Current rebuilt working-tree object boundary (final rc.9 rebuild).** The tree
contains the final rebuilt eBPF object: 2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d`, source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` in
`bpf/.built-from`; 84 program sections / 90 program symbols / 75 logical
programs (32 observational sensors, 6 `fexit` counters, thirty BPF-LSM hooks,
4 cgroup egress gates, 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus
6 cross-kernel ABI variants and 9 `fentry` trampolines). This rebuilt object
has **not been requalified as a whole**: on the current Release Candidate 9
object the five guest-kernel rows were executed from scratch and all passed 253
PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total; all 30 BPF-LSM hooks
attached on each kernel, with one explicit `NOT_RUN` containment-armed
`socket_create` check per guest not counted as PASS), the standalone egress
(96/96) and kill-responder (49/49) matrices `PASS` on one Debian 12 guest, the
rebuilt object's `warden_egress_pkt` program passed a kernel-7.0 verifier-load
diagnostic (`LOAD OK`, not a qualification row), the bare-host qualification
row `PASS`ed 57/0/0/0 with host config unchanged, and the clean-host
installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0
BLOCKED / 0 SKIPPED on four `systemctl reload` checks (post-reboot `NOT_RUN`);
every remaining unexecuted privileged qualification row is `NOT_RUN`, and no
rc.9 tag, package, published artifact or qualification record is claimed; the
unpublished rc.9 candidate binary is not a qualification artifact. The superseded rc.9 artifact
`20e2c071…` / object `95cbbe10…` and its v2 evidence are historical only
(§0.5). The frozen artifact `034c7517…` / historical object `de280808…` rows
above remain historical evidence for that frozen artifact/object only and must
not be carried forward as qualification of the rebuilt current Release
Candidate 9 object.

The per-guest counts on the five executed rows are: `guest_row.sh` 18 +
`phase6_privileged_validation.sh` 14 + `inode_guard_live.sh` 16 +
`kill_responder_live.sh` 9 + `lsm_hook_matrix.py` 196 = 253 per guest (1,265
total), with `row_rc=0 egress_rc=0 inode_guard_rc=0 kill_responder_rc=0
lsm_hook_rc=0` on every guest. Each `lsm_hook.log` also carries one explicit
`NOT_RUN | lsm.socket_create.containment_armed_denied` line (armed containment
is driven only through the signed containment control path and is not engaged
by this local harness); it is not counted as `PASS`.

### 1.2 Qualification rows on this final object

| Qualification row | Status on Release Candidate 8 artifact `034c7517…` / object `de280808…` | Boundary |
|---|---|---|
| Five guest-kernel compatibility rows (Debian 12 `6.1.0-58-amd64`, Debian 13 `6.12.121+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic`, Ubuntu 24.04 `6.8.0-155-generic`) | `PASS` — 253 PASS / 0 FAIL / 0 BLOCKED per guest (1,265 PASS / 0 FAIL / 0 BLOCKED total), 18 guest-row + 14 armed egress + 16 inode-guard + 9 baseline kill-responder + 196 twenty-eight-hook LSM checks per guest | Executed on the exact final artifact `034c7517…` / object `de280808…`; each guest had active `bpf` in its boot LSM list; evidence under `evidence/rc8-kernel-matrix/`. Compatibility and the bounded harness checks below only; not qualification. One explicit `NOT_RUN` containment-armed LSM check per guest is not counted as PASS |
| Bare-host row (Ubuntu 26.04.1, `7.0.0-15-generic`) | `NOT_RUN` | Requires user interactive sudo; rc.8 was not executed on the host |
| Armed egress enforcement matrix (4 hooks) | `PASS` within the five guest rows — 14/14 per guest on the final artifact | Executed as part of each guest row; 4/4 hooks attached and armed TCP4/UDP4/TCP6 denial plus allowed non-blocked port observed |
| Exhaustive cgroup egress matrix (`egress_matrix_live.py`) | `NOT_RUN` | Not executed against the final rc.8 artifact; 96/96 per guest remains historical rc.6 evidence only |
| Per-hook BPF-LSM armed matrix (twenty-eight hooks including `inode_link`, `inode_getattr`, `bpf_map`, `task_alloc`, `sb_pivotroot`, `task_kill`, `bpf`, `inode_setxattr`, `inode_removexattr`, `file_ioctl` and the mount guards; plus cross-kernel ABI variant coverage) | `PASS` within the five guest rows — 196/196 per guest on the final artifact | Executed as part of each guest row; one containment-armed `lsm/socket_create` check per guest is explicitly `NOT_RUN`, not counted as PASS |
| Kill-responder edge matrix (`kill_responder_matrix_live.py`) | `NOT_RUN` | Only the 9/9 baseline kill-responder checks ran within each guest row; the standalone edge matrix was not executed against the final rc.8 artifact |
| Real host containment (`contain_host` / `lift_containment`) on a disposable VM | `NOT_RUN` | Not executed against the final rc.8 artifact; 168/168 on Debian 13 remains historical rc.6 evidence only |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `NOT_RUN` | Not executed against the final rc.8 artifact |
| Phase 2 posture upload and `set_posture` / `scan_posture` | `NOT_RUN` | Not executed against the final rc.8 artifact |
| Live WARDEN Cloud / SENTINEL delivery | `NOT_RUN` | No authorized endpoint, tenant, credential or permission; not executed against the final rc.8 artifact |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` | Capacity guards make a natural full-map insert unreachable on this object |
| Clean-host install/service/reload/deadman row | `NOT_RUN` | Not executed against the final rc.8 artifact; rc.6 installer evidence is historical only |
| 24 h soak | `NOT_RUN` | No soak has run on the final rc.8 candidate binary/object; `docs/release/RC8_SOAK_PLAN.md` pre-registers the plan for `034c7517…` / `de280808…` |

`NOT_RUN`, `BLOCKED` and `SKIP` are never reported as `PASS`. The current
candidate remains `NOT_QUALIFIED`.

#### 1.2.1 Superseded rc.8 intermediate artifacts, objects and evidence

Several unpublished rc.8 builds preceded the final candidate. They were never
qualified, their qualification evidence (if any) does not transfer, and they
must never be paired with the final object `de280808…` or final artifact
`034c7517…`:

- Host-built rc.8 candidate artifact
  `a66ac5a5cb262c1a2c746766f9f592c52a5b6c3ed167ae1d68eb54520661acd1`
  (10,050,080 bytes, `GLIBC_2.39`, built on the Ubuntu 26.04.1 host): never
  qualified.
- Container-built rc.8 candidate artifact
  `86608833c2971277e91c2d27b94f56bc8a0a0b6eebcd12619550747f99c62e72`
  (10,045,080 bytes): loader-rejected.
- Container-built rc.8 candidate artifact
  `dcf413fb68c43ea0fbd55c59b4edb68f1c3596614d19bd446575497d2b83feba`
  (10,045,080 bytes) paired with object
  `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`
  (2,469,968 bytes, FNV-1a `d12ae3a702f080f5`): verifier-rejected on the
  Debian 12 `6.1.0-58-amd64` guest; no final qualification evidence.
- Intermediate artifacts
  `b528f1b9e4c62b011c9cb51172a232294cbc62293b68e91b74ca051c59e93542`
  (9,999,672 bytes) and
  `4fb6df360b6a7e8693cb8dcc09408ef88561f171c36ebc42cfdbba28c9036b20`
  (9,999,992 bytes): superseded, never qualified.
- Wave-4 local binary
  `99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac`
  (9,780,744 bytes) paired with object
  `9dab3b20a605d8785c75f2121dc957cbfed2be7867936d02088d084699d2db4d`
  (2,317,440 bytes, FNV-1a `82e0dbc56ff0a215`): superseded, never qualified
  for rc.8.
- Intermediate artifact
  `4b6ecf7b4e8c4546a838918304da8092a5a6c8d1d5e4f8c9c41c5acd3c70de00`
  (10,000,920 bytes) paired with object
  `8a4202134678cbea68bfc61acf436233e8efd10120c4a9cab5fdad5b5df79226`
  (2,425,352 bytes, FNV-1a `d36e269d7808fa88`): superseded intermediate.
- Intermediate artifact `eecf464b…` (9,882,392 bytes) paired with object
  `17624b5d…` (2,306,848 bytes, FNV-1a `f540e04e7027d75b`): superseded
  intermediate (full digests not retained here).
- First branchless object
  `9a94a6537a818da54975bd0c4213daef3e76c7b54af5cac2ae8a7ff9ae1fbe9b`
  (2,310,544 bytes): verifier-failed and superseded.
- Earlier rc.8 objects `f404234c…` (2,424,528 bytes, FNV-1a
  `e51b4cf111987aab`), the raw incoming Wave-8 object `838794a0…`
  (2,680,952 bytes, FNV-1a `b44b44923b993b42`), and the 2026-12-18 build
  artifacts `cd61c76c…` / `37e78c65…`: all historical or superseded and not
  qualified.

Before the final rebuild, earlier rc.8 harness runs on superseded binaries or
objects (including archived pre-rerun evidence and pre-fix test binaries under
`/tmp/opencode/old-evidence/`) were discarded and are not final results. The
five guest rows reported in §1.2 were rerun from scratch on artifact
`034c7517…` / object `de280808…`. RC.8 object inspection on the final object
showed 82 program sections (tp 4, kprobe 23, fentry 9, kretprobe 5, fexit 6,
lsm 28, cgroup 4, cgroup_skb 2, xdp 1), 89 defined FUNC symbols including
`guard_mount_inode_slow` (88 program symbols), 73 logical programs, 6
cross-kernel ABI variants and 9 `fentry` trampolines; the final binary reaches
`eBPF sensors attached` and `entering event loop` on Debian 12, and the
standalone sweep loads 88 programs except five inactive ABI variants that are
not used on that kernel.

### 1.3 Historical Release Candidate 7 evidence (not rc.8 qualification)

Release Candidate 7 was an unpublished, unqualified candidate: artifact
`a5c297e8…` / rebuilt object `5cec550c…` (2,063,088 bytes, 64 entries / 52
logical programs / 9 BPF-LSM hooks). Every privileged qualification row was
`NOT_RUN` for that object, and its evidence does not transfer to rc.8.

### 1.4 Historical Release Candidate 6 evidence (not rc.8 qualification)

The subsections below preserve the rc.6 record for artifact `80828fb0…` /
object `241dd44b…` only. The rc.6 candidate ran five guest-kernel rows
(655 PASS / 0 FAIL / 0 BLOCKED, 131 per guest, including a 14/14 armed egress
matrix and a 74/74 eight-hook per-hook matrix on 5.14, 5.15, 6.1, 6.8 and
6.12), a bare-host row on Ubuntu 26.04.1 (57 PASS / 0 FAIL / 0 BLOCKED in
clean-config isolation; the raw host-config attempt 57 PASS / 1 FAIL is
preserved, not counted as PASS), standalone exhaustive egress 96/96 per guest,
kill-responder edge matrix 49/49 per guest, and real host containment
168/168 on one Debian 13 disposable VM. Its 24 h soak was `NOT_RUN`. That
record does not transfer to the rc.8 object.

### Historical Release Candidate 6 candidate (five guest rows, eight-hook and kill-responder edge matrices on five guests, and bare-host row executed; not fully qualified; applies only to artifact `80828fb0…` / object `241dd44b…`)

#### 1.1 Method and harness

One row is one run of `scripts/qualification/run_guest_matrix.sh` on one guest.
The orchestrator executes five durable harnesses and counts their
`CLASSIFICATION:` lines; a `BLOCKED` or `SKIP` line is never counted as a
`PASS`, and the three classes are counted separately into a per-guest
`RESULT.txt`. The bare-host row (§1.2.1) executed the first four harnesses
only (57 checks); the eight-hook matrix was not run on the bare host.

| Harness | Checks | What it covers |
|---|---|---|
| `scripts/qualification/guest_row.sh` | 18 | artifact SHA-256 and `--version` identity, five read-only self-test rows, empty-config inertness, the four generated profiles under `--config-validate --strict` and `--check --strict`, a live observe attach with a clean `SIGTERM` exit, a live `/etc/cron.d` persistence detection, and four privileged kernel tests (`preopened_fd_guard`, `xdp_cgroup_privileged`, `rc2_network_and_lsm_matrix`, `freeze_thaw_privileged`) |
| `scripts/phase6_privileged_validation.sh` | 14 | the armed egress matrix: config refusals, no-agent baseline, client cgroup confinement, shadow allow with a shadow counter hit and a `SHADOW` statement, live `ARMED` attach reporting `hooks 4/4`, armed TCP4 / UDP4 / TCP6 denial, an armed denial counter, and an allowed connect on a non-blocked port |
| `scripts/qualification/inode_guard_live.sh` | 16 | shadow allow + medium finding + no HIGH record, armed `-EPERM` for read/write/unlink, inode intactness, authorised uid 65534 still allowed, HIGH denial records, and a `SIGHUP` disarm that restores access |
| `scripts/qualification/kill_responder_live.sh` | 9 | throwaway cgroup leaf, anchored uid-65534 victim, an outside `SIGTERM` that the victim survives, responder takedown of the signal sender, and an unprotected control that still dies |
| `scripts/qualification/kill_responder_matrix_live.py` | 49 | standalone run on each of the five disposable guests (245 checks total, not part of the 131-check `run_guest_matrix.sh` total): safe defaults with every `respond.kill_*` false observing the same four classes and killing nobody; repeated outside signals at one anchored uid-65534 victim; an unprotected control; a protected sender refused with `action=refused`; `SIGHUP` disarm and re-arm proven by behaviour; and live `kill_reverse_shell` (app-context shell exec and unsanctioned loopback connect), `kill_privilege_escalation` (real euid→0 raise) and `kill_ransomware` (watched-name unlink) |
| `scripts/qualification/eight_hook_matrix.py` | 74 | per-hook eight-hook armed matrix: each of the eight BPF-LSM hooks (`file_open`, `mmap_file`, `inode_unlink`, `inode_rename`, `inode_setattr`, `file_permission`, `file_mprotect`, optional `inode_rmdir`) × eight cases (shadow allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid 65534 allow, unrelated control allow, `SIGHUP` disarm allow + shadow finding), plus ten global checks (environment, exact artifact SHA-256, both config checks, shadow startup, seven required loader hook rows attached, optional `inode_rmdir` attached, `SIGHUP` reload to arm=true and arm=false, and pre-opened `file_permission` fd content intact) |
| `scripts/qualification/containment_live.py` | 168 | standalone run on one disposable VM (not part of the 131-check `run_guest_matrix.sh` total): real host containment through the shipped daemon, cgroup v2 egress hooks, native XDP on a throwaway veth pair and a loopback WardenCloud mTLS/SSE control plane — baseline traffic, signed `contain_host`/`lift_containment`, lifeline reachability, non-lifeline TCP4/UDP4/TCP6/UDP6 `EPERM`, XDP ingress drop, real map catchalls, signed findings ingest, diagnostics while contained, armed denial counter, session severing, restart rehydration and fail-open detach, `SIGHUP` reapply, `auto_lift_secs` deadline, `emergency_disarm` latch and no-hooks refusal |
| `scripts/qualification/egress_matrix_live.py` | 96 | standalone run on each of the five disposable guests (480 checks total, not part of the 131-check `run_guest_matrix.sh` total): exhaustive live cgroup egress matrix through the real daemon — direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, rule change while armed with generation advance, disarm back to shadow with counter proof, `extra_cgroups`, sibling confinement, non-matching port/protocol/address controls, and `cgroup_path` change classification with restart-required warning followed by a restart that moves enforcement and detaches the old cgroups |

The containment harness runs standalone on the Debian 13 disposable guest and
is not counted in the 131-check guest-row total. It attaches native XDP only to
a throwaway veth pair, creates one throwaway cgroup v2 leaf and network
namespace, and never touches the guest's primary interface. The exhaustive
egress matrix harness also runs standalone on each of the five guests (not
counted in the 131-check total); it uses one throwaway loopback-only network
namespace, three throwaway cgroup v2 leaves (primary, extra, sibling) and one
throwaway daemon, and never touches the guest's primary interface.

The kill-responder edge harness also runs standalone on each of the five guests
(not counted in the 131-check total). It uses one throwaway cgroup v2 leaf, one
throwaway root-owned work directory, throwaway victim/protected-sender/
privilege-raise binaries, one loopback-only listener and one throwaway daemon,
and it re-verifies that no agent process, cgroup, listener or work process
survives. The trigger file that the uid-65534 protected sender polls lives in
`/tmp` because `/root` is not traversable by that uid; the work directory is
`0711` for the same reason.

The eight-hook harness runs the shipped `warden` binary against an unredacted
local `127.0.0.1:0` HTTP finding sink. In shadow mode every unauthorised
operation is allowed and emits a medium `endpoint:access_denied` finding
(`denied=false`, `reason=guarded_access_shadow`) with the matching hook,
guarded `(dev, ino)` and intent; after a `SIGHUP` reload to `arm=true` the same
operation returns `EPERM` (with file/metadata state unchanged and, for
`file_permission`, pre-opened fd content intact) and emits a HIGH finding
(`denied=true`, `reason=guarded_access_denied`). Authorised uid 65534 and an
unrelated control operation are allowed in every hook row, and a final `SIGHUP`
reload to `arm=false` restores access and shadow findings. The optional
`inode_rmdir` guard pins a non-root ancestor directory, uses `rmdir` on a
non-empty guarded ancestor (reaching the filesystem and returning `ENOTEMPTY`
when allowed, `EPERM` when armed), and reports the `unlink` access hook by
design. The armed `mmap_file` case uses a pre-opened fd so `lsm/mmap_file`
itself is exercised rather than being stopped earlier at `file_open`. The
harness also asserts the exact rc.6 artifact SHA-256 before running.

The egress harness exercises the shipped agent binary's own attach path — the
path that failed in rc.5 — and requires the agent log to report
`ARMED` with `hooks 4/4`, not merely that an attach call returned. The
privileged kernel tests are Rust integration binaries built from the same
revision; `xdp_cgroup_privileged` attaches a real `XDP` `DRV` program on a
`veth` pair plus a `cgroup_skb` program, `rc2_network_and_lsm_matrix` runs a
live IPv6 loopback UDP probe, and `freeze_thaw_privileged` drives the real
cgroup v2 freezer through `remote_control::set_cgroup_freeze`.

Guest configuration was identical on all five rows: `bpf` present in the boot
`lsm=` list where the distribution did not enable it by default (Ubuntu 22.04
and 24.04; guest boot configuration, not a Warden code change), a C compiler
for the responder victim, and `io_uring_disabled=0`, so no row needed a
kernel-disabled `SKIP`.

#### 1.2 Guest rows on artifact `80828fb0…` (object `241dd44b…`)

| Kernel / distribution | PASS | FAIL | BLOCKED | Notes |
|---|---|---|---|---|
| Debian 13, `6.12.121+deb13-amd64` | 131 | 0 | 0 | full harness; armed egress 14/14; inode guard 16/16; kill responder 9/9; eight-hook 74/74 |
| Debian 12, `6.1.0-58-amd64` | 131 | 0 | 0 | full harness; armed egress 14/14; inode guard 16/16; kill responder 9/9; eight-hook 74/74 |
| Rocky Linux 9.9, `5.14.0-741.34.1.el9_9.x86_64` | 131 | 0 | 0 | full harness; armed egress 14/14; inode guard 16/16; kill responder 9/9; eight-hook 74/74 (the C compiler was installed in the guest for the victim) |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 131 | 0 | 0 | full harness; armed egress 14/14; inode guard 16/16; kill responder 9/9; eight-hook 74/74; `bpf` in the boot `lsm=` list |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 131 | 0 | 0 | full harness; armed egress 14/14; inode guard 16/16; kill responder 9/9; eight-hook 74/74; `bpf` in the boot `lsm=` list |

Totals for the five executed guest rows: **655 checks, 655 PASS, 0 FAIL,
0 BLOCKED**, 131 per guest on kernels 5.14, 5.15, 6.1, 6.8 and 6.12. The armed
egress matrix — the row that failed on rc.5 — is 14/14 on every one of the five
kernels, including a live `ARMED` attach that reports `hooks 4/4`, armed
TCP4 / UDP4 / TCP6 denial, a recorded armed denial counter, and an allowed
connect on an unblocked port. The eight-hook armed matrix is 74/74 on every one
of the five guest kernels.

Because rc.5 never attached a cgroup link, none of its armed-egress claims were
ever exercised. rc.6 is the first build in this line on which the armed egress
path has run at all.

#### 1.2.1 Bare-host row on artifact `80828fb0…` (object `241dd44b…`)

The bare-host row ran on the Ubuntu 26.04.1 host kernel `7.0.0-15-generic`
with the same artifact and test binaries, through the same four harnesses:
`guest_row.sh` (18 checks), `phase6_privileged_validation.sh` (14),
`inode_guard_live.sh` (16) and `kill_responder_live.sh` (9). The eight-hook
matrix was not run on the bare host, so this row remains the 57-check set.

The initial execution used the live host configuration and produced **57 PASS
/ 1 FAIL / 0 BLOCKED**. The single failure was `selftest.exit`: the host has a
pre-existing `/etc/warden/warden.toml` (dated 2026-10-10, mode `0640`) that
`--config-validate` rejects (`enforce.guarded_files[0]` names
`authorized_uid = 0` with `allow_root = false`, with legacy schema warnings).
The artifact correctly refused the invalid policy; the other 57 checks passed.
That raw run, including its `selftest.exit` failure, is preserved and is **not**
counted as PASS.

A clean-config execution of `guest_row.sh` then ran in a private mount
namespace (`unshare -m --propagation private`) with `/etc/warden` masked by a
tmpfs, matching the five guests where no installed configuration exists; the
host configuration was verified unchanged after the run. It passed 18/18
checks (`row_rc=0`, `RESULT row DONE failures=0`). Combined with the 14/14
egress, 16/16 inode-guard and 9/9 kill-responder logs from the same host run,
the isolated bare-host row is **57 PASS / 0 FAIL / 0 BLOCKED**. This is
compatibility evidence for one Ubuntu 26.04.1 host kernel, not
qualification. The separate `/etc/warden/warden.toml` validation failure is
also recorded in `PRQ_08_INSTALLER_OPERATOR_REPORT.md`.

#### 1.3 Live control-plane and posture tests (Debian 13 guest)

Three ignored cross-process tests were built from the same revision, copied to
the Debian 13 guest and run as root against the real `WardenCloud` binary:

| Test | Result | What it exercised |
|---|---|---|
| `tests/live_cloud_e2e.rs` | `PASS` (1/1) | mTLS enrollment, TLS TOFU Ed25519 pinning, persistent SSE stream, signed `kill_process` (SIGTERM of a live process), `quarantine_file` (file moved), `fetch_forensics` snapshot, `contain_host`/`lift_containment` through the containment controller with simulated kernel maps, and ACKs observed back on WardenCloud |
| `tests/phase2_posture_e2e.rs` | `PASS` (1/1) | posture upload, CVE/drift computation, and the `scan_posture` command round-trip over the same live stream |
| `tests/live_cloud_freeze_thaw.rs` | `PASS` (1/1) | real signed `freeze_cgroup`/`thaw_cgroup` round-trip against WardenCloud on a disposable cgroup v2 leaf: kernel `cgroup.freeze=1` with the workload stalled, ACKed read-back summary, `cgroup.freeze=0` with the workload resumed, and a signed reserved `init.scope` target refused by the product and ACKed `FAILED` with kernel state unchanged |

Boundary: the containment controller in `live_cloud_e2e` uses simulated egress
and LPM maps, so it proves the persistent state machine, lifeline handling and
lift path, **not** that cgroup egress/XDP enforcement isolates a real host. The
signed cloud freezer round-trip in `live_cloud_freeze_thaw` executes the
shipped product executor and ACK path in the test process against the real
WardenCloud server and a real disposable cgroup v2 leaf; the underlying freezer
path is also exercised live at kernel level on all five guests by
`tests/freeze_thaw_privileged.rs`. The separate real host-containment run is
recorded in §1.3.1.

#### 1.3.1 Real host containment on a disposable VM (Debian 13)

`scripts/qualification/containment_live.py` drove the shipped rc.6 daemon and
the real WardenCloud binary (`1a362e95…`) on the Debian 13 guest
(`6.12.121+deb13-amd64`) inside one throwaway cgroup v2 leaf, one throwaway
network namespace/veth pair and a loopback mTLS/SSE control plane; the guest's
primary interface was never touched. Result: **168 PASS / 0 FAIL / 0 BLOCKED**
(exit 0). With signed commands issued through WardenCloud's REST API and
delivered over the agent's real stream, the harness proved: baseline
TCP4/UDP4/TCP6/UDP6 egress and ingress plus cloud reachability; a `contain_host`
ACK, node state and persisted `cloud_containment.json`; lifeline TCP4/TCP6 and
cloud reachability during containment; non-lifeline TCP4/UDP4/TCP6/UDP6 egress
`EPERM`; lifeline allow versus non-lifeline drop through the XDP ingress
shield; real `bpftool` map catchalls (`xdp_shun_v4/v6`, `egress_lpm_v4/v6`);
signed findings ingest (26 findings accepted); `collect_diagnostics` while
contained; the kernel `armed_denied` counter; `kill_sessions` severing one
controlled PTY holder while the daemon and a non-PTY control survived;
`lift_containment` restoring traffic and clearing map entries and state; daemon
restart rehydration plus fail-open detach before restart and stream reconnect; a
`SIGHUP` reapply; the `auto_lift_secs=60` deadline log, state removal and traffic
restoration; `emergency_disarm` clearing the cloud node flag, its sticky
`SIGHUP` latch, and a subsequent re-contain/lift; and a daemon with no kernel
network hooks refusing `contain_host` and ACKing it `FAILED` without writing a
state file.

Boundary: one disposable Debian 13 VM, one kernel, one profile, one veth pair;
not a host-wide proof, not run on the bare host, and not a soak. After a local
`auto_lift_secs` deadline, WardenCloud still reports the node `contained=true`
because the agent has no command to ACK for a deadline-driven lift; local kernel
state and traffic are restored, but the cloud flag stays stale until an operator
sends `lift_containment`.

#### 1.3.2 Live kill-responder edge matrix (five guests)

`scripts/qualification/kill_responder_matrix_live.py` drove the shipped rc.6
daemon's real detect → responder → `pidfd_send_signal` path inside each of the
five disposable guests. Result: **49 PASS / 0 FAIL / 0 BLOCKED on every guest,
245 PASS total** (exit 0), with cleanup verified on every guest (no leftover
agent, cgroup, listener or work process). It used one throwaway cgroup v2 leaf,
one throwaway root-owned work directory, throwaway victim/protected-sender/
privilege-raise binaries, a loopback-only listener and one throwaway daemon; the
guests' primary interfaces and system configuration were never touched.

On each kernel the harness proved:

- safe defaults: `mode=enforce` with all four `respond.kill_*` false emitted
  `action=observed` for the same shell-exec, unsanctioned-connect,
  privilege-raise and watched-file classes, logged no `ENFORCED:` line, and
  killed no actor;
- repeated takedown: two successive outside `SIGTERM`s at one anchored
  uid-65534 victim left the victim alive each time and killed each sender
  through `endpoint:self_tamper action=killed`;
- an unprotected control: its sender survived and the control victim died from
  the plain signal;
- protected sender refusal: a uid-65534 process that is itself in the protected
  set signalled another protected process; the responder logged
  `refusing to kill … protected (live on-demand check)` and `action=refused`,
  and neither process was killed;
- `SIGHUP` disarm and re-arm of `kill_takedown_attacker` while the daemon kept
  running: after disarm the sender survived and no new `action=killed` appeared;
  after re-arm the next sender was killed and the victim survived;
- the remaining live kill classes: `endpoint:process_creation action=killed`
  for an app-context shell exec, `endpoint:network_connect action=killed` for an
  unsanctioned loopback connect, `endpoint:privilege_change action=killed` for a
  real `setresuid` raise to euid 0, and `endpoint:file_tamper action=killed` for
  a watched-name unlink.

Boundary: PID-reuse refusal, self/init refusal and the `Unproven`/
`Unverifiable` identity branches are proven by unit tests only and are not
claimed as live runs here; the harness records that boundary in its summary.
Loopback traffic only; one anchored victim per phase; one `SIGHUP`
disarm/re-arm cycle; not run on the bare host and not a soak.

#### 1.4 Open qualification rows on this object

| Qualification check | Status | Boundary |
|---|---|---|
| Five guest-kernel rows on this object | `PASS` (655 PASS / 0 FAIL / 0 BLOCKED; 131 per guest) | See §1.2; includes eight-hook matrix 74/74 on each guest; compatibility evidence, not qualification |
| Armed egress enforcement on this object | `PASS` on five guest kernels (14/14 each) | Only the five-guest, single-profile matrix; see the eight-hook row below |
| Exhaustive cgroup egress matrix on this object | `PASS` on five guest kernels (96/96 each; 480 PASS / 0 FAIL / 0 BLOCKED standalone) | `scripts/qualification/egress_matrix_live.py` uses one throwaway loopback-only network namespace and three throwaway cgroup v2 leaves (primary, extra, sibling). Covers direct TCP4/UDP4/TCP6/UDP6; `SIGHUP` shadow→armed and armed→shadow with counter proof; rule change while armed with generation advance 2→3; `extra_cgroups`; sibling/unattached confinement; non-matching port, protocol and address controls in both families; `cgroup_path` change classified C with restart-required warning, old cgroups disarmed/cleared and new path not enforced, then a restart that enforces the new path and detaches the old cgroups. Boundary: loopback-only traffic; at most two attached cgroups plus one sibling; one `cgroup_path` change/restart cycle; `pkt_arm` stayed false so no established-connection cutoff test; E-09 `map_full` forced insert still `NOT_RUN` (a live probe showed over-capacity configs are refused at `--check` before attach, and the insert path evicts dynamic entries first, so no natural full-map insert is reachable on this object); a policy summary reports 8 exact keys for 4 deny rules (specific-port plus port=0 companion keys); not run on the bare host and not a soak |
| Kill-responder edge matrix on this object | `PASS` on five guest kernels (49/49 each; 245 PASS / 0 FAIL / 0 BLOCKED standalone) | `scripts/qualification/kill_responder_matrix_live.py`: safe defaults with all `respond.kill_*` false, repeated takedown at one anchored victim, unprotected control, protected-sender `action=refused`, `SIGHUP` disarm/re-arm proven by behaviour, and live `process_creation`/`network_connect`/`privilege_change`/`file_tamper` kills. PID-reuse, self/init and unproven/unverifiable identity branches remain unit-test-only; loopback-only traffic; not run on the bare host and not a soak |
| Bare-host row | `PASS` on Ubuntu 26.04.1, `7.0.0-15-generic` (57 PASS / 0 FAIL / 0 BLOCKED with host config isolated) | See §1.2.1: the raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the host's pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS; the eight-hook matrix was not run on the bare host; compatibility evidence for one host kernel, not qualification |
| Eight-hook armed-enforcement matrix on this object | `PASS` on five guest kernels (74/74 each); `NOT_RUN` on the bare host | Seven required BPF-LSM hooks plus the optional `inode_rmdir` hook independently exercised for shadow allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid allow, unrelated control allow, and `SIGHUP` disarm + shadow finding; plus artifact identity, config checks, loader attachment rows and `SIGHUP` reload arm=true/arm=false. `inode_rmdir` reports the `unlink` hook by design. Not a soak or real-environment proof |
| Host containment (`contain_host` / `lift_containment`) on a disposable VM | `PASS` on one Debian 13 disposable VM (`6.12.121+deb13-amd64`): 168 PASS / 0 FAIL / 0 BLOCKED (`scripts/qualification/containment_live.py`); `NOT_RUN` on the bare host | Real daemon, real cgroup v2 egress hooks, native XDP on a throwaway veth pair and real WardenCloud mTLS/SSE; covered lifeline reachability, non-lifeline TCP4/UDP4/TCP6/UDP6 `EPERM`, XDP ingress drop, map catchalls, signed findings ingest, diagnostics while contained, armed denial counter, session severing, lift/map/state cleanup, restart rehydration and fail-open detach, `SIGHUP` reapply, `auto_lift_secs` deadline, `emergency_disarm` latch and no-hooks refusal. One VM/kernel/profile, not a soak or qualification proof; after local auto-lift the cloud node `contained` flag stays `true` until `lift_containment` |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `PASS` (live on Debian 13; freezer kernel path also `PASS` on five guests) | `kill_process`, `quarantine_file` and `fetch_forensics` **PASS** live on Debian 13; the real signed `freeze_cgroup`/`thaw_cgroup` round-trip stopped and resumed a real disposable cgroup v2 workload and ACKed read-back summaries on WardenCloud, with a reserved `init.scope` target ACKed `FAILED` and kernel state unchanged. The live cloud tests execute the shipped executors and ACK path in the test process against real WardenCloud, not a long-running daemon deployment; freezer-kernel interaction with the armed matrix and soak is unmeasured |
| Phase 2 posture upload and `set_posture` / `scan_posture` | `PASS` (live, Debian 13) | One live Agent ↔ WardenCloud run; no qualified production deployment or soak |
| 24 h soak on this object | `NOT_RUN` | Deferred to a dedicated server; no soak has run on the rc.6 artifact |
| Live SENTINEL / WARDEN Cloud delivery | `NOT_RUN` | No authorized endpoint, tenant, credential, or permission |

A `SKIP`, `BLOCKED`, or `NOT_RUN` is never reported as a `PASS`. The five guest
rows, the bare-host row and the single-VM containment run do not qualify the
object; the unrun 24 h soak, the remaining kill-responder
default-safety, clean-host and E-09 rows, bare-host containment
and eight-hook rows, live SENTINEL delivery and the other open rows above keep
the candidate `NOT_QUALIFIED`.

### Release Candidate 5 candidate (previous artifact, historical)

> **This section does not qualify rc.6, and part of it was wrong when written.**
> The rc.5 artifact `890af731…` could not attach *any* cgroup egress hook: aya
> 0.13 forwarded `CgroupAttachMode::AllowMultiple` as `bpf_link_create.flags`,
> and the kernel's cgroup link path rejects non-zero flags with `EINVAL`. The
> five rows below passed the checks that do not depend on that attach, but the
> armed egress enforcement row was a **failure** on every kernel, not a
> qualification. The rc.5 artifact is superseded by rc.6 and must not be used.
> Its 98 PASS figures apply to `890af731…` / object `241dd44b…` only.

#### 5.1 Method and harness

Each row ran the rc.3 check set (17 kernel checks + 2 artifact-identity checks)
plus one verifier `loadall` probe: 20 classifications per row. The harness ran
as root inside a disposable Incus VM with a working VM agent; the object was
never loaded on the development host (`unprivileged_bpf_disabled=2`). The
binary under test is the portable artifact named above; every row printed
`warden 0.1.0-rc.5 — eBPF object 1744440 bytes (fnv-1a 242f69259ab6f9b3)` and
the same embedded-object classification.

The `loadall` probe cannot load the shipped object byte-for-byte: the object
carries six kernel-ABI variant programs in three pairs, and the daemon selects
one program per pair from host BTF (UDP send/recv arity and `inode_setattr`
arity). `bpftool prog loadall` loads both halves of each pair, so on any kernel
one half is rejected. The probe therefore loads an ABI-cut object compiled
from the same sources with the three programs the loader would *not* select on
that kernel removed:

| Kernel family | Programs kept | Expected pins |
|---|---|---|
| Linux >= 6.9 (Debian 13) | new UDP variants + 3-arg `inode_setattr` | 60 |
| Linux 5.19–6.8 (Debian 12, Ubuntu 24.04) | new UDP variants + 2-arg legacy `inode_setattr` | 60 |
| Linux < 5.19 (Rocky 9, Ubuntu 22.04) | legacy UDP variants + 2-arg legacy `inode_setattr` | 60 |

This is a verifier probe of the other 60 programs, not a load of the shipped
bytes; the shipped object's selected-variant load is covered by the daemon runs
in each row. On Ubuntu 22.04 the 5.15 kernel rejected the object's BTF image
with `Invalid btf_info kind_flag` (`-22`), which libbpf treats as optional and
after which it pins programs by section name; the probe still returned 0 with
60 pins, and the agent's own BTF path (which sanitizes the image) attached every
required fentry/fexit/LSM program.

#### 5.2 Guest rows on object `241dd44b…`

| Kernel / distribution | PASS | FAIL | SKIP | Notes |
|---|---|---|---|---|
| Debian 13, `6.12.121+deb13-amd64` | 20 | 0 | 0 | full harness; `loadall` 60/60; io_uring sensor active |
| Debian 12, `6.1.0-58-amd64` | 20 | 0 | 0 | full harness; `loadall` 60/60; io_uring sensor active |
| Rocky Linux 9.9, `5.14.0-741.34.1.el9_9.x86_64` | 18 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel sets `io_uring_disabled=2`, probe `EPERM`; a SKIP is never reported as PASS |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 20 | 0 | 0 | full harness; `loadall` 60/60 with section-derived pin names (BTF load `-22`, see §1.1); `bpf` in the boot `lsm=` list |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 20 | 0 | 0 | full harness; `loadall` 60/60; `bpf` in the boot `lsm=` list |

Totals for the five executed guest rows: **100 checks, 98 PASS, 0 FAIL, 2 SKIP**.
Every row also passed the armed inode guard (`guard.deny`: read and write of the
guarded file refused with `EPERM`), the attacker-takedown responder, the
pre-opened-fd LSM denial test (read/write/ftruncate/fchmod all `EPERM`), the
XDP `DRV` + `cgroup_skb` attach test, and the IPv6 loopback liveness probe.

#### 5.3 Live control-plane and posture tests (Debian 13 guest)

Two ignored cross-process tests were built from the same revision, copied to
the Debian 13 guest and run as root against the real `WardenCloud` binary:

| Test | Result | What it exercised |
|---|---|---|
| `tests/live_cloud_e2e.rs` | `PASS` (1/1) | mTLS enrollment, TLS TOFU Ed25519 pinning, persistent SSE stream, signed `kill_process` (SIGTERM of a live process), `quarantine_file` (file moved), `fetch_forensics` snapshot, `contain_host`/`lift_containment` through the containment controller with simulated kernel maps, and ACKs observed back on WardenCloud |
| `tests/phase2_posture_e2e.rs` | `PASS` (1/1) | posture upload, CVE/drift computation, and the `scan_posture` command round-trip over the same live stream |

Boundary: the containment controller in `live_cloud_e2e` uses simulated egress
and LPM maps, so it proves the persistent state machine, lifeline handling and
lift path, **not** that nftables/cgroup enforcement isolates a real host.
`freeze_cgroup`/`thaw_cgroup` were not exercised live. Actual host containment
remains `NOT_RUN`.

#### 5.4 Open qualification rows on this object

| Qualification check | Status | Boundary |
|---|---|---|
| Five guest-kernel rows on this object | `PASS` (98 PASS / 0 FAIL / 2 SKIP) | See §1.2; 2 SKIPs are kernel-disabled io_uring on Rocky 9 |
| Bare-host row | `NOT_RUN` | Host has `unprivileged_bpf_disabled=2` and no non-interactive root; the rc.3 host row was `BLOCKED` |
| Eight-hook armed-enforcement matrix on this object | `NOT_RUN` | Only the inode-guard and pre-opened-fd denial paths ran armed; the full allowed/event/disarm matrix is still open |
| Host containment (`contain_host` / `lift_containment`) on a disposable VM | `NOT_RUN` | Live test used simulated maps; lifeline, session sever, auto-lift, restart recovery and lockout scenarios are open |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `PARTIAL` | `kill_process`, `quarantine_file` and `fetch_forensics` **PASS** live on Debian 13; `freeze_cgroup`/`thaw_cgroup` were not run live |
| Phase 2 posture upload and `set_posture` / `scan_posture` | `PASS` (live, Debian 13) | One live Agent ↔ WardenCloud run; no qualified production deployment or soak |
| 24 h soak on this object | `NOT_RUN` | A pre-registered 70-minute smoke completed with 15 of 15 observed criteria `PASS`, but its verdict is `PARTIAL`: the 12-hour memory tail does not exist in 70 minutes, and the analyzer's mechanical `OVERALL: PASS` is not accepted. See `RC5_SOAK_SMOKE_DEVIATION.md` |
| Live SENTINEL / WARDEN Cloud delivery | `NOT_RUN` | No authorized endpoint, tenant, credential, or permission |

### Release Candidate 4 (previous source-only candidate, historical)

`0.1.0-rc.4` identified the same object
`241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` as a
source-only candidate and likewise had no matrix or soak run. It remains in the
ledger as its own historical row; rc.5 does not inherit any qualification from
it.

### Release Candidate 3 rebuild history (previous object)

The object committed with the rc.3 source candidate was
`69442fb36c4b60654d4558a6bca3f3f37875bc2fe94cb1ca300068468145e489`
(1,803,232 bytes, built with Debian clang 14). On Debian 12 / kernel
`6.1.0-58-amd64` it failed `privileged.xdp_cgroup` at load with
`BPF program is too large. Processed 1000001 insn` (limit 1,000,000). The same
`bpf/warden.bpf.c` and `bpf/warden.h` sources were recompiled with Ubuntu
clang 21.1.8, producing
`59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3`
(1,741,312 bytes, FNV-1a `e70e70569ffaaa01`). The rebuilt object passed the
same Debian 12 XDP/cgroup check in 1.49 s. Only the compiler changed; no source
line was revised to fit the verifier. `bpf/.built-from` records the source
digest `1125e08e…` for the shipped object.

### Release Candidate 3 matrix (previous object, historical)

Previous artifact `579f4436…`; object
`59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3`
(1,741,312 bytes, FNV-1a `e70e70569ffaaa01`). These rows executed on that
object and do not qualify rc.5.

| Kernel / distribution | PASS | FAIL | SKIP | Notes |
|---|---|---|---|---|
| Debian 12, `6.1.0-58-amd64` | 19 | 0 | 0 | full harness, incl. `io_uring`, LSM guard, XDP DRV + cgroup_skb |
| Debian 13, `6.12.121+deb13-amd64` | 19 | 0 | 0 | full harness |
| Rocky Linux 9.9, `5.14.0-741.34.1.el9_9.x86_64` | 17 | 0 | 2 | `env.io_uring` + `sensor.io_uring` **SKIP**: kernel sets `io_uring_disabled=2`; a SKIP is never reported as PASS |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 19 | 0 | 0 | full harness after adding `bpf` to the boot `lsm=` list (guest configuration, not a Warden code change) |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 19 | 0 | 0 | full harness after adding `bpf` to the boot `lsm=` list (guest configuration, not a Warden code change) |

Totals for the five executed guest rows: **95 checks, 93 PASS, 0 FAIL, 2 SKIP**.
Each row runs the 17 rc.2 kernel checks plus two artifact-identity checks
(`artifact.version`, `artifact.embedded_object`); the identity checks are not
kernel evidence. Every row is recorded under `warden-rc3-evidence/<row>/` with
`RESULT.txt`, the per-run logs and `artifact-sha256.txt`.

| Additional row | Status | Boundary |
|---|---|---|
| Ubuntu 26.04.1, `7.0.0-15-generic` (bare host) | `BLOCKED` | The host has no passwordless root path (`sudo -n` fails); the harness was not run on the host. A URL is never substituted for a blocked row. |
| Ubuntu 26.04 host kernel in a privileged container | supplementary only | 18 PASS / 1 FAIL (`respond.takedown`, kernel-global tgid vs container PID namespace). Not a host row and not counted in the matrix totals; it exercises the host kernel's BPF/LSM paths without host PID-namespace access. |

| Qualification check | Status | Boundary |
|---|---|---|
| Five guest-kernel rows on this object | `PASS` (harness) | 93 PASS / 0 FAIL / 2 SKIP; see the table above. This is compatibility evidence, not qualification |
| Bare-host row | `BLOCKED` | No root path on the Ubuntu 26.04 host; recorded as `BLOCKED`, never as `PASS` |
| 24 h soak on this object | `NOT_RUN` | A 6 h short soak (a deviation) ran: 15 of 16 criteria `PASS`, `soak.ring_drops` `FAIL` (329 startup events lost with the 256 KiB ring). It cannot satisfy the 24 h criterion; see `RC3_SHORT_SOAK_DEVIATION.md` and `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.2 |
| Armed-enforcement qualification on this object | `NOT_RUN` | The matrix runs the armed guard, guarded-file denial and takedown probes, but the full eight-hook allowed/event/disarm matrix is still open |
| Live SENTINEL / WARDEN Cloud delivery | `BLOCKED / NOT_RUN` | No authorized endpoint, tenant, credential, or permission; none invented |

A `SKIP`, `BLOCKED`, or `NOT_RUN` is never reported as a `PASS`. The guest
matrix does not qualify the object, and the missing bare-host
row and 24 h soak keep the candidate `NOT_QUALIFIED`.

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

The rc.3 guest matrix is complete for the five rows above. These boundaries
remain open and no rc.2 result is transferred:

| Blocker | Status |
|---|---|
| Bare-host Ubuntu 26.04 row | `BLOCKED` — no passwordless root path; the privileged-container run is supplementary and is not a host pass |
| Guest row on a kernel newer than 6.12 | `OPEN` — the five rows cover 5.14, 5.15, 6.1, 6.8 and 6.12; no 7.x guest was available |
| Rocky Linux 10 guest row | `NOT_RUN` on this host — the cached Rocky 10 image crashes in its UEFI boot loader (`X64 Exception Type - 06`, invalid opcode). The rc.2 Rocky 10.3 row ran on a rented AVX2 host and does not transfer |
| 24 h soak | `NOT_RUN` — a 6 h short soak ran instead (deviation, see `RC3_SHORT_SOAK_DEVIATION.md`); it passed 15 of 16 criteria but failed `soak.ring_drops` (329 startup events lost) and cannot satisfy the 24 h criterion |
| Full armed-enforcement matrix | `NOT_RUN` — the harness covers one deny probe, pre-opened-fd denial, XDP/cgroup attach and one takedown probe, not all eight LSM hooks in allowed/event/disarm cases |
| Live SENTINEL / WARDEN Cloud delivery | `BLOCKED / NOT_RUN` — no authorized endpoint or credential |
| Production certification | `BLOCKED` pending a 24 h soak and operational sign-off |

## 7. Decision (Release Candidate 2, historical)

The `0.1.0-rc.2` portable artifact `f170751f…` is **qualified on seven of the
seven planned rows** (Debian 12, Debian 13, Rocky Linux 9.9, Rocky Linux 10.3,
Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 host) with 115 PASS / 0 FAIL / 4 SKIP.
The Rocky Linux 10.3 row ran on a rented AVX2 host because the lab host's CPU
cannot boot that distribution; the substitution is stated above and is not
counted as a lab-host pass. This decision applies to the rc.2 artifact only.
The current `0.1.0-rc.3` candidate has no matrix and no soak, so its decision is
`NOT_QUALIFIED` (§1). The rc.2 result does **not** establish qualification:
the harness is not a soak, the 24 h soak completed with a `soak.cpu` **FAIL**
(mean 18.45 % > 15 %), and operational sign-off has not happened. See
`PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1 and
`WARDEN_PRODUCTION_QUALIFICATION.md` for the production gate.

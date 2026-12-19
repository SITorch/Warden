# WARDEN — FINAL-02 Production Qualification Decision

**Decision: `NOT QUALIFIED`. Status: `BLOCKED`.** Prepared 2026-11-24 as the
final authority for WARDEN-PRQ-FINAL-02. This document supersedes the PRQ-01
production decision for *this candidate* without reopening M16.

M16 remains `COMPLETED_WITH_LIMITATIONS` with readiness `LAB_VALIDATED`.
Nothing in FINAL-02 re-runs, regrades, or upgrades that historical verdict.

> **Release Candidate 8 Wave-6/7/8 addendum (2026-12-19):** the working tree remains `v0.1.0-rc.8`, an unpublished candidate now integrating the Wave-6, Wave-7 and Wave-8 hardening packages after review fixes. Its rebuilt BPF object is `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf` (2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, source digest `bc74aeb7…`, 82 program sections / 88 program symbols: 73 logical programs, 6 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-eight BPF-LSM hooks including `lsm/bpf` with dual 3-arg/4-arg ABI selection, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/inode_setxattr`, `lsm/inode_removexattr` and `lsm/file_ioctl`, plus 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). No release binary is built for this rebuilt object; the prior Wave-4 local binary `99fcaf4e…` (9,780,744 B) is superseded and must not be paired with it. The raw incoming Wave-8 object `838794a0…` (2,680,952 bytes, FNV-1a `b44b44923b993b42`) is superseded by the review fixes and local rebuild. Wave-6 adds `lsm/task_kill`, dual-arity `lsm/bpf` detach/update blocking, `lsm/sb_pivotroot`, dual-arity xattr guards and `lsm/file_ioctl` including `FS_IOC_ENABLE_VERITY`, with a dm-verity systemd fail-closed boundary; Wave-7 adds `WARDEN_GUARD_ALLOW_INIT`, own `cgroup.kill`/`cgroup.freeze` handling, a `BPF_MAP_FREEZE` gate with `WARDEN_BPFLOAD` telemetry before `enforce_armed()`, BTF arity preflight for xattr LSM hooks and coalesced SIGHUP handling; Wave-8 pins `self_cgroup_control_paths()` including `cgroup.procs`, detects cgroup drift, blocks `AF_PACKET`/`AF_XDP`/`SOCK_RAW` in `socket_create` during containment and enforces `guard_inode` plus full `anon_inode:[io_uring]` matching in `file_receive`. **No privileged qualification has been run against this object**: every guest-kernel compatibility, bare-host, armed-enforcement, per-hook BPF-LSM, exhaustive egress, containment, deep-remote-action, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host and 24 h soak row is `NOT_RUN`. The superseded 2026-12-18 rc.8 build (`cd61c76c…`), the superseded 2026-12-19 Wave-4 rc.8 build (artifact `99fcaf4e…` / object `9dab3b20…`) and all rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence remain historical for their own artifacts and must not be carried forward as qualification of the current Release Candidate 8 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 8 addendum (2026-12-18):** the working tree is `v0.1.0-rc.8`, an unpublished candidate integrating the Wave 1/Wave 2/Wave 3 hardening series. Its rebuilt BPF object is `cd61c76ca4321a99b189c8249206a931a6ef5506c0742271c8a1b44a4e155787` (2,311,040 bytes, FNV-1a `6ba6ed4a009da028`, 76 program sections / 79 program symbols: 67 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-two BPF-LSM hooks including the optional `lsm/inode_link`, `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`, `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount` and `lsm/socket_create`, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). It carries the Wave 1/Wave 2/Wave 3 source fixes: BPF lifecycle authorization, kernelfs mount exemptions, verified sticky-origin and ancestor-name classification, atomic staged quarantine rollback, attribute-read LSM guarding, kernel BPF-map write protection, taint propagation, guarded mount boundaries, container `AF_PACKET` socket blocking, bounded TCP DNS stream reassembly, transactional XDP allowlist updates and fail-visible runtime-config/containment cleanup. **No privileged qualification has been run against this object**: the guest-kernel compatibility matrix, bare-host row, armed egress and per-hook BPF-LSM matrices, real host containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak are all `NOT_RUN`. Historical evidence for rc.7 (`a5c297e8…` / `5cec550c…`), rc.6 (`80828fb0…` / `241dd44b…`), rc.5 (`890af731…`), rc.3 (`579f4436…` / `59e6447e…`), rc.2, rc.1 and FINAL-02 belongs only to those prior objects and must not be carried forward as qualification of the current Release Candidate 8 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 8 Wave-4 addendum (2026-12-19):** the working tree remains `v0.1.0-rc.8`, an unpublished candidate now integrating both the Wave-3 package and the Wave-4 post-audit hardening series. The local unqualified binary is 9,780,744 bytes, SHA-256 `99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac`; its rebuilt BPF object is `9dab3b20a605d8785c75f2121dc957cbfed2be7867936d02088d084699d2db4d` (2,317,440 bytes, FNV-1a `82e0dbc56ff0a215`, source digest `3c0a8412…`, 76 program sections / 79 program symbols: 67 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-two BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). Wave-4 adds fail-closed kernel executable binding, anonymous executable tainting via kprobe/fentry, canonical XDP allowlist and shun boundaries with 4096-bucket miss tracking, bounded priority spool isolation, PID-reuse identity refresh and re-verification, fail-closed CIS shadow authorization, recursive descendant-cgroup protected-PID freeze refusal, and hardened `/proc/<pid>/stat` parsing. **No privileged qualification has been run against this object**: every guest-kernel compatibility, bare-host, armed-enforcement, containment, deep-remote-action, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host and 24 h soak row is `NOT_RUN`. The superseded 2026-12-18 rc.8 build (artifact `37e78c65…` / object `cd61c76c…`) and all rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence remain historical for their own artifacts and must not be carried forward as qualification of the current Release Candidate 8 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 7 addendum (2026-12-17):** the working tree is `v0.1.0-rc.7`, an unpublished candidate built from `ee0f9ee` on branch `release/rc7`; its qualification artifact is `a5c297e8e41c2847a6f25e4c4f2af0f01faf711cf2754097caf2482520887a6d` (9,146,784 bytes) with rebuilt BPF object `5cec550c4583b104f3b899f00e7616c8cae7ed9c569c59a34b1f36a8ec49e6b9` (2,063,088 bytes, FNV-1a `69891dbc0257a604`, 64 entries: 52 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 30 observational sensors, 6 `fexit` counters, 9 BPF-LSM guarded-file hooks including the new optional `lsm/inode_link`). It fixes the RASA wave source issues: BPF lifecycle authorization, kernelfs mount exemptions, verified sticky-origin and ancestor-name classification, and atomic staged quarantine rollback with cleanup. **No privileged qualification has been run against this object**: the guest-kernel compatibility matrix, bare-host row, armed egress and per-hook BPF-LSM matrices, real host containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak are all `NOT_RUN`. Historical evidence for rc.6 (`80828fb0…` / `241dd44b…`), rc.5 (`890af731…`), rc.3 (`579f4436…` / `59e6447e…`), rc.2, rc.1 and FINAL-02 belongs only to those prior objects and must not be carried forward as qualification of the current Release Candidate 7 object. Production remains **NOT QUALIFIED**; rc.7 must not be tagged, published or treated as qualified.

> **Release Candidate 6 addendum (2026-12-15):** the working tree is `v0.1.0-rc.6`, an unpublished candidate whose BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries, unchanged from rc.4/rc.5). rc.6 exists to fix a real armed-egress defect in rc.5: aya 0.13 forwarded `CgroupAttachMode` as `bpf_link_create.flags`, the kernel rejected every non-zero value with `EINVAL`, and the rc.5 agent attached no cgroup egress program, so its armed egress row was a failure rather than a qualification. The three attach sites now request flags 0. On the rc.6 portable artifact `80828fb0…`, five guest-kernel rows executed (5.14, 5.15, 6.1, 6.8, 6.12) with **655 checks: 655 PASS / 0 FAIL / 0 BLOCKED** (131 per guest), including a 14/14 armed egress matrix, a 74/74 eight-hook per-hook armed matrix, a 16/16 armed inode guard and a 9/9 kill responder on every kernel; the live WardenCloud control-plane, posture and signed `freeze_cgroup`/`thaw_cgroup` round-trip tests passed on Debian 13. The bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed 57 checks / 0 FAIL / 0 BLOCKED in clean-config isolation; its raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the host's pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS (`PRQ_05` §1.2.1); the eight-hook matrix was not run on the bare host. The eight-hook armed-enforcement matrix is `PASS` on the five guest kernels, and a standalone exhaustive cgroup egress matrix (`scripts/qualification/egress_matrix_live.py`) passed 96 PASS / 0 FAIL / 0 BLOCKED on each of the same five guest kernels (480 PASS total): direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, rule change while armed, disarm back to shadow with counter proof, `extra_cgroups`, sibling confinement, non-matching port/protocol/address controls, and `cgroup_path` change/restart classification in throwaway loopback-only namespaces; real host containment passed 168 checks (0 FAIL / 0 BLOCKED) on one Debian 13 disposable VM (`6.12.121+deb13-amd64`) through `scripts/qualification/containment_live.py` against real cgroup v2 egress hooks and native XDP on a throwaway veth pair (the cloud node `contained` flag stays stale after a local auto-lift until `lift_containment`, and containment was not run on the bare host); the 24 h soak is `NOT_RUN`, and the remaining kill-responder/default-safety/clean-host/E-09 rows and live SENTINEL delivery remain open. Every earlier row — the rc.5 five-guest run and artifact `890af731…` in particular — belongs to a different artifact or object and **must not be carried forward as qualification of the current Release Candidate 6 object**. The five rc.6 guest rows are compatibility evidence, not production qualification. RC.6 remains **NOT QUALIFIED** for production.

> **Release Candidate 6 kill-responder edge-matrix addendum (2026-12-15):** on the same rc.6 artifact `80828fb0…`, the standalone `scripts/qualification/kill_responder_matrix_live.py` passed **49 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels (245 PASS total)**, with cleanup verified on every guest. It proved safe defaults with every `respond.kill_*` false (the four classes observed, no `ENFORCED:` line, nobody killed), two successive outside signals absorbed by one anchored uid-65534 victim with each sender killed, an unprotected control whose sender survived and whose victim died, a protected uid-65534 sender refused with `action=refused` and neither process killed, `SIGHUP` disarm and re-arm proven by behaviour, and live `endpoint:process_creation` / `network_connect` / `privilege_change` / `file_tamper action=killed` through the real daemon. PID-reuse, self/init and unproven/unverifiable identity branches remain unit-test-only; loopback traffic only; one anchored victim per phase; not a soak and not a real-environment false-positive measurement. This does not change the `NOT QUALIFIED` decision: the 24 h soak, live SENTINEL delivery, clean-host install/service, E-09 live insert refusal and post-arm reboot persistence remain open.

> **Release Candidate 6 clean-host addendum (2026-12-15):** the clean-host install/service/reload/deadman row is **`FAIL`** on rc.6 artifact `80828fb0…` with the shipped `systemd/warden.service`. On a fresh Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257), installation and `--check` succeeded and `systemctl enable` created the wants link, but every `ExecStart` exited 1 with `tracefs not found`; the start limiter tripped after eight attempts and the `OnFailure=` deadman unit alerted on each one. The cause was reproduced outside systemd: `/sys/kernel/tracing` and `/sys/kernel/debug` are `0700 root:root` on a stock kernel, aya 0.13 needs `read_dir()` on one of them, and `User=warden` deliberately has no `CAP_DAC_READ_SEARCH`. A diagnostic-only drop-in adding that capability made the same artifact start armed, deny a root write to a guarded inode, apply `SIGHUP` disarm/re-arm, keep the old armed policy across an invalid reload, alert on an invalid restart, and auto-start armed after a real VM reboot with the denial still effective; that drop-in changes the documented security posture and is **not** a qualification. The row is a release blocker pending either a scoped unit capability/tracefs decision or an attach-path change that stops requiring tracefs `dir` access (the latter would produce a new artifact and require requalification). Evidence is in `PRQ_08` §9. RC.6 remains **NOT QUALIFIED**.

> **Release Candidate 6 soak pre-registration addendum (2026-12-15):** the rc.6 24 h soak is `NOT_RUN`, and its criteria are fixed before any run in `docs/release/RC6_SOAK_PLAN.md`: artifact `80828fb0…` (8,731,536 bytes), object `241dd44b…` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`), the 4 MiB ring, the rc.2 acceptance criteria unchanged (including the 15 % mean CPU bound that rc.2 failed and the zero-drop bound that rc.3 failed), resource bounds, exact tool SHA-256 values and the evidence export. No threshold is relaxed for this artifact. The plan is a pre-registration, not a result; the 24 h soak, live SENTINEL delivery, clean-host install/service, E-09 live insert refusal and post-arm reboot persistence remain open, and the decision remains `NOT QUALIFIED`.

> **Release Candidate 6 E-09 probe addendum (2026-12-15):** the E-09 live insert-refusal row remains `NOT_RUN`. A probe on the Debian 13 disposable guest tried to drive the rc.6 daemon into a full-map insert. The shipped config loader refuses over-capacity policies at `--check` before any hook is attached: 257 exact deny rules expand to 514 keys against the 256-key map, and 4,097 IPv4 CIDRs exceed the 4,096-entry LPM map. With a valid policy the maps start empty, the desired set is bounded by the same constants, and dynamic entries are evicted before the insert loop, so no natural `E2BIG` insert is reachable on object `241dd44b…`. Producing one requires either an object with smaller maps (a different artifact and full requalification) or an injected map fault (a diagnostic). The three regressions remain the only proof of the counter. Evidence: `PRQ_06` §1.4 and the probe logs under `e09/`. The decision remains `NOT QUALIFIED`.

> **Release Candidate 5 addendum (2026-12-14):** the working tree is `v0.1.0-rc.5`, an unpublished integration candidate. Its BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries). The rc.5 tree adds an audit-fix set, a realtime Cloud control plane with signed host-containment and deep remote actions, and a Phase 2 posture/inventory agent. No privileged qualification has been run against this tree: the compatibility matrix is `NOT_RUN`, the bare-host row is `NOT_RUN`, the full eight-hook armed-enforcement matrix is `NOT_RUN`, containment and deep remote actions are `NOT_RUN` on a live VM, and the 24 h soak is `NOT_RUN`. No earlier rc.1, rc.2, rc.3, or rc.4 evidence — including the rc.2 `soak.cpu` FAIL and the rc.3 `soak.ring_drops` FAIL — must not be carried forward as qualification of the current Release Candidate 5 object. RC.5 remains **NOT QUALIFIED** for production.

> **Release Candidate 2 addendum (2026-12-11):** the working tree is `v0.1.0-rc.2`; the BPF object is `1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89` (1,783,880 bytes, fnv-1a `42b8253480540a0c`). No privileged qualification has been run against this object. The 2026-12-09 five-kernel rows belong to the previous rc.1 object (`253dc6f1…`) and must not be carried forward as qualification of the current Release Candidate 2 object. RC.2 remains **NOT QUALIFIED** for production; no soak run exists and the exhaustive per-hook matrix remains open.

> **RC.2 soak result (2026-12-13):** the published rc.2 artifact is
> `f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e` with
> object `1343ce72…` (`RELEASE_LEDGER.md`). The pre-registered 24 h soak on
> Rocky Linux 10.3 completed and **failed** its CPU bound: 14 criteria passed,
> but valid mean CPU was 18.45 % against 15 % (p95 20.18 %). The raw analyzer
> printed `OVERALL: PASS` only because it included one physically impossible
> post-restart sample, `-13814.08 %`; that verdict is invalid. The original
> dmesg capture was empty; an intact ring-buffer recapture found no kernel
> warning. RC.2 remains **NOT QUALIFIED** for production: one kernel, one host
> and one synthetic sink, with a failed soak criterion and the exhaustive
> per-hook matrix still open.

> **Release Candidate 4 addendum (2026-12-14):** the working tree is `v0.1.0-rc.4`, an unpublished build. Its BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries). No privileged qualification has been run against this object: the compatibility matrix is `NOT_RUN`, the bare-host row is `NOT_RUN`, the full eight-hook armed-enforcement matrix is `NOT_RUN`, and the 24 h soak is `NOT_RUN`. The rc.3 five-row matrix and its 6 h short soak (including the `soak.ring_drops` FAIL) belong to the previous object and must not be carried forward as qualification of the current Release Candidate 4 object. RC.4 remains **NOT QUALIFIED** for production.
>
> **Release Candidate 3 addendum (2026-12-13):** the working tree is `v0.1.0-rc.3`, an unpublished portable build. Its BPF object is `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3` (1,741,312 bytes, FNV-1a `e70e70569ffaaa01`, 63 entries). Five guest-kernel rows executed against this object (95 checks: 93 PASS / 0 FAIL / 2 SKIP), but the bare-host Ubuntu 26.04 row is `BLOCKED` (no root path), the full eight-hook armed-enforcement matrix is `NOT_RUN`, and the 24 h soak is `NOT_RUN` — only a 6 h short soak (a deviation) ran. That short soak passed 15 of 16 criteria (including `soak.cpu` at 14.28 %) and **failed `soak.ring_drops`** (329 events lost in the first start's attach window with the 256 KiB ring; `PRQ_07` §3.2). The seven-kernel rc.2 rows and the 2026-12-09 rc.1 rows belong to previous objects — including the rc.2 soak `FAIL` — and must not be carried forward as qualification of the current Release Candidate 3 object. RC.3 remains **NOT QUALIFIED** for production.

> **Subsequent Beta 2 source boundary (2026-12-06):** the public `v0.1.0-beta.2` tree includes later source and BPF-object changes (including the rebuild recorded in `bpf/.built-from`, then-current object SHA-256 `eda09fe645e448d8a120d0b67bd8f25b953b63afc1cf320a878a2a5a5d781389`). The VM `PASS` rows below are evidence for the FINAL-02 object and must not be carried forward as qualification of the current Beta 2 object. Current-object privileged requalification was `NOT_RUN` at that time (see the 2026-12-07 addendum); Beta 2 remains **NOT QUALIFIED** for production. Hosted CI success does not replace these tests.

> **Release Candidate 1 addendum (2026-12-09):** the tree was rebuilt over
> `serde_json` 1.0.157 as `v0.1.0-rc.1`; the BPF object is unchanged at
> `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5`
> (1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`). One portable artifact
> (`d2dde3fd…`, 7,715,776 bytes, built in Ubuntu 22.04, maximum `GLIBC_2.34`)
> was run on five kernels; see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`.
> The VM `PASS` rows recorded below were produced against the FINAL-02 object and must not be carried forward as qualification of the current Release Candidate 1 object. This is release-candidate harness evidence, not production qualification: no soak run exists and the exhaustive per-hook matrix remains open. Production remains **NOT QUALIFIED**.

> **Requalification addendum (2026-12-07):** the current object is now `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` (1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`). One portable artifact (`1e19c81b…`) passed the harness on five kernels (Debian 12 6.1, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04 5.15, Debian 13 6.12, Ubuntu 26.04 7.0); see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`. This is release-candidate evidence, not production qualification: no soak run and no exhaustive per-hook matrix. Beta 2 remains **NOT QUALIFIED**.

## 1. Gate-by-gate decision

| Gate | Status | Evidence / blocker |
|---|---|---|
| Canonical baseline and user-work preservation | `PARTIAL` | HEAD `e4d5f7adea0f957d37c70dbc162782583a0ce01c`, branch `main`; deleted tracked `Warden/warden.zip`, `<parent-project>/`, `<parent-project>/`, `<parent-project>/` changes preserved and `git diff --check` exit 0. Untracked `Warden/warden2.zip` was recorded `PRESENT` in earlier FINAL-02 integrity logs but is `ABSENT` at final recheck; cause `UNKNOWN`, no copy found in targeted host paths or the disposable VM, and it was not reconstructed from the sanitized export |
| Sanitized final snapshot | `PASS` | Allow-list export, no private history, no raw evidence, no ZIPs; exact count/digest in `PRQ_FINAL_EVIDENCE_INDEX.md` |
| Secret and history audit | `PASS` | gitleaks 8.30.1 checksum verified; public export and canonical tree 0 findings; fallback pattern review classified all matches; BPF metadata 0 private paths, 0 xattrs, 0 symlinks |
| Advisory audit for final lockfile | `PASS` | cargo-audit 0.23.0, RustSec DB `1d328b6bb9f2f350bf65c1c81ab68781cb9e018a`, 1566 advisories, 72 deps, exit 0; evidence in `evidence/prq/final/supply_chain/` |
| License / attribution / SBOM | `PASS` / `PARTIAL` | GPL-2.0 text unchanged, SPDX headers, 79-package SBOM; native-library legal determination remains open for binary distribution |
| Static security review and documented defects | `PASS_WITH_LIMITATIONS` | E-09 fixed with three regressions; 3xx redirect regression added; R-06…R-13 and R-14/R-15 remain documented and accepted only as Alpha limitations |
| Clean-clone build, format, lint, unprivileged tests | `PASS` | Final clean-export gates; exact test tally in `PRQ_FINAL_EVIDENCE_INDEX.md`; privileged runner exit 77 `SKIP` on the host, never counted as a pass; VM exit 0 is separate evidence |
| Public CI (hosted) | `NOT_RUN` | No authorized staging repository or runner; local replay only |
| `cargo deny` licenses/bans policy | `NOT_RUN` | Tool unavailable locally; hosted CI must run it |
| Disposable-VM recovery for armed proof | `PASS` | Fresh `prq_final2_baseline` created, reverted and verified running; exact BPF SHA and binary re-checked afterward |
| Armed BPF-LSM pre-opened-fd case on final source | `PASS` (representative case; full matrix `PARTIAL`) | `scripts/test-privileged.sh` exit 0 in VM; `read`, `write`, `ftruncate`, `fchmod` through a pre-armed fd all returned `-EPERM`; remaining hook/allowed/disarm cases `NOT_RUN` |
| Armed cgroup egress denial on final source | `PASS` (with harness artifacts) | VM: shadow allowed with `shadow_deny=1`; armed TCP4/UDP4/TCP6 returned `-EPERM`; non-matching port allowed; log read-back `ARMED`, hooks 4/4 attached. Direct UDP6 case `NOT_RUN`; baseline timing failure and stale grep expectation recorded as artifacts |
| Armed kill responder takedown on final source | `PASS` (single case; full matrix `PARTIAL`) | Throwaway victim signalled after protected-set refresh; Warden killed the exact actor with SIGKILL via `pidfd_send_signal` and logged `action=killed`; PID reuse, exclusions, other kill flags and disarm `NOT_RUN` |
| Kernel/distribution matrix beyond the tested Debian 13 VM | `UNKNOWN` | `PRQ_FINAL_KERNEL_COMPATIBILITY.md` |
| Long-duration soak / resource stability | `FAIL` | `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1; the rc.2 24 h run failed the pre-registered CPU mean bound (18.45 % > 15 %). The FINAL-02 candidate had no 24-hour test (`PRQ_FINAL_PERFORMANCE_AND_SOAK.md`) |
| Real SENTINEL integration | `BLOCKED` / `NOT_RUN` | No authorized endpoint, tenant, credentials, CA, egress permission or test-data authorization; none invented |
| Clean-host install / SIGHUP reload / deadman recovery | `NOT_RUN` | `PRQ_FINAL_INSTALLER_AND_RECOVERY.md`; CLI/installer script tests only |
| Private vulnerability reporting channel | `BLOCKED` | External maintainer action; no contact, PGP key or account invented |

Any `NOT_RUN`, `BLOCKED` or `UNKNOWN` row is sufficient to withhold production
qualification; several remain.

## 2. What the evidence supports

- The final source is a single Rust/eBPF implementation with no second config
  engine, rewritten installer or duplicate enforcement subsystem.
- Static review found no new undocumented defect after E-09 was fixed. The
  telemetry defect removed a false `map_full=0` reassurance signal; it was not a
  fail-open. The E-09 insert-refusal path is still proven only by regressions:
  no live `map_full` refusal was produced in the VM run.
- The exact final BPF object now has disposable-VM lab proof on Debian 13 /
  `6.12.107+deb13-amd64`: one pre-opened-fd LSM case, representative armed
  egress denials and one armed kill takedown case. This is not a full hook
  matrix, not a multi-kernel qualification and not a production claim.
- Historical M15/M16 evidence still applies to the old object and observe-only
  M16 config; it is retained with provenance and is not upgraded by the new run.
- The SENTINEL collector self-test is a local contract check. It is not live
  backend delivery and not an integration pass.
- The untracked `Warden/warden2.zip` was present during earlier FINAL-02
  integrity checks but is absent at the final recheck. Its disappearance is not
  attributed to any actor; it was not recreated from the public snapshot, and
  the user-work preservation gate is `PARTIAL`, not `PASS`.

## 3. Required before re-evaluation

1. Complete the remaining armed matrix cases against the exact final candidate:
   all BPF-LSM hooks with allowed/denied/event/unrelated/reload/disarm cases,
   direct UDP6 egress, full kill identity/PID-reuse/exclusion/other-flag cases,
   and forced E-09 insert refusal. Record 0/1/77 verbatim; never fold `SKIP`
   into pass.
2. Expand the kernel/distribution matrix with attach IDs, read-back arm state,
   map contents, positive and negative results, and cleanup verification. The
   single Debian 13 VM proof does not satisfy this item.
3. Define a soak with workload, duration and acceptance limits, then report
   CPU, memory, spool depth and ring behaviour.
4. Run an authorized live SENTINEL integration test with redacted evidence.
5. Enable and test a real private vulnerability reporting channel, create the
   public repository from the sanitized export, and confirm hosted CI is green
   including `cargo deny`.
6. Close or formally accept each item in `WARDEN_FINAL_KNOWN_LIMITATIONS.md`.

## 4. Public statement

> WARDEN is an experimental, observe-first eBPF Alpha with optional,
> off-by-default enforcement. Local source readiness is `PASS`, and
> representative armed VM proofs exist on one kernel, but production
> qualification is `NOT QUALIFIED`. The full enforcement matrix, multi-kernel
> compatibility, soak stability and real SENTINEL delivery remain unverified.


## OSR-FINAL-03 reconciliation — 2026-11-25

This section was added after FINAL-02. It does not alter the historical record
above. The user has explicitly confirmed that `Warden/warden2.zip` was
intentionally deleted by the user. Current status for present-day readiness:

```text
status      = ABSENT
cause       = USER_CONFIRMED_INTENTIONAL_DELETION
recovery    = NOT_REQUIRED
replacement = NOT_CREATED
```

The earlier FINAL-02 `UNKNOWN` classification is superseded for
WARDEN-OSR-FINAL-03 readiness purposes only. This mission did not restore,
reconstruct, search indefinitely for, or substitute the archive. The deletion
is not classified as accidental data loss.


## RC.6 clean-host addendum — 2026-12-16

This addendum is append-only and does not rewrite any value recorded above.
It records one rc.6 evidence row closing a release blocker; the overall verdict
is unchanged.

Artifact `80828fb0…` and object `241dd44b…` are unchanged. The rc.6
clean-host install/service/reload/deadman row moves from `FAIL` to `PASS` on the
shipped units by adding `systemd/warden-tracefs.service`, a oneshot that
remounts `/sys/kernel/tracing` with `gid=warden,mode=0750`. That makes the
kernel's existing `0440` tracepoint `id` files group-readable and the root
directory group-traversable, which is exactly what aya's `read_dir()` needs,
without granting `CAP_DAC_READ_SEARCH` or any other DAC capability.
`warden.service` gains `Wants=`/`After=warden-tracefs.service` (not
`Requires=`, so a failed grant still lets the guardian start and fail loudly).

Measured on a fresh Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257, one
vCPU) with the shipped wizard and units: start, log `arm=true`, guarded-write
denial with unchanged SHA-256, `SIGHUP` disarm (3,061 ms) allowing the write,
re-arm (2,070 ms) denying it, rejected invalid reload with the armed policy
preserved, invalid restart `Result=exit-code` with four `warden-deadman` alerts,
recovery, and after a real reboot (`6a72ea3f…`) both units up, the grant
re-applied and the write still denied. `CapEff` was `000000c000281020` with no
DAC capability; `/etc/shadow`, `/proc/1/mem` and `/root` stayed denied for
`warden`. The remount behaviour was also measured on Debian 12
(`6.1.0-58-amd64`) and Ubuntu 22.04 (`5.15.0-208-generic`). Details and raw
evidence are in `PRQ_08` §10 and
`/tmp/opencode/qual/rc6-evidence/cleanhost-tracefs-grant/`.

Boundary: one clean VM, one kernel, one armed guarded inode. The pre-grant
`FAIL` is preserved in `PRQ_08` §9 and remains part of the record. Default
safety stays `PARTIAL` (egress and kill-responder reboot persistence not
observed on this object), the 24 h soak is still `NOT_RUN`, E-09 live
insert-refusal and live SENTINEL delivery remain open, and the claim to read
guarded `0600` application files as `warden` is not satisfied by a tracefs-only
grant. Production status remains **NOT QUALIFIED**.


## RC.6 tracefs grant lifecycle addendum — 2026-12-16

Append-only. This does not rewrite the clean-host addendum above or any earlier
value; it records a revision to the grant unit and a fresh lifecycle row.

The first `warden-tracefs.service` (recorded in the addendum above and
`PRQ_08` §10) applied the grant but had no `ExecStop`, so stopping the service
left `gid=warden` on tracefs until reboot, and uninstall only deleted files.
Any later remount could also reset the options while `RemainAfterExit=yes` kept
the unit from re-running on `systemctl restart warden`. The revised unit adds a
lifecycle helper (`/usr/local/libexec/warden/warden-tracefs-grant`, `a98ffdad…`)
that records the pre-grant owner/mode once in `/run/warden-tracefs-grant.state`
and restores it on stop; `ExecStop` calls `restore`, `PartOf=warden.service`
makes a warden restart re-apply it, and `warden.service` runs the helper's
`check` as `warden` before its config pre-check so a reset fails with an
actionable message rather than an opaque attach error. Uninstall stops the
units, restores the mount, then removes the helper and units. New hashes:
`warden.service` `53a33484…`, `warden-tracefs.service` `1a082a02…`. Artifact
`80828fb0…` and object `241dd44b…` are unchanged.

Fresh Debian 13.8 VM (`w-clean3`, `6.12.121+deb13-amd64`, systemd 257, one
vCPU), shipped wizard and units, enforcing policy with one guarded file:
install and `systemd-analyze verify` clean; `--check` exit 0 as root and
`warden`; start `active/active` with tracefs `750 root:warden` and the state
file present; root append to the guarded inode denied after `arm=true (ARMED)`
with unchanged SHA-256; `systemctl stop warden` restored `700 root:root` and
removed the state; an external `mount -o remount,mode=0700,gid=0` was re-applied
to `750` by `systemctl restart warden`; a direct grant stop restored `700` and
restarting it recovered; after a real reboot (boot id `c8c41081…`) both units
were up, the grant was re-applied, and the write was denied after `ARMED`; and
uninstall restored `700` before removing the binary, units and helper while
keeping `/etc/warden/warden.toml`. At five seconds after reboot the service was
still `activating` (shadow-to-arm), so a write in that window was allowed; the
row waits for `ARMED` before asserting denial.

The grant remains deliberately soft: an unrelated remount can reset it while
the daemon runs, and the next start detects it. While active, the `warden`
group can read kernel trace data, which can expose kernel internals useful for
KASLR bypass; membership must stay limited to the service account. This is an
accepted residual risk recorded as row 50 in
`WARDEN_FINAL_KNOWN_LIMITATIONS.md`. Default safety remains `PARTIAL` (egress
and kill-responder reboot persistence not observed), the 24 h soak is
`NOT_RUN`, E-09 and live SENTINEL remain open, and production remains
**NOT QUALIFIED**. Details and raw evidence: `PRQ_08` §11 and
`/tmp/opencode/qual/rc6-evidence/cleanhost-grant-lifecycle/`.

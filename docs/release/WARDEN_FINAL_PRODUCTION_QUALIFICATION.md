# WARDEN — FINAL-02 Production Qualification Decision

**Decision: `NOT QUALIFIED`. Status: `BLOCKED`.** Prepared 2026-11-24 as the
final authority for WARDEN-PRQ-FINAL-02. This document supersedes the PRQ-01
production decision for *this candidate* without reopening M16.

M16 remains `COMPLETED_WITH_LIMITATIONS` with readiness `LAB_VALIDATED`.
Nothing in FINAL-02 re-runs, regrades, or upgrades that historical verdict.

> **Release Candidate 14 verifier-fix rebuild addendum (2026-12-29):** the `v0.1.0-rc.14` working tree rebuilt its eBPF object to fix the `privileged.xdp_cgroup` (`warden_egress_pkt`) verifier `ENOSPC`/`StorageFull` failure: 2,190,632 bytes, SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a `7cc7028511f5bce3`, source digest `140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867` (84 program sections / 90 program symbols / 75 logical programs; 42 maps including new per-CPU array `egress_pkt_scratch`; existing map names/keys unchanged). Its unpublished, unqualified portable candidate binary is `target/release/warden`, 11,553,136 bytes, SHA-256 `8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d`, reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)`. Focused validation in fresh disposable VMs (deleted after the run) passed `xdp_cgroup_privileged` and `preopened_fd_guard` (1 passed / 0 failed each) on Debian 13 (`6.12.122+deb13-amd64`) and Rocky Linux 9.9 (`5.14.0-741.38.1.el9_9.x86_64`); evidence `evidence/rc14-verifier-fix-validation/`. The earlier fresh five-kernel guest matrix ran on the superseded rc.14 artifact `25208d210e6592b3ea354b6eb3320e4da82c91767e41cc81185b9ac660dee4a1` / object `aa3449fdb4c269a7e8620a21f07ace659a955b204ae85580dc4bff1ba0c7a2de` and failed overall (3 PASS / 2 FAIL; Debian 13 and Rocky Linux 9.9 failed solely on `privileged.xdp_cgroup`); its raw record is preserved under `evidence/rc14-kernel-matrix/` and does not transfer. The full five-kernel guest matrix, standalone exhaustive egress and kill-responder edge matrices, bare-host row, clean-host installer/operator row, campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak and 24 h real-environment measurement remain `NOT_RUN` on the rebuilt object. The earlier RC.14 addendum below is retained as the historical record of the superseded object; see also the later RC.14 rebuilt-object full-matrix addendum below (full five-kernel guest matrix PASS 5/5, 1,260 PASS / 0 FAIL / 0 BLOCKED; remaining rows NOT_RUN); the decision remains **`NOT QUALIFIED`** and nothing here is tagged, published or qualified.

> **Release Candidate 8 candidate-binary addendum (2026-12-19):** the working tree remains `v0.1.0-rc.8`, an unpublished candidate with rebuilt eBPF object `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf` (2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, source digest `bc74aeb7…`, 82 program sections / 88 program symbols: 73 logical programs, six cross-kernel ABI variants, nine `fentry` trampolines and twenty-eight BPF-LSM hooks). An unpublished, unqualified portable candidate binary was built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required symbol `GLIBC_2.34`): `target/release/warden`, 10,045,080 bytes, SHA-256 `dcf413fb68c43ea0fbd55c59b4edb68f1c3596614d19bd446575497d2b83feba`, reporting `warden 0.1.0-rc.8 — eBPF object 2469968 bytes (fnv-1a d12ae3a702f080f5)`. It is not tagged, packaged, published or recorded as a qualification artifact; the prior Wave-4 local binary `99fcaf4e…` (9,780,744 bytes) is superseded and must not be paired with the rebuilt object. The earlier host-built rc.8 candidate `a66ac5a5…` (10,050,080 bytes, `GLIBC_2.39`) is superseded and was never qualified. Qualification harnesses are adapted and pinned to candidate artifact `dcf413fb…`, and `docs/release/RC8_SOAK_PLAN.md` pre-registers the 24 h soak. **No privileged qualification has been run against this candidate binary or object**: every guest-kernel compatibility, bare-host, armed-egress, exhaustive-egress, per-hook BPF-LSM, kill-responder, containment, deep-remote-action, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host and 24 h soak row remains `NOT_RUN`. Historical rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence belongs only to its own prior artifacts and objects and does not transfer. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 8 Wave-6/7/8 addendum (2026-12-19):** the working tree remains `v0.1.0-rc.8`, an unpublished candidate now integrating the Wave-6, Wave-7 and Wave-8 hardening packages after review fixes. Its rebuilt BPF object is `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf` (2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, source digest `bc74aeb7…`, 82 program sections / 88 program symbols: 73 logical programs, 6 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-eight BPF-LSM hooks including `lsm/bpf` with dual 3-arg/4-arg ABI selection, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/inode_setxattr`, `lsm/inode_removexattr` and `lsm/file_ioctl`, plus 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). No release binary is built for this rebuilt object; the prior Wave-4 local binary `99fcaf4e…` (9,780,744 B) is superseded and must not be paired with it. The earlier host-built rc.8 candidate `a66ac5a5…` (10,050,080 bytes, `GLIBC_2.39`) is superseded and was never qualified. The raw incoming Wave-8 object `838794a0…` (2,680,952 bytes, FNV-1a `b44b44923b993b42`) is superseded by the review fixes and local rebuild. Wave-6 adds `lsm/task_kill`, dual-arity `lsm/bpf` detach/update blocking, `lsm/sb_pivotroot`, dual-arity xattr guards and `lsm/file_ioctl` including `FS_IOC_ENABLE_VERITY`, with a dm-verity systemd fail-closed boundary; Wave-7 adds `WARDEN_GUARD_ALLOW_INIT`, own `cgroup.kill`/`cgroup.freeze` handling, a `BPF_MAP_FREEZE` gate with `WARDEN_BPFLOAD` telemetry before `enforce_armed()`, BTF arity preflight for xattr LSM hooks and coalesced SIGHUP handling; Wave-8 pins `self_cgroup_control_paths()` including `cgroup.procs`, detects cgroup drift, blocks `AF_PACKET`/`AF_XDP`/`SOCK_RAW` in `socket_create` during containment and enforces `guard_inode` plus full `anon_inode:[io_uring]` matching in `file_receive`. **No privileged qualification has been run against this object**: every guest-kernel compatibility, bare-host, armed-enforcement, per-hook BPF-LSM, exhaustive egress, containment, deep-remote-action, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host and 24 h soak row is `NOT_RUN`. The superseded 2026-12-18 rc.8 build (`cd61c76c…`), the superseded 2026-12-19 Wave-4 rc.8 build (artifact `99fcaf4e…` / object `9dab3b20…`) and all rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence remain historical for their own artifacts and must not be carried forward as qualification of the current Release Candidate 9 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 8 addendum (2026-12-18):** the working tree is `v0.1.0-rc.8`, an unpublished candidate integrating the Wave 1/Wave 2/Wave 3 hardening series. Its rebuilt BPF object is `cd61c76ca4321a99b189c8249206a931a6ef5506c0742271c8a1b44a4e155787` (2,311,040 bytes, FNV-1a `6ba6ed4a009da028`, 76 program sections / 79 program symbols: 67 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-two BPF-LSM hooks including the optional `lsm/inode_link`, `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`, `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount` and `lsm/socket_create`, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). It carries the Wave 1/Wave 2/Wave 3 source fixes: BPF lifecycle authorization, kernelfs mount exemptions, verified sticky-origin and ancestor-name classification, atomic staged quarantine rollback, attribute-read LSM guarding, kernel BPF-map write protection, taint propagation, guarded mount boundaries, container `AF_PACKET` socket blocking, bounded TCP DNS stream reassembly, transactional XDP allowlist updates and fail-visible runtime-config/containment cleanup. **No privileged qualification has been run against this object**: the guest-kernel compatibility matrix, bare-host row, armed egress and per-hook BPF-LSM matrices, real host containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak are all `NOT_RUN`. Historical evidence for rc.7 (`a5c297e8…` / `5cec550c…`), rc.6 (`80828fb0…` / `241dd44b…`), rc.5 (`890af731…`), rc.3 (`579f4436…` / `59e6447e…`), rc.2, rc.1 and FINAL-02 belongs only to those prior objects and must not be carried forward as qualification of the current Release Candidate 9 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 8 Wave-4 addendum (2026-12-19):** the working tree remains `v0.1.0-rc.8`, an unpublished candidate now integrating both the Wave-3 package and the Wave-4 post-audit hardening series. The local unqualified binary is 9,780,744 bytes, SHA-256 `99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac`; its rebuilt BPF object is `9dab3b20a605d8785c75f2121dc957cbfed2be7867936d02088d084699d2db4d` (2,317,440 bytes, FNV-1a `82e0dbc56ff0a215`, source digest `3c0a8412…`, 76 program sections / 79 program symbols: 67 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters, twenty-two BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). Wave-4 adds fail-closed kernel executable binding, anonymous executable tainting via kprobe/fentry, canonical XDP allowlist and shun boundaries with 4096-bucket miss tracking, bounded priority spool isolation, PID-reuse identity refresh and re-verification, fail-closed CIS shadow authorization, recursive descendant-cgroup protected-PID freeze refusal, and hardened `/proc/<pid>/stat` parsing. **No privileged qualification has been run against this object**: every guest-kernel compatibility, bare-host, armed-enforcement, containment, deep-remote-action, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal, clean-host and 24 h soak row is `NOT_RUN`. The superseded 2026-12-18 rc.8 build (artifact `37e78c65…` / object `cd61c76c…`) and all rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence remain historical for their own artifacts and must not be carried forward as qualification of the current Release Candidate 9 object. Production remains **NOT QUALIFIED**; rc.8 must not be tagged, published or treated as qualified.

> **Release Candidate 7 addendum (2026-12-17):** the working tree is `v0.1.0-rc.7`, an unpublished candidate built from `ee0f9ee` on branch `release/rc7`; its qualification artifact is `a5c297e8e41c2847a6f25e4c4f2af0f01faf711cf2754097caf2482520887a6d` (9,146,784 bytes) with rebuilt BPF object `5cec550c4583b104f3b899f00e7616c8cae7ed9c569c59a34b1f36a8ec49e6b9` (2,063,088 bytes, FNV-1a `69891dbc0257a604`, 64 entries: 52 logical programs, 3 cross-kernel ABI variants and 9 `fentry` trampolines; 30 observational sensors, 6 `fexit` counters, 9 BPF-LSM guarded-file hooks including the new optional `lsm/inode_link`). It fixes the RASA wave source issues: BPF lifecycle authorization, kernelfs mount exemptions, verified sticky-origin and ancestor-name classification, and atomic staged quarantine rollback with cleanup. **No privileged qualification has been run against this object**: the guest-kernel compatibility matrix, bare-host row, armed egress and per-hook BPF-LSM matrices, real host containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09 forced insert refusal and 24 h soak are all `NOT_RUN`. Historical evidence for rc.6 (`80828fb0…` / `241dd44b…`), rc.5 (`890af731…`), rc.3 (`579f4436…` / `59e6447e…`), rc.2, rc.1 and FINAL-02 belongs only to those prior objects and must not be carried forward as qualification of the current Release Candidate 7 object. Production remains **NOT QUALIFIED**; rc.7 must not be tagged, published or treated as qualified.

> **Release Candidate 6 addendum (2026-12-15):** the working tree is `v0.1.0-rc.6`, an unpublished candidate whose BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries, unchanged from rc.4/rc.5). rc.6 exists to fix a real armed-egress defect in rc.5: aya 0.13 forwarded `CgroupAttachMode` as `bpf_link_create.flags`, the kernel rejected every non-zero value with `EINVAL`, and the rc.5 agent attached no cgroup egress program, so its armed egress row was a failure rather than a qualification. The three attach sites now request flags 0. On the rc.6 portable artifact `80828fb0…`, five guest-kernel rows executed (5.14, 5.15, 6.1, 6.8, 6.12) with **655 checks: 655 PASS / 0 FAIL / 0 BLOCKED** (131 per guest), including a 14/14 armed egress matrix, a 74/74 eight-hook per-hook armed matrix, a 16/16 armed inode guard and a 9/9 kill responder on every kernel; the live WardenCloud control-plane, posture and signed `freeze_cgroup`/`thaw_cgroup` round-trip tests passed on Debian 13. The bare-host row on Ubuntu 26.04.1 (`7.0.0-15-generic`) passed 57 checks / 0 FAIL / 0 BLOCKED in clean-config isolation; its raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the host's pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS (`PRQ_05` §1.2.1); the eight-hook matrix was not run on the bare host. The eight-hook armed-enforcement matrix is `PASS` on the five guest kernels, and a standalone exhaustive cgroup egress matrix (`scripts/qualification/egress_matrix_live.py`) passed 96 PASS / 0 FAIL / 0 BLOCKED on each of the same five guest kernels (480 PASS total): direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, rule change while armed, disarm back to shadow with counter proof, `extra_cgroups`, sibling confinement, non-matching port/protocol/address controls, and `cgroup_path` change/restart classification in throwaway loopback-only namespaces; real host containment passed 168 checks (0 FAIL / 0 BLOCKED) on one Debian 13 disposable VM (`6.12.121+deb13-amd64`) through `scripts/qualification/containment_live.py` against real cgroup v2 egress hooks and native XDP on a throwaway veth pair (the cloud node `contained` flag stays stale after a local auto-lift until `lift_containment`, and containment was not run on the bare host); the 24 h soak is `NOT_RUN`, and the remaining kill-responder/default-safety/clean-host/E-09 rows and live SENTINEL delivery remain open. Every earlier row — the rc.5 five-guest run and artifact `890af731…` in particular — belongs to a different artifact or object and **must not be carried forward as qualification of the current Release Candidate 6 object**. The five rc.6 guest rows are compatibility evidence, not qualification. RC.6 remains **NOT QUALIFIED**.

> **Release Candidate 6 kill-responder edge-matrix addendum (2026-12-15):** on the same rc.6 artifact `80828fb0…`, the standalone `scripts/qualification/kill_responder_matrix_live.py` passed **49 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels (245 PASS total)**, with cleanup verified on every guest. It proved safe defaults with every `respond.kill_*` false (the four classes observed, no `ENFORCED:` line, nobody killed), two successive outside signals absorbed by one anchored uid-65534 victim with each sender killed, an unprotected control whose sender survived and whose victim died, a protected uid-65534 sender refused with `action=refused` and neither process killed, `SIGHUP` disarm and re-arm proven by behaviour, and live `endpoint:process_creation` / `network_connect` / `privilege_change` / `file_tamper action=killed` through the real daemon. PID-reuse, self/init and unproven/unverifiable identity branches remain unit-test-only; loopback traffic only; one anchored victim per phase; not a soak and not a real-environment false-positive measurement. This does not change the `NOT QUALIFIED` decision: the 24 h soak, live SENTINEL delivery, clean-host install/service, E-09 live insert refusal and post-arm reboot persistence remain open.

> **Release Candidate 6 clean-host addendum (2026-12-15):** the clean-host install/service/reload/deadman row is **`FAIL`** on rc.6 artifact `80828fb0…` with the shipped `systemd/warden.service`. On a fresh Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257), installation and `--check` succeeded and `systemctl enable` created the wants link, but every `ExecStart` exited 1 with `tracefs not found`; the start limiter tripped after eight attempts and the `OnFailure=` deadman unit alerted on each one. The cause was reproduced outside systemd: `/sys/kernel/tracing` and `/sys/kernel/debug` are `0700 root:root` on a stock kernel, aya 0.13 needs `read_dir()` on one of them, and `User=warden` deliberately has no `CAP_DAC_READ_SEARCH`. A diagnostic-only drop-in adding that capability made the same artifact start armed, deny a root write to a guarded inode, apply `SIGHUP` disarm/re-arm, keep the old armed policy across an invalid reload, alert on an invalid restart, and auto-start armed after a real VM reboot with the denial still effective; that drop-in changes the documented security posture and is **not** a qualification. The row is a release blocker pending either a scoped unit capability/tracefs decision or an attach-path change that stops requiring tracefs `dir` access (the latter would produce a new artifact and require requalification). Evidence is in `PRQ_08` §9. RC.6 remains **NOT QUALIFIED**.

> **Release Candidate 6 soak pre-registration addendum (2026-12-15):** the rc.6 24 h soak is `NOT_RUN`, and its criteria are fixed before any run in `docs/release/RC6_SOAK_PLAN.md`: artifact `80828fb0…` (8,731,536 bytes), object `241dd44b…` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`), the 4 MiB ring, the rc.2 acceptance criteria unchanged (including the 15 % mean CPU bound that rc.2 failed and the zero-drop bound that rc.3 failed), resource bounds, exact tool SHA-256 values and the evidence export. No threshold is relaxed for this artifact. The plan is a pre-registration, not a result; the 24 h soak, live SENTINEL delivery, clean-host install/service, E-09 live insert refusal and post-arm reboot persistence remain open, and the decision remains `NOT QUALIFIED`.

> **Release Candidate 6 E-09 probe addendum (2026-12-15):** the E-09 live insert-refusal row remains `NOT_RUN`. A probe on the Debian 13 disposable guest tried to drive the rc.6 daemon into a full-map insert. The shipped config loader refuses over-capacity policies at `--check` before any hook is attached: 257 exact deny rules expand to 514 keys against the 256-key map, and 4,097 IPv4 CIDRs exceed the 4,096-entry LPM map. With a valid policy the maps start empty, the desired set is bounded by the same constants, and dynamic entries are evicted before the insert loop, so no natural `E2BIG` insert is reachable on object `241dd44b…`. Producing one requires either an object with smaller maps (a different artifact and full requalification) or an injected map fault (a diagnostic). The three regressions remain the only proof of the counter. Evidence: `PRQ_06` §1.4 and the probe logs under `e09/`. The decision remains `NOT QUALIFIED`.

> **Release Candidate 5 addendum (2026-12-14):** the working tree is `v0.1.0-rc.5`, an unpublished integration candidate. Its BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries). The rc.5 tree adds an audit-fix set, a realtime Cloud control plane with signed host-containment and deep remote actions, and a Phase 2 posture/inventory agent. No privileged qualification has been run against this tree: the compatibility matrix is `NOT_RUN`, the bare-host row is `NOT_RUN`, the full eight-hook armed-enforcement matrix is `NOT_RUN`, containment and deep remote actions are `NOT_RUN` on a live VM, and the 24 h soak is `NOT_RUN`. No earlier rc.1, rc.2, rc.3, or rc.4 evidence — including the rc.2 `soak.cpu` FAIL and the rc.3 `soak.ring_drops` FAIL — must not be carried forward as qualification of the current Release Candidate 5 object. RC.5 remains **NOT QUALIFIED**.

> **Release Candidate 2 addendum (2026-12-11):** the working tree is `v0.1.0-rc.2`; the BPF object is `1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89` (1,783,880 bytes, fnv-1a `42b8253480540a0c`). No privileged qualification has been run against this object. The 2026-12-09 five-kernel rows belong to the previous rc.1 object (`253dc6f1…`) and must not be carried forward as qualification of the current Release Candidate 2 object. RC.2 remains **NOT QUALIFIED**; no soak run exists and the exhaustive per-hook matrix remains open.

> **RC.2 soak result (2026-12-13):** the published rc.2 artifact is
> `f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e` with
> object `1343ce72…` (`RELEASE_LEDGER.md`). The pre-registered 24 h soak on
> Rocky Linux 10.3 completed and **failed** its CPU bound: 14 criteria passed,
> but valid mean CPU was 18.45 % against 15 % (p95 20.18 %). The raw analyzer
> printed `OVERALL: PASS` only because it included one physically impossible
> post-restart sample, `-13814.08 %`; that verdict is invalid. The original
> dmesg capture was empty; an intact ring-buffer recapture found no kernel
> warning. RC.2 remains **NOT QUALIFIED**: one kernel, one host
> and one synthetic sink, with a failed soak criterion and the exhaustive
> per-hook matrix still open.

> **Release Candidate 4 addendum (2026-12-14):** the working tree is `v0.1.0-rc.4`, an unpublished build. Its BPF object is `241dd44b84be807368ced6506830f4f0f5bbcaddec13a093eca7c948222554d0` (1,744,440 bytes, FNV-1a `242f69259ab6f9b3`, 63 entries). No privileged qualification has been run against this object: the compatibility matrix is `NOT_RUN`, the bare-host row is `NOT_RUN`, the full eight-hook armed-enforcement matrix is `NOT_RUN`, and the 24 h soak is `NOT_RUN`. The rc.3 five-row matrix and its 6 h short soak (including the `soak.ring_drops` FAIL) belong to the previous object and must not be carried forward as qualification of the current Release Candidate 4 object. RC.4 remains **NOT QUALIFIED**.
>
> **Release Candidate 3 addendum (2026-12-13):** the working tree is `v0.1.0-rc.3`, an unpublished portable build. Its BPF object is `59e6447ed5752e58aad10681ba54289837879b6012542bb9cb42ad4ce2aa19e3` (1,741,312 bytes, FNV-1a `e70e70569ffaaa01`, 63 entries). Five guest-kernel rows executed against this object (95 checks: 93 PASS / 0 FAIL / 2 SKIP), but the bare-host Ubuntu 26.04 row is `BLOCKED` (no root path), the full eight-hook armed-enforcement matrix is `NOT_RUN`, and the 24 h soak is `NOT_RUN` — only a 6 h short soak (a deviation) ran. That short soak passed 15 of 16 criteria (including `soak.cpu` at 14.28 %) and **failed `soak.ring_drops`** (329 events lost in the first start's attach window with the 256 KiB ring; `PRQ_07` §3.2). The seven-kernel rc.2 rows and the 2026-12-09 rc.1 rows belong to previous objects — including the rc.2 soak `FAIL` — and must not be carried forward as qualification of the current Release Candidate 3 object. RC.3 remains **NOT QUALIFIED**.

> **Subsequent Beta 2 source boundary (2026-12-06):** the public `v0.1.0-beta.2` tree includes later source and BPF-object changes (including the rebuild recorded in `bpf/.built-from`, then-current object SHA-256 `eda09fe645e448d8a120d0b67bd8f25b953b63afc1cf320a878a2a5a5d781389`). The VM `PASS` rows below are evidence for the FINAL-02 object and must not be carried forward as qualification of the current Beta 2 object. Current-object privileged requalification was `NOT_RUN` at that time (see the 2026-12-07 addendum); Beta 2 remains **NOT QUALIFIED**. Hosted CI success does not replace these tests.

> **Release Candidate 1 addendum (2026-12-09):** the tree was rebuilt over
> `serde_json` 1.0.157 as `v0.1.0-rc.1`; the BPF object is unchanged at
> `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5`
> (1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`). One portable artifact
> (`d2dde3fd…`, 7,715,776 bytes, built in Ubuntu 22.04, maximum `GLIBC_2.34`)
> was run on five kernels; see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`.
> The VM `PASS` rows recorded below were produced against the FINAL-02 object and must not be carried forward as qualification of the current Release Candidate 1 object. This is release-candidate harness evidence, not qualification: no soak run exists and the exhaustive per-hook matrix remains open. Production remains **NOT QUALIFIED**.

> **Requalification addendum (2026-12-07):** the current object is now `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` (1,534,688 bytes, fnv-1a `2ee7d3726011fb4f`). One portable artifact (`1e19c81b…`) passed the harness on five kernels (Debian 12 6.1, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04 5.15, Debian 13 6.12, Ubuntu 26.04 7.0); see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`. This is release-candidate evidence, not qualification: no soak run and no exhaustive per-hook matrix. Beta 2 remains **NOT QUALIFIED**.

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
  matrix, not a multi-kernel qualification and not a qualification claim.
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

## RC.8 partial-qualification addendum — 2026-12-20

**Decision remains `NOT QUALIFIED` (status `BLOCKED`).** The working tree remains
`v0.1.0-rc.8`, an unpublished candidate. The final candidate binary is
`target/release/warden`, 9,897,368 bytes, SHA-256
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
`warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`,
built from `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest
required symbol `GLIBC_2.34`). The final embedded eBPF object
`bpf/warden.bpf.o` is 2,321,824 bytes, SHA-256
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`, FNV-1a
`a0bc87a7299d31ab`, source digest
`709f8c8cf2067a60682a97e6017a26da33f20282bdd606b7316c44edcdbeb449` (82 program
sections / 88 program symbols: 73 logical programs, 6 cross-kernel ABI variants
and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit` counters,
twenty-eight BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and
1 optional XDP shield). Privileged test binaries built from the same tree:
`preopened_fd_guard` 4,158,544 bytes
`3ef5dde8295b5830f00d3d1529fa499ce2c8e04ba66362ab854f705584d37c63`;
`xdp_cgroup_privileged` 3,618,928 bytes
`cbd43559a82d0a978c1989dd210d22613eb412f24cb33cb6dff65d356b557067`;
`rc2_network_and_lsm_matrix` 2,217,976 bytes
`600fa6759e29ca06435d92aec4e9fe2872aa0e051e8eaea6b71ccdec03b64612`;
`freeze_thaw_privileged` 869,648 bytes
`eef9060c3a9ea558e2af8d29327256624cdb5024e2da57ab1058c20a5c1449f1`.

**Executed on this exact final artifact/object:** the five guest-kernel rows
passed **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL / 0 BLOCKED
total)** on Debian 12 `6.1.0-58-amd64`, Debian 13
`6.12.121+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.34.1.el9_9.x86_64`,
Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`
(`row_rc=0 egress_rc=0 inode_guard_rc=0 kill_responder_rc=0 lsm_hook_rc=0` on
every guest). Each guest row comprises `guest_row.sh` 18 +
`phase6_privileged_validation.sh` 14 + `inode_guard_live.sh` 16 +
`kill_responder_live.sh` 9 + `lsm_hook_matrix.py` 196. Each `lsm_hook.log`
also contains one explicit `NOT_RUN | lsm.socket_create.containment_armed_denied`
line, which is not counted as `PASS`. Evidence is under
`evidence/rc8-kernel-matrix/` (`ARTIFACT.txt`, `TOTALS.txt`, and per-guest
`ROW.txt`/`RESULT.txt`).

**Still `NOT_RUN` on the final object:** bare-host row (no interactive sudo;
host `unprivileged_bpf_disabled=2`), standalone exhaustive cgroup egress matrix
(`egress_matrix_live.py`), standalone kill-responder edge matrix
(`kill_responder_matrix_live.py`), real host containment, deep remote actions,
Phase 2 posture upload, live WARDEN Cloud/SENTINEL delivery, E-09 forced
`map_full` live insert refusal, clean-host installer/operator row and the 24 h
soak. `NOT_RUN`, `BLOCKED` and `SKIP` are never `PASS`. Production therefore
remains **`NOT QUALIFIED`**.

**Superseded rc.8 builds and objects:** host-built candidate
`a66ac5a5cb262c1a2c746766f9f592c52a5b6c3ed167ae1d68eb54520661acd1`
(10,050,080 bytes, `GLIBC_2.39`, never qualified); container build
`86608833c2971277e91c2d27b94f56bc8a0a0b6eebcd12619550747f99c62e72`
(10,045,080 bytes, loader-rejected); container build
`dcf413fb68c43ea0fbd55c59b4edb68f1c3596614d19bd446575497d2b83feba`
(10,045,080 bytes) with object
`1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`
(2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, verifier-rejected on 6.1);
intermediate artifacts
`b528f1b9e4c62b011c9cb51172a232294cbc62293b68e91b74ca051c59e93542`
(9,999,672 bytes) and
`4fb6df360b6a7e8693cb8dcc09408ef88561f171c36ebc42cfdbba28c9036b20`
(9,999,992 bytes); Wave-4 local binary
`99fcaf4e7faf0ff2c644bd9a3959f5987c9b4370ba5c6109619996d722f6ecac`
(9,780,744 bytes) with object
`9dab3b20a605d8785c75f2121dc957cbfed2be7867936d02088d084699d2db4d`
(2,317,440 bytes, FNV-1a `82e0dbc56ff0a215`); artifact
`4b6ecf7b4e8c4546a838918304da8092a5a6c8d1d5e4f8c9c41c5acd3c70de00`
(10,000,920 bytes) with object
`8a4202134678cbea68bfc61acf436233e8efd10120c4a9cab5fdad5b5df79226`
(2,425,352 bytes, FNV-1a `d36e269d7808fa88`); artifact `eecf464b…`
(9,882,392 bytes) with object `17624b5d…` (2,306,848 bytes, FNV-1a
`f540e04e7027d75b`); first branchless verifier-failed object
`9a94a6537a818da54975bd0c4213daef3e76c7b54af5cac2ae8a7ff9ae1fbe9b`
(2,310,544 bytes); earlier objects `f404234c…` (2,424,528 bytes, FNV-1a
`e51b4cf111987aab`) and raw incoming Wave-8 `838794a0…` (2,680,952 bytes,
FNV-1a `b44b44923b993b42`); and the earlier 2026-12-18 rc.8 artifacts/objects
`37e78c65…` / `cd61c76c…`. All earlier rc.8 evidence (including archived
pre-rerun harness output and pre-fix test binaries under
`/tmp/opencode/old-evidence/`) and all prior dated addenda in this document are
historical for their own artifacts and objects and must not be carried forward
as qualification of the current Release Candidate 9 object.

## RC.9 working-tree reconciliation addendum — 2026-12-21

**Decision remains `NOT QUALIFIED` (status `BLOCKED`).** The working tree
is `v0.1.0-rc.9`, an unpublished candidate; no rc.9 tag, package, published
artifact or qualification record is claimed. An unpublished, unqualified
portable candidate binary was built from this tree with Zig targeting glibc
2.34 (`target/release/warden`, 11,309,952 bytes, SHA-256 `637b55a60e8a432024a67dc2abe436dbd2dfbaecbe346dbf0e8017f3c55b2227`, highest
required symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage); it embeds the
rc.9 object and is not a qualification artifact. The 2026-12-20
partial-qualification addendum above records the frozen artifact `034c7517…`
and its embedded historical object `de280808…` with five guest-kernel rows
PASS (253 PASS / 0 FAIL / 0 BLOCKED each; 1,265 PASS total) on that frozen
artifact/object only. That evidence must not be carried forward as
qualification of the current Release Candidate 9 object.

The current rebuilt working-tree embedded eBPF object is 2,398,328 bytes,
SHA-256
`932a655fdf83623ad508a2a75c174912266c9a60cdd92501443c0de62bc83797`,
FNV-1a `696d745eedf04ddf`, `bpf/.built-from` source digest
`3681d164ae3a173c060e240924ca6733c2cc4e0b09762d503645afe459bf4749`: 84
program sections / 90 program symbols (75 logical CO-RE eBPF programs
including 32 observational sensors, 6 `fexit` counters and thirty BPF-LSM
hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP
shield; plus 6 cross-kernel ABI variants and 9 `fentry` trampolines). The
tree includes the P0/P1/P2 master-audit fixes, pinned `rustls`/`ring` TLS
replacing OpenSSL linkage (no custom crypto), and the Phase 1c fixed-verb
broker boundary. **This rebuilt object has not been requalified**: on the
current Release Candidate 9 object the five guest-kernel rows were executed and
all **`FAIL`** (50 PASS / 12 FAIL / 0 BLOCKED each; 250 / 60 / 0 total) because
the critical hook `warden_guard_bprm_commit` on `lsm/bprm_committing_creds` is
rejected by the kernel verifier, leaving 0/7 BPF-LSM hooks attached and
guarded-file enforcement detection-only. The standalone exhaustive egress
matrix **`PASS`** (96/96) and the standalone kill-responder edge matrix
**`PASS`** (49/49) on one Debian 12 guest (`evidence/rc9-kernel-matrix/`),
bounded to their own surfaces. Every remaining privileged qualification row on
the current Release Candidate 9 object is `NOT_RUN`. `NOT_RUN`, `BLOCKED`,
`FAIL` and `SKIP` are never `PASS`; production therefore remains
**`NOT QUALIFIED`**.

## RC.9 final-candidate addendum — 2026-12-21

**Decision remains `NOT QUALIFIED` (status `BLOCKED`).** This addendum records
the final rebuilt `0.1.0-rc.9` candidate and supersedes the artifact identity
and executed-result text of the RC.9 working-tree reconciliation addendum
above; that earlier addendum remains preserved as historical record only for
the superseded artifact `637b55a60e8a432024a67dc2abe436dbd2dfbaecbe346dbf0e8017f3c55b2227`
(11,309,952 bytes) and superseded object
`932a655fdf83623ad508a2a75c174912266c9a60cdd92501443c0de62bc83797`
(2,398,328 bytes, FNV-1a `696d745eedf04ddf`), and its `FAIL` narrative must not
be read as a result on the final candidate below.

The final unpublished, unqualified portable rc.9 candidate binary is
`target/release/warden`, 11,150,272 bytes, SHA-256
`20e2c07197f7dce7bcbd64aa186863247830e125a6972eb6df966139455cb3d8`, built from
the `0.1.0-rc.9` working tree with Zig targeting glibc 2.34 (highest required
symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage), reporting
`warden 0.1.0-rc.9 — eBPF object 2237928 bytes (fnv-1a 305e5310b1e2ea06)`. It
embeds the final rebuilt eBPF object `bpf/warden.bpf.o`, 2,237,928 bytes,
SHA-256
`95cbbe104b0cc11d0d7a89fc5c7d53e7edbf2aa103a684923d27033c977c68d9`, FNV-1a
`305e5310b1e2ea06`, `bpf/.built-from` source digest
`9a5766f1dd43f29d101dcb3868dfcc18deb53d5f7ccf50c372c725a98d543dec` (84 program
sections / 90 program symbols: 75 logical programs, 6 cross-kernel ABI
variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit`
counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps
and 1 optional XDP shield). Privileged test binaries built from the same tree
and staged for the rc.9 rows: `preopened_fd_guard` 3,913,256 bytes
`a511eb5a…`; `xdp_cgroup_privileged` 3,561,800 bytes `276da36c…`;
`rc2_network_and_lsm_matrix` 2,266,536 bytes `99f1a377…`;
`freeze_thaw_privileged` 908,280 bytes `a3215394…`. The candidate binary is not
a qualification artifact; no rc.9 tag, package, published artifact or
qualification record is claimed.

**Executed on this exact final rc.9 artifact/object:** the five guest-kernel
rows passed **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS / 0 FAIL /
0 BLOCKED total)** on Debian 12 `6.1.0-59-amd64`, Debian 13
`6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`,
Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`
(`row_rc=0 egress_rc=0 inode_guard_rc=0 kill_responder_rc=0 lsm_hook_rc=0` on
every guest). Each guest row comprises `guest_row.sh` 18 +
`phase6_privileged_validation.sh` 14 + `inode_guard_live.sh` 16 +
`kill_responder_live.sh` 9 + `lsm_hook_matrix.py` 196. All 30 BPF-LSM hooks
attached on every kernel (7 base guarded-file hooks, 21 critical additive LSM
hooks, and the optional `file_receive`/`inode_getattr` hooks). Each
`lsm_hook.log` also contains one explicit `NOT_RUN |
lsm.socket_create.containment_armed_denied` line, which is not counted as
`PASS`. The standalone exhaustive cgroup egress matrix passed **96 PASS /
0 FAIL / 0 BLOCKED** and the standalone kill-responder edge matrix passed
**49 PASS / 0 FAIL / 0 BLOCKED** on one Debian 12 guest
(`w-rc9v2-standalone`, `6.1.0-59-amd64`); the egress matrix is bounded to
cgroup egress hooks and the kill-responder matrix to the userspace responder.
Evidence is under `evidence/rc9-kernel-matrix-v2/` (`ARTIFACT.txt`,
`TOTALS.txt`, the five `w-rc9v2-*` guest directories,
`standalone-egress-deb12/` and `standalone-kill-responder-deb12/`). The first
provisional Debian 12 run (251 PASS / 2 FAIL, only the two `inode_guard_live.sh`
log-target regex waits) is preserved at
`evidence/rc9-kernel-matrix-v2-attempt1-deb12/` and was not counted; after the
regex fix the full Debian 12 row was rerun from scratch and passed.

**Still `NOT_RUN` on the final object:** bare-host row (no interactive sudo;
host `unprivileged_bpf_disabled=2`), real host containment (`contain_host` /
`lift_containment`), deep remote actions, Phase 2 posture upload, live WARDEN
Cloud/SENTINEL delivery, E-09 forced `map_full` live insert refusal, clean-host
installer/operator row and the 24 h soak (`docs/release/RC9_SOAK_PLAN.md`
pre-registers the plan for `20e2c071…` / `95cbbe10…`). `NOT_RUN`, `BLOCKED`,
`FAIL` and `SKIP` are never `PASS`. The executed rows are evidence on this exact
candidate artifact/object, not whole-candidate qualification; production
therefore remains **`NOT QUALIFIED`**. All earlier rc.1–rc.8 evidence,
including the frozen rc.8 artifact
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a` / historical
object
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932` and its
five guest-kernel rows, applies only to those prior artifacts/objects and must
not be carried forward as qualification of the current Release Candidate 9
object.

## RC.9 bare-host qualification addendum — 2026-12-21

**Decision remains `NOT QUALIFIED` (status `BLOCKED`).** This addendum records
the bare-host row executed on the final rc.9 artifact/object and supersedes
only the bare-host `NOT_RUN` sentence in the RC.9 final-candidate addendum
above; every earlier addendum in this document remains preserved as historical
record for its own artifact/object and must not be carried forward as
qualification of the current Release Candidate 9 object.

The final unpublished, unqualified portable rc.9 candidate binary is
`target/release/warden`, 11,150,272 bytes, SHA-256
`20e2c07197f7dce7bcbd64aa186863247830e125a6972eb6df966139455cb3d8`, reporting
`warden 0.1.0-rc.9 — eBPF object 2237928 bytes (fnv-1a 305e5310b1e2ea06)`,
embedding object `bpf/warden.bpf.o`, 2,237,928 bytes, SHA-256
`95cbbe104b0cc11d0d7a89fc5c7d53e7edbf2aa103a684923d27033c977c68d9`, FNV-1a
`305e5310b1e2ea06`. Both bare-host attempts ran against this exact
artifact/object on the Ubuntu 26.04.1 host kernel `7.0.0-15-generic`
(`lsm=lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`, glibc 2.43,
cgroup2 present, `unprivileged_bpf_disabled=2`) with `/etc/warden/warden.toml`
SHA-256 `ef393c7b5d569d3b0e8869b5fbb86a88909311315a12cbaad6f6dda906f33f83`
verified unchanged before and after. Both attempts `FAIL` and neither is
counted as `PASS`.

- **Attempt 1** (preserved at
  `evidence/rc9-kernel-matrix-v2-attempt1-bare-host-fail/`, not counted):
  40 PASS / 13 FAIL / 2 BLOCKED / 0 SKIPPED, `row_rc=1`. The wrapper placed
  scratch configs under `/home/<operator>`, whose uid-1000 ancestor Warden's
  `secure_fs` correctly rejects, so config/profile checks, `runtime.observe_attach`,
  `sensor.persistence_live` and most phase6 egress checks failed before
  exercising the artifact, and the two negative config checks
  (`config.arm_without_enable`, `config.root_cgroup_rejected`) passed for the
  wrong reason. `privileged.xdp_cgroup` failed with the kernel-7.0 verifier
  limit below; inode guard 16/16 and kill responder 9/9 passed.
- **Attempt 2** (preserved at
  `evidence/rc9-kernel-matrix-v2/bare-host-rc9/`): **55 PASS / 2 FAIL /
  0 BLOCKED / 0 SKIPPED**, verdict `FAIL`, `row_rc=1`, `egress_rc=0`,
  `inode_guard_rc=0`, `kill_responder_rc=0`, `host_config_unchanged=YES`.
  After moving scratch configs to a root-owned `/run/warden-bare-host-rc9.*`
  directory, the row segment passed 16/18 (config default-inert, four
  profiles, `runtime.observe_attach`, `privileged.preopened_fd`,
  `privileged.udp6_lsm`, `privileged.freeze_thaw`), phase6 egress passed
  14/14, inode guard passed 16/16 and kill responder passed 9/9. Two checks
  failed:
  1. `sensor.persistence_live` — `no persistence finding for the cron drop
     (ready=1)`. This is a harness-isolation artifact: the wrapper masked
     `/etc/cron.d` with tmpfs, and the BPF raw dentry ladder then reported the
     probe as `/warden-qual-probe-…` (tmpfs mount root has name `/`, which
     `service_path` drops) instead of `/etc/cron.d/warden-qual-probe-…`. The
     probe wrote successfully, the daemon log records 38 tamper-shaped events
     observed with 0 findings, no host cron file was touched, and the same
     check passed in all five guest rows. The working-tree wrapper is corrected
     (uncommitted) to bind-mount a root-owned scratch `cron.d` directory over
     `/etc/cron.d`; the corrected wrapper has not been rerun, so the recorded
     check remains `FAIL`.
  2. `privileged.xdp_cgroup` — a real artifact/kernel compatibility failure:
     `warden_egress_pkt` (`cgroup_skb/egress`) fails `eg.load()` at
     `tests/xdp_cgroup_privileged.rs:120` on kernel `7.0.0-15-generic` with
     `BPF program is too large. Processed 1000001 insn` (`processed 1000001
     insns (limit 1000000) max_states_per_insn 38 total_states 53338
     peak_states 2567`, stack depth 288, ~6.6 s verification). Warden logs
     `warden_egress_pkt (cgroup_skb/egress) could not attach` and
     `pkt_cutoff=UNATTACHED`; the four required `cgroup/sock_addr` hooks attach
     `4/4` and phase6's 14/14 checks pass, but that PASS is bounded to those
     hooks and does not prove `cgroup_skb/egress` packet cutoff on kernel 7.0.

The five guest-kernel rows (253/0/0 each; 1,265 PASS total) and the standalone
egress (96/96) and kill-responder (49/49) matrices remain valid on this exact
rc.9 artifact/object and are not contradicted by the bare-host findings. The
bare-host row is `FAIL` on the current Release Candidate 9 object; every
remaining unexecuted privileged row remains `NOT_RUN` (including real host
containment, deep remote actions, Phase 2 posture, live WARDEN
Cloud/SENTINEL delivery, E-09 forced `map_full`, clean-host installer/operator
and the 24 h soak). Fixing the kernel-7.0 `warden_egress_pkt` verifier failure
requires a BPF source/object/artifact rebuild, which invalidates all current
rc.9 evidence and requires fresh qualification from scratch. Production remains
**`NOT QUALIFIED`**; `FAIL`, `NOT_RUN`, `BLOCKED` and `SKIP` are never `PASS`.

## RC.9 rebuilt-object addendum — 2026-12-22

**Decision remains `NOT QUALIFIED` (status `BLOCKED`).** This addendum records
the final rebuilt `0.1.0-rc.9` candidate after replacing the monolithic inline
`warden_egress_pkt` egress CFG with a small orchestrator over four `noinline`
BPF subprograms exchanging a fixed per-CPU scratch tuple
(`egress_pkt_state_map`). It supersedes the artifact/object identity and
executed-result text of the RC.9 final-candidate addendum (2026-12-21) and the
RC.9 bare-host qualification addendum (2026-12-21) above; those earlier addenda
remain preserved as historical record only for the superseded artifact
`20e2c07197f7dce7bcbd64aa186863247830e125a6972eb6df966139455cb3d8`
(11,150,272 bytes) and superseded object
`95cbbe104b0cc11d0d7a89fc5c7d53e7edbf2aa103a684923d27033c977c68d9`
(2,237,928 bytes, FNV-1a `305e5310b1e2ea06`), and their results must not be
read as results on the final rebuilt candidate below. Every earlier dated
addendum in this document remains preserved as historical record for its own
artifact/object and must not be carried forward as qualification of the current
Release Candidate 9 object.

The final unpublished, unqualified portable rc.9 candidate binary is
`target/release/warden`, 11,158,400 bytes, SHA-256
`93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, built from
the `0.1.0-rc.9` working tree with Zig targeting glibc 2.34 (highest required
symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage), reporting
`warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`. It
embeds the final rebuilt eBPF object `bpf/warden.bpf.o`, 2,249,120 bytes,
SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d`, `bpf/.built-from` source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3` (84 program
sections / 90 program symbols: 75 logical programs, 6 cross-kernel ABI
variants and 9 `fentry` trampolines; 32 observational sensors, 6 `fexit`
counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2 `cgroup_skb` wire taps
and 1 optional XDP shield). Privileged test binaries built from the same tree
and staged for the rc.9 v3 rows: `preopened_fd_guard` 3,928,456 bytes
`8167d62c2657d01c5fb82748321c0969dc7ae3646800573aa02e5a2a6d318f43`;
`xdp_cgroup_privileged` 3,572,968 bytes
`1d4441f02454e8bae1faa62fc7425057ce4caff2578715474d179990ec0aabae`;
`rc2_network_and_lsm_matrix` 2,266,536 bytes
`99f1a377d43f4384d4be61d9cdc2fe8a3466a7263b82641b8f3a4b9d78965b81`;
`freeze_thaw_privileged` 908,280 bytes
`a32153945205715d7e630aa35dece6f584d5c84c68c9cfa5f360bc4cc063d601`. The
candidate binary is not a qualification artifact; no rc.9 tag, package,
published artifact or qualification record is claimed.

**Executed from scratch on this exact final rc.9 artifact/object:** the five
guest-kernel rows passed **253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS /
0 FAIL / 0 BLOCKED total)** on Debian 12 `6.1.0-59-amd64`, Debian 13
`6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`,
Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`
(`row_rc=0 egress_rc=0 inode_guard_rc=0 kill_responder_rc=0 lsm_hook_rc=0` on
every guest). Each guest row comprises `guest_row.sh` 18 +
`phase6_privileged_validation.sh` 14 + `inode_guard_live.sh` 16 +
`kill_responder_live.sh` 9 + `lsm_hook_matrix.py` 196. All 30 BPF-LSM hooks
attached on every kernel (7 base guarded-file hooks, 21 critical additive LSM
hooks, and the optional `file_receive`/`inode_getattr` hooks). Each
`lsm_hook.log` also contains one explicit `NOT_RUN |
lsm.socket_create.containment_armed_denied` line, which is not counted as
`PASS`. The standalone exhaustive cgroup egress matrix passed **96 PASS /
0 FAIL / 0 BLOCKED** and the standalone kill-responder edge matrix passed
**49 PASS / 0 FAIL / 0 BLOCKED** on one Debian 12 guest (`6.1.0-59-amd64`);
the egress matrix is bounded to cgroup egress hooks and the kill-responder
matrix to the userspace responder. Evidence is under
`evidence/rc9-kernel-matrix-v3/` (`ARTIFACT.txt`, `TOTALS.txt` records
`pass=1410 fail=0 blocked=0`, the five `w-rc9v3-*` guest directories,
`standalone-egress-deb12/` and `standalone-kill-responder-deb12/`).

The rebuilt object's `warden_egress_pkt` (`cgroup_skb/egress`) program passed a
kernel-7.0 verifier-load diagnostic in a privileged disposable container
sharing host kernel `7.0.0-15-generic`: `LOAD OK: warden_egress_pkt`,
`processed 42774 insns (limit 1000000) max_states_per_insn 26 total_states 2118
peak_states 1247 mark_read 0` (`evidence/rc9-kernel-matrix-v3/verifier-load-kernel7/`;
container deleted afterward). This resolves the earlier kernel-7.0 verifier
instruction-limit failure on the superseded rc.9 object, but it is a
diagnostic, not a qualification row.

**Still `NOT_RUN` on the final object:** the bare-host qualification row is
`NOT_RUN`/`BLOCKED` because the host requires an interactive sudo password
(`sudo -n true` unavailable), so the corrected bind-mount wrapper — repinned to
this final artifact/object/test binaries with default evidence path
`evidence/rc9-kernel-matrix-v3/bare-host-rc9/` — could not be executed here.
Earlier rc.9 v2 bare-host attempts were on the superseded rc.9 artifact/object
and are historical only (`PRQ_05` §0.5). Real host containment (`contain_host`
/ `lift_containment`), deep remote actions, Phase 2 posture upload, live WARDEN
Cloud/SENTINEL delivery, E-09 forced `map_full` live insert refusal, clean-host
installer/operator row and the 24 h soak
(`docs/release/RC9_SOAK_PLAN.md` pre-registers the plan for `93456cbe…` /
`c050b2e6…`) also remain `NOT_RUN`. `NOT_RUN`, `BLOCKED`, `FAIL` and `SKIP` are
never `PASS`. The executed rows are evidence on this exact candidate
artifact/object, not whole-candidate qualification; production therefore
remains **`NOT QUALIFIED`**. All earlier rc.1–rc.8 evidence, including the
frozen rc.8 artifact
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a` /
historical object
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932` and its
five guest-kernel rows, applies only to those prior artifacts/objects and must
not be carried forward as qualification of the current Release Candidate 9
object.

## RC.9 bare-host and clean-host qualification addendum — 2026-12-22

**Decision remains `NOT QUALIFIED`.** This addendum records the executed
bare-host and clean-host rows on the final rebuilt `0.1.0-rc.9` artifact
`93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4` /
object `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(2,249,120 bytes, FNV-1a `c05189a4cf75ef6d`). It supersedes only the
executed-result text of the RC.9 rebuilt-object addendum (2026-12-22) above
for the bare-host and clean-host rows; that addendum and every earlier dated
addendum remain preserved byte-for-byte as historical record for their own
artifact/object and must not be carried forward as qualification of the
current Release Candidate 9 object.

**Bare-host row — `PASS`.** The corrected wrapper
`scripts/qualification/run_bare_host_rc9.sh` (scratch configs under root-owned
`/run`; private mount namespace masking the host `/etc/warden` and bind-mounting
a root-owned scratch directory named `cron.d` over `/etc/cron.d`) was executed
on the final rc.9 artifact/object and test binaries on the Ubuntu 26.04.1 host
kernel `7.0.0-15-generic`. It recorded **57 PASS / 0 FAIL / 0 BLOCKED /
0 SKIPPED**, `verdict=PASS`, with the host configuration hash unchanged before
and after (`/etc/warden/warden.toml` SHA-256
`ef393c7b5d569d3b0e8869b5fbb86a88909311315a12cbaad6f6dda906f33f83`).
Breakdown: `guest_row.sh` 18 + `phase6_privileged_validation.sh` 14 +
`inode_guard_live.sh` 16 + `kill_responder_live.sh` 9. The thirty-hook
`lsm_hook_matrix.py` is not part of this 57-check row and remains `NOT_RUN` on
the bare host. Evidence is preserved under
`evidence/rc9-kernel-matrix-v3/bare-host-rc9/` (`RESULT.txt` records
`pass=57 fail=0 blocked=0 skipped=0 host_config_unchanged=YES verdict=PASS`).

**Clean-host installer/operator row — `FAIL` (pre-reboot).** The row was
executed on a fresh disposable Debian 13 VM (`6.12.122+deb13-amd64`, systemd
`257 (257.13-1~deb13u1)`). Pre-reboot result: **57 PASS / 4 FAIL / 0 BLOCKED /
0 SKIPPED**, `verdict=FAIL`; post-reboot is `NOT_RUN` because the pre-reboot
row failed. The four failing checks are
`cleanhost.reload.disarm_applied`,
`cleanhost.reload.disarm_restores_access`,
`cleanhost.reload.rearm_applied` and `cleanhost.reload.valid_restored`.
Root cause: while armed, the self-cgroup control guard
(`enroll_self_cgroup_control_guards()` guarding `cgroup.procs` with
`WARDEN_GUARD_ALLOW_INIT`; `guard_inode_decide()` allows only tgid 1 or Warden
itself) blocks systemd's `ExecReload=/bin/kill -HUP $MAINPID` helper cgroup
attach with `status=219/CGROUP` / `Failed to attach to cgroup
/system.slice/warden.service: Operation not permitted`. The four adjacent
`rearm_denies`, `invalid_rejected`, `invalid_stays_active` and
`invalid_keeps_guard` checks are nominal PASSes because `SIGHUP` was never
delivered. Fixing reload requires a new BPF object/artifact and full
requalification from scratch; rc.9 stays at version `0.1.0-rc.9` and remains
unqualified. Evidence is preserved under
`evidence/rc9-kernel-matrix-v3/clean-host-rc9/` (`RESULT.txt` records
`fail=4 verdict=FAIL`; `FAILURE.txt`, `raw/reload-rootcause.txt`,
`raw/preboot-journal.txt` and `cleanhost.log`).

**Aggregate v3 totals.** `evidence/rc9-kernel-matrix-v3/TOTALS.txt` now
records `pass=1524 fail=4 blocked=0`: 1,265 guest PASS + 96 standalone egress
PASS + 49 standalone kill-responder PASS + 57 bare-host PASS + 57 clean-host
pre-reboot PASS and 4 clean-host pre-reboot FAIL. Earlier rc.9 v2 evidence and
attempts on the superseded artifact `20e2c071…` / object `95cbbe10…` are
historical only (`PRQ_05` §0.5). `FAIL`, `NOT_RUN`, `BLOCKED` and `SKIP` are
never `PASS`.

**Still `NOT_RUN` on the final rc.9 object:** real host containment (`contain_host`
/ `lift_containment`), deep remote actions, Phase 2 posture upload, live WARDEN
Cloud/SENTINEL delivery, E-09 forced `map_full` live insert refusal, clean-host
post-reboot phase, full thirty-hook BPF-LSM matrix on the bare host, and the
24 h soak (`docs/release/RC9_SOAK_PLAN.md` pre-registers the plan for
`93456cbe…` / `c050b2e6…`). The executed rows are evidence on this exact
candidate artifact/object, not whole-candidate qualification; production
therefore remains **`NOT QUALIFIED`**. All earlier rc.1–rc.8 evidence,
including the frozen rc.8 artifact
`034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a` /
historical object
`de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932` and its
five guest-kernel rows, applies only to those prior artifacts/objects and must
not be carried forward as qualification of the current Release Candidate 9
object.

## RC.10 qualification-campaign and kernel-matrix addendum — 2026-12-23

**Decision remains `NOT QUALIFIED`.** The current candidate is the unpublished,
untagged `0.1.0-rc.10` source candidate built once from the tree at `9068737`
plus qualification-harness-only changes. Its unpublished, unqualified portable
candidate binary is `target/release/warden`, 11,155,672 bytes, SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, highest
required symbol `GLIBC_2.34`, reporting `warden 0.1.0-rc.10 — eBPF object
2249120 bytes (fnv-1a c05189a4cf75ef6d)`. It embeds the current Release
Candidate 10 BPF object `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(2,249,120 bytes, FNV-1a `c05189a4cf75ef6d`, source digest
`2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`), which is
byte-identical to the rc.9 embedded object. No rc.10 tag, package, published
artifact or qualification record exists. Every earlier dated addendum and
matrix above is preserved as historical record for its own artifact/object and
**must not be carried forward as qualification of the current Release Candidate 10 object**.

**Executed from scratch on this exact rc.10 artifact/object.** Five guest-kernel
rows `PASS`: 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total) on Debian 12
`6.1.0-59-amd64`, Debian 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9
`5.14.0-741.37.1.el9_9.x86_64`, Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu
24.04 `6.8.0-155-generic`, with all 30 BPF-LSM hooks attached (one explicit
containment-armed `lsm/socket_create` check per guest is `NOT_RUN` and not
counted as PASS). Standalone egress matrix `PASS` 96/96 and standalone
kill-responder edge matrix `PASS` 49/49 on one Debian 13 guest; bare-host row
`PASS` 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on
Debian 13 kernel `6.12.122+deb13-amd64`; clean-host installer/operator row
`PASS` 84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED (preboot 61 + postboot 23
across reboot boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` →
`2f773b37-1ff8-435b-b74f-51d449238642`) on a fresh disposable Debian 13 VM.
`evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0 blocked=0`
(1,265 + 96 + 49 + 57 + 84). Preserved raw failed intermediate attempts are
excluded from PASS totals and documented in
`evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md` with harness-only
`AMENDMENT-001`/`AMENDMENT-002`; no artifact/object byte changed.

**Qualification campaign Phase 1–4.** Under
`evidence/rc10-qualification-campaign/`: Phase 1 live WardenCloud E2E ran three
runtime tests (1/1 each, rc=0) on Debian 13 against the real WardenCloud binary
with default v2 signature mode. Phase 2 containment recorded 156 PASS / 0 FAIL
/ 4 BLOCKED, cleanup PASS, overall `PARTIAL` (four environmental `bpftool map
show rc=255` blocked rows). Phase 3 remote actions recorded 50 PASS / 0 FAIL /
1 BLOCKED, cleanup PASS, overall `PARTIAL` (sole environmental cgroupfs symlink
fixture). Phase 4 FPFN ran 8 policies config-check rc=0, smoke 47/47 rc=0 and
full 141/141 units with 0 blocked, 0 mismatch, cleanup OK; `metrics.json`
records detection raw attack TP 90 / FN 0, enforcement raw attack TP 48 / FN 0,
benign raw 39 units / adjudicated 33, informational A13 12 units. Harness
passes are not official Phase 4 TP/FN/TN/FP evidence, and `PARTIAL` is not a
pass.

**`NOT_RUN` at the 2026-12-23 closeout on this rc.10 artifact/object:** standalone
real host containment, standalone deep remote actions, Phase 2 posture upload,
live production WardenCloud/SENTINEL delivery, E-09 forced `map_full` insert
refusal, and the 24 h soak (pre-registered in `docs/release/RC10_SOAK_PLAN.md`).
The synthetic 24 h soak subsequently completed **`FAIL`** solely on
`soak.memory` (+27.4% against the unchanged ≤25% bound: baseline 56,484 KB →
final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; the other 14 criteria
`PASS`; raw evidence under
`evidence/rc10-qualification-campaign/rc10-soak-24h/result/`), and the
containment/remote-actions/posture rows were closed out under amendments 4–6
below. Production remains **`NOT QUALIFIED`**.

## RC.10 qualification closeout addendum — 2026-12-24

**Decision remains `NOT QUALIFIED`.** No artifact or object byte changed during
this closeout: `target/release/warden` remains 11,155,672 bytes, SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`; embedded
object `bpf/warden.bpf.o` remains 2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
`c05189a4cf75ef6d`; WardenCloud fixture binary remains
`cc63412976aa85c5b631a8e2985fd79e08a220ef94787a0e98b7780476a1a516`. Every
amendment below is qualification-harness-only and preserves its raw failed or
earlier attempts.

- **Phase 2 containment — final `PASS`.** `AMENDMENT_4_PHASE2_CONTAINMENT_W8_HI_01.md`
  recognizes the expected `warden_owned_maps` / `lsm/bpf_map` `Operation not
  permitted` denial as a W8-HI-01 PASS and adds live diagnostics/log
  assertions; the original `PARTIAL` 156 PASS / 4 BLOCKED and attempts 1–3 are
  retained. Final row: **163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1
  retained note** (cloud `contained` flag stays true after local deadline
  auto-lift until `lift_containment`) under
  `evidence/rc10-qualification-campaign/phase2-containment-closeout/`.
- **Phase 3 remote actions — final `PASS`.** `AMENDMENT_5_PHASE3_SYMLINK_FIXTURE.md`
  adds a live symlink-component refusal fixture in a private mount namespace
  without touching host `/sys/fs/cgroup`; the original `PARTIAL` 50 PASS / 1
  BLOCKED is retained. Final row: **51 PASS / 0 FAIL, cleanup PASS** under
  `evidence/rc10-qualification-campaign/phase3-remote-actions-closeout/`.
- **Phase 2 posture upload / CIS audit — focused live `PASS`.**
  `AMENDMENT_6_POSTURE_CIS_LIVE.md` preserves failed attempt 1 (4 PASS / 1
  FAIL; scan raced the daemon's 10 s `PROTECT_REFRESH` tick, harness timing)
  and records final **5 PASS / 5, cleanup PASS**: 283 real dpkg packages with
  four versions cross-checked, CIS score 70 across 18 checks, real
  `os_hardening` baseline upload, full/delta posture scans, persisted
  `CIS-AGENT-1` drift (`warn` Observe → `pass` Enforce/egress armed), invalid
  profile HTTP 400 refusal, restore to Observe; evidence under
  `evidence/rc10-qualification-campaign/phase2-posture-cis-closeout/`.
- **Wave-5 OS hardening and tracefs live — `PASS`.** `AMENDMENT_7_WAVE5_OS_HARDENING_TRACEFS_LIVE.md`
  records **27/27 PASS, cleanup PASS** on one disposable UEFI Debian 13 VM:
  Secure Boot enabled, lockdown `observed(integrity)`, IMA active/complete
  count 81 violations 0 with weak `sha1` hash (medium issue), dm-verity
  `unsupported`; live `verify_os_hardening.sh` (`PROFILE_MET`), `warden
  --strict` (rc 0), `--doctor` baseline and negative lockdown-minimum policy;
  15 verifier fixtures; tracefs pre-grant denial → scoped `0750 root:warden`
  grant → remount-reset detection → reapply → restore `0700 root:root` →
  idempotent restore → missing-group refusal; temporary user/group/helper
  removed and no shipped script/product/artifact changed; evidence under
  `evidence/rc10-qualification-campaign/wave5-os-hardening-tracefs-closeout/`.
- **24 h soak — `FAIL`, solely on `soak.memory`; rc.10 frozen.** Pre-registered
  unchanged in `docs/release/RC10_SOAK_PLAN.md`; ran in disposable VM
  `w-rc10-closeout-deb13` from `2026-12-23T22:43:37Z` (sampling epoch 0
  `2026-12-23T22:44:14Z`) to planned end `2026-12-24T22:44:14Z` (actual
  86,499 s, 1,441 samples). Staged tool and artifact hashes matched the plan
  byte for byte and `warden-soak --config /etc/warden-soak/soak.toml --check
  --strict` exited 0. Analyzer `OVERALL: FAIL`: `soak.memory` baseline
  56,484 KB → final 71,964 KB (**+27.4%** against the unchanged ≤25% bound;
  max 73,184 KB; tail slope 478.28 KB/h), while the other 14 criteria `PASS`
  (availability; fds 181/182/180; threads 4/4; CPU mean 10.53% / p95 14.48%;
  zero ring drops and bridge loss; delivery 375,160/375,160; 59 s outage
  recovery; restart 21.96 s/10.08 s; `SIGHUP` stable; disk free 7,332 MiB;
  kernel clean; liveness accepted 357,718 → 373,554). Raw evidence exported
  read-only to `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`
  (16 files, `SHA256SUMS.txt` verified; `RESULT.txt` SHA-256 `972df9b4…`
  retains the shared analyzer's stale legacy `=== RC.2 SOAK RESULT ===` header,
  unedited; the 398,470,157-byte journal is not committed, SHA-256 `a7e4f089…`
  recorded in `export-environment.txt`). No threshold, criterion, analyzer,
  tool, artifact/object or SBOM byte changed; `v0.1.0-rc.10` is frozen,
  unpublished, untagged and `NOT QUALIFIED`.

**Still `NOT_RUN` on the current Release Candidate 10 object:** live production
WardenCloud/SENTINEL delivery (no authorized production endpoint, tenant,
credentials, CA or egress permission), E-09 forced `map_full` insert refusal,
official Phase 4 TP/FN/TN/FP adjudication (unresolved; the 141/141-unit
Phase 4 run is bounded harness execution evidence only and no official
TP/FN/TN/FP count is claimed), and the 24 h real-environment
false-positive/availability measurement. The new `PASS` rows above are bounded
to their recorded disposable Debian 13 VM(s), local WardenCloud loopback
fixture and loopback/one-kernel conditions; they are not bare-host,
physical-hardware or production-endpoint qualification. The synthetic 24 h
soak is **`FAIL`** solely on `soak.memory`; `v0.1.0-rc.10` is frozen, and
production remains **`NOT QUALIFIED`**. No rc.10 tag, package, published
artifact or qualification record is claimed.

## RC.11 working-tree addendum — 2026-12-26

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
Release Candidate 11 working tree; it does not rewrite any historical section
above. The version is `0.1.0-rc.11` (unpublished, untagged, unqualified).

The current built object is 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; `bpf/.built-from` source digest is
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` (84
program sections / 90 program symbols / 75 logical programs: 32 observational
sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
`cgroup_skb` wire taps and 1 optional XDP shield; plus 6 cross-kernel ABI
variants and 9 `fentry` trampolines). The rc.11 tree carries the Wave-19 fixes
and hardening: systemd socket activation for the opt-in broker/privileged
daemons (`warden-bpf.socket` and `warden-priv.socket`, root-owned group-`warden`
`0660` sockets, strict `LISTEN_PID`/`LISTEN_FDS`/fd-3 validation), stack-passed
egress packet state, init-namespace TGID derivation from `NStgid` with
fail-closed zero-identity guards, and pinned `rustls`/`ring` TLS with no custom
crypto. An unpublished, unqualified portable candidate binary was built once
from this tree with Zig 0.14.1 targeting glibc 2.34 (`target/release/warden`,
11,534,136 bytes, SHA-256
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`, highest
required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6` and
`libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting
`warden 0.1.0-rc.11 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`).
It is not tagged, packaged, published or recorded as a qualification artifact.

**No Release Candidate 11 privileged qualification row has been executed on
this exact artifact/object:** the five guest-kernel compatibility rows, the
standalone egress and kill-responder matrices, the bare-host row, the
clean-host installer/operator row, qualification campaign Phases 1–4, live
production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
Phase 4 TP/FN/TN/FP adjudication, the 24 h soak and the 24 h real-environment
false-positive/availability measurement are all `NOT_RUN` on the current
Release Candidate 11 object. No rc.11 soak has been started.

**Historical evidence does not transfer.** The rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` five
guest-kernel rows, standalone matrices, bare-host row, clean-host row and
campaign closeout Phases 1–4 remain historical evidence for that artifact/object
only, and its completed 24 h soak **`FAIL`** solely on `soak.memory` (+27.4%
against the unchanged ≤25% bound) applies only to rc.10. Earlier rc.9, rc.8,
rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence likewise applies only
to its own historical artifacts/objects. All of it must not be carried forward as qualification of the current Release Candidate 11 object.
No rc.11 tag, package, published artifact or qualification record is claimed;
production remains **`NOT QUALIFIED`**.


## RC.12 working-tree addendum — 2026-12-28

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
Release Candidate 12 working tree; it does not rewrite any historical section
or the RC.11 addendum above. The version is `0.1.0-rc.12` (unpublished,
untagged, unqualified).

The current built object is 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; `bpf/.built-from` source digest is
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` (84
program sections / 90 program symbols / 75 logical programs: 32 observational
sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
`cgroup_skb` wire taps and 1 optional XDP shield; plus 6 cross-kernel ABI
variants and 9 `fentry` trampolines). The embedded object is unchanged from
rc.11. The rc.12 working tree keeps the Wave-19 fixes and hardening and adds
the `ProcessIdentityEngine` tombstone-debt compaction fix in
`src/process_identity.rs`, addressing the root cause of the historical rc.10
24 h `soak.memory` growth (the record table no longer accumulates tombstones
until it resizes past the 8,192-record bound; regression test
`records_table_stays_bounded_under_eviction_churn`). The soak acceptance
criteria (`soak.memory` ≤25% and tail slope ≤2 MiB/h) are unchanged. An
unpublished, unqualified portable candidate binary was built once from this
tree with Zig 0.14.1 targeting glibc 2.34 (`target/release/warden`,
11,535,288 bytes, SHA-256
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`, highest
required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6` and
`libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting
`warden 0.1.0-rc.12 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`).
It is not tagged, packaged, published or recorded as a qualification artifact.

**No Release Candidate 12 privileged qualification row has been executed on
this exact artifact/object:** the five guest-kernel compatibility rows, the
standalone egress and kill-responder matrices, the bare-host row, the
clean-host installer/operator row, qualification campaign Phases 1–4, live
production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
Phase 4 TP/FN/TN/FP adjudication, the 24 h soak and the 24 h real-environment
false-positive/availability measurement are all `NOT_RUN` on the current
Release Candidate 12 object. No rc.12 soak has been started; `docs/release/RC12_SOAK_PLAN.md`
pre-registers it on this exact artifact/object.

**Historical evidence does not transfer.** The rc.11 candidate
(`0.1.0-rc.11`, artifact `aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`)
had every privileged row `NOT_RUN` and does not transfer. The rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` five
guest-kernel rows, standalone matrices, bare-host row, clean-host row and
campaign closeout Phases 1–4 remain historical evidence for that artifact/object
only, and its completed 24 h soak **`FAIL`** solely on `soak.memory` (+27.4%
against the unchanged ≤25% bound) applies only to rc.10. Earlier rc.9, rc.8,
rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence likewise applies only
to its own historical artifacts/objects. All of it must not be carried forward as qualification of the current Release Candidate 12 object.
No rc.12 tag, package, published artifact or qualification record is claimed;
production remains **`NOT QUALIFIED`**.


## RC.13 working-tree addendum — 2026-12-28

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
Release Candidate 13 working tree; it does not rewrite any historical section
or the RC.12 addendum above. The version is `0.1.0-rc.13` (unpublished,
untagged, unqualified).

The current built object is 2,239,312 bytes, SHA-256
`45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`, FNV-1a
`83cad63398ba88b5`; `bpf/.built-from` source digest is
`1dc5fa9bcb80ae9e8f0b487ea12be942d1446909a524d382d72b0d750281ebd6` (84
program sections / 90 program symbols / 75 logical programs: 32 observational
sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
`cgroup_skb` wire taps and 1 optional XDP shield; plus 6 cross-kernel ABI
variants and 9 `fentry` trampolines). The embedded object is unchanged from
rc.12. The rc.13 working tree keeps the rc.12 Wave-19 fixes, hardening and
`ProcessIdentityEngine` tombstone-debt compaction fix, and adds the
professional one-command installation capability: root `install.sh` bootstrap
with prerequisite checks (Linux/x86_64, glibc ≥ 2.34, kernel ≥ 5.14, BTF,
cgroup v2, systemd, tools/disk/existing-install/SELinux/AppArmor), pinned
tarball SHA-256 verification before extraction, payload verification,
interactive configuration with safe defaults (`balanced`, `observe`,
bridge/heartbeat off, service not enabled or started), non-interactive flags,
atomic config writes with verified backups and rollback, secret-safe prompts,
and explicit `--enable-service` only; inner `packaging/tarball/install.sh`
preserves existing configuration unless `--replace-config` is given with
verified backup and validates with `warden --config-validate --strict`. The
soak acceptance criteria (`soak.memory` ≤25% and tail slope ≤2 MiB/h) are
unchanged. An unpublished, unqualified portable candidate binary was built once
from this tree with Zig 0.14.1 targeting glibc 2.34 (`target/release/warden`,
11,535,288 bytes, SHA-256
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a`, highest
required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6` and
`libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting
`warden 0.1.0-rc.13 — eBPF object 2239312 bytes (fnv-1a 83cad63398ba88b5)`).
It is not tagged, packaged, published or recorded as a qualification artifact.

**No Release Candidate 13 privileged qualification row has been executed on
this exact artifact/object:** the five guest-kernel compatibility rows, the
standalone egress and kill-responder matrices, the bare-host row, the
clean-host installer/operator row, qualification campaign Phases 1–4, live
production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
Phase 4 TP/FN/TN/FP adjudication, the 24 h soak and the 24 h real-environment
false-positive/availability measurement are all `NOT_RUN` on the current
Release Candidate 13 object. No rc.13 soak has been started;
`docs/release/RC13_SOAK_PLAN.md` pre-registers it on this exact
artifact/object.

**Historical evidence does not transfer.** The rc.12 candidate
(`0.1.0-rc.12`, artifact `c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`)
had every privileged row `NOT_RUN`, no rc.12 soak was started, and it does not
transfer. The rc.11 candidate (`0.1.0-rc.11`, artifact
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`) had every
privileged row `NOT_RUN` and does not transfer. The rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` five
guest-kernel rows, standalone matrices, bare-host row, clean-host row and
campaign closeout Phases 1–4 remain historical evidence for that artifact/object
only, and its completed 24 h soak **`FAIL`** solely on `soak.memory` (+27.4%
against the unchanged ≤25% bound) applies only to rc.10. Earlier rc.9, rc.8,
rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence likewise applies only
to its own historical artifacts/objects. All of it must not be carried forward as qualification of the current Release Candidate 13 object.
No rc.13 tag, package, published artifact or qualification record is claimed;
production remains **`NOT QUALIFIED`**.

## RC.14 working-tree addendum — 2026-12-29

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
Release Candidate 14 working tree; it does not rewrite any historical section,
the RC.13 addendum above or earlier addenda. The version is `0.1.0-rc.14`
(unpublished, untagged, unqualified).

The current built object is 2,181,968 bytes, SHA-256
`aa3449fdb4c269a7e8620a21f07ace659a955b204ae85580dc4bff1ba0c7a2de`, FNV-1a
`12a5b094ceea581b`; `bpf/.built-from` source digest is
`d1ba22297da49167024fad1f1a65036860bb317c11e2a2f24035bb1df2a251d4` (84
program sections / 90 program symbols / 75 logical programs: 32 observational
sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
`cgroup_skb` wire taps and 1 optional XDP shield; plus 6 cross-kernel ABI
variants and 9 `fentry` trampolines). The rc.14 working tree rebuilds the
embedded object with verifier-compatible guard programs for Linux 5.14/5.15
and 6.8 (restored `guard_fd_inode` sequence-liveness sentinel and
`WARDEN_ACCESS_NO_EMIT` guard, guarded `warden_guard_file_ioctl` program, and
a flattened bounded single-walk `warden_netlink_msg_has_xdp`), adds the
out-of-process plugin system (`src/plugins/`: manifest validation, bounded
protocol, host supervisor, example plugins and webhook notifier) and installer
hardening; it keeps the rc.13 one-command installer, the rc.12 Wave-19 fixes
and hardening, and the `ProcessIdentityEngine` tombstone-debt compaction fix
in `src/process_identity.rs` (regression test
`records_table_stays_bounded_under_eviction_churn`). The soak acceptance
criteria (`soak.memory` ≤25% and tail slope ≤2 MiB/h) are unchanged. An
unpublished, unqualified portable candidate binary was built once from this
tree with Zig 0.14.1 targeting glibc 2.34 (`target/release/warden`,
11,544,880 bytes, SHA-256
`25208d210e6592b3ea354b6eb3320e4da82c91767e41cc81185b9ac660dee4a1`, highest
required symbol `GLIBC_2.34`, dynamically linked only to `libc.so.6` and
`libm.so.6`; no `libgcc_s`, `libssl`/`libcrypto` linkage; reporting
`warden 0.1.0-rc.14 — eBPF object 2181968 bytes (fnv-1a 12a5b094ceea581b)`).
It is not tagged, packaged, published or recorded as a qualification artifact.

**A fresh five-kernel guest matrix has been executed on this exact
artifact/object in disposable VMs on 2026-12-29 and failed overall (3 PASS /
2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED):** Debian 12, Ubuntu 22.04 and
Ubuntu 24.04 passed 252/0/0 each; Debian 13 and Rocky Linux 9.9 failed 251/1/0
each solely on `privileged.xdp_cgroup` (`xdp_cgroup_privileged` loading
`warden_egress_pkt`, verifier `ENOSPC`/`StorageFull`); evidence
`evidence/rc14-kernel-matrix/`. The standalone egress and kill-responder edge
matrices, the bare-host row, the clean-host installer/operator row,
qualification campaign Phases 1–4, live production WardenCloud/SENTINEL
delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP
adjudication, the 24 h soak and the 24 h real-environment
false-positive/availability measurement remain `NOT_RUN` on the current
Release Candidate 14 object. No rc.14 soak preregistration exists and no rc.14
soak has been started.

**Historical evidence does not transfer.** The rc.13 candidate
(`0.1.0-rc.13`, artifact
`3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a` / unchanged
object `45d1cd2f74d73e1903445ea76b2403329e33b627345b0fd6f9127f9865133dda`)
had every privileged row `NOT_RUN`, no rc.13 soak was started, and it does not
transfer. The rc.12 candidate (`0.1.0-rc.12`, artifact
`c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b`) had every
privileged row `NOT_RUN`, no rc.12 soak was started, and it does not transfer.
The rc.11 candidate (`0.1.0-rc.11`, artifact
`aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb`) had every
privileged row `NOT_RUN` and does not transfer. The rc.10 artifact
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596` / object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` five
guest-kernel rows, standalone matrices, bare-host row, clean-host row and
campaign closeout Phases 1–4 remain historical evidence for that artifact/object
only, and its completed 24 h soak **`FAIL`** solely on `soak.memory` (+27.4%
against the unchanged ≤25% bound) applies only to rc.10. Earlier rc.9, rc.8,
rc.7, rc.6, rc.5, rc.3, rc.2, rc.1 and FINAL-02 evidence likewise applies only
to its own historical artifacts/objects. All of it must not be carried forward as qualification of the current Release Candidate 14 object.
No rc.14 tag, package, published artifact or qualification record is claimed;
production remains **`NOT QUALIFIED`**.

## RC.14 rebuilt-object full-matrix addendum — 2026-12-29

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
current rebuilt Release Candidate 14 artifact/object and preserves every prior
dated addendum and historical record above unchanged. The version remains
`0.1.0-rc.14` (unpublished, untagged, unqualified). The rebuilt embedded BPF
object is 2,190,632 bytes, SHA-256
`78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`, FNV-1a
`7cc7028511f5bce3`, source digest
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`; the
unpublished, unqualified portable candidate binary is
`target/release/warden`, 11,553,136 bytes, SHA-256
`8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d`,
reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a
7cc7028511f5bce3)`.

**The full five-kernel guest matrix PASSed 5/5 on this rebuilt
artifact/object.** It was executed 2026-12-29 one guest at a time in five
fresh disposable VMs, each deleted after its row (all five deleted after the
run; no protected VM touched), using all four rebuilt portable privileged
testbins (`freeze_thaw_privileged`, `preopened_fd_guard`,
`rc2_network_and_lsm_matrix`, `xdp_cgroup_privileged`): Debian 12
(`6.1.0-59-amd64`), Debian 13 (`6.12.122+deb13-amd64`), Rocky Linux 9.9
(`5.14.0-741.38.1.el9_9.x86_64`), Ubuntu 22.04 (`5.15.0-217-generic`) and
Ubuntu 24.04 (`6.8.0-163-generic`) each PASSed 252 / 0 FAIL / 0 BLOCKED (row
18, egress 14, inode_guard 16, kill_responder 9, lsm_hook 195 PASS + 1 explicit
`NOT_RUN` containment-armed line; all harness rc=0), total 1,260 PASS / 0 FAIL
/ 0 BLOCKED (`evidence/rc14-kernel-matrix-rebuilt/TOTALS.txt`:
`pass=1260 fail=0 blocked=0`). The earlier focused validation
(`evidence/rc14-verifier-fix-validation/`) is retained and subsumed. The
earlier five-kernel matrix on the superseded artifact `25208d21…` / object
`aa3449fd…` failed overall (3 PASS / 2 FAIL; 1,258 PASS / 2 FAIL / 0 BLOCKED)
and remains preserved under `evidence/rc14-kernel-matrix/` without transfer.

The standalone exhaustive egress matrix, standalone 49-check kill-responder
edge matrix, bare-host row, clean-host installer/operator row, qualification
campaign Phases 1–4, live production WardenCloud/SENTINEL delivery, E-09
forced insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h soak
and 24 h real-environment false-positive/availability measurement remain
`NOT_RUN` on the rebuilt Release Candidate 14 artifact/object; no rc.14 soak
preregistration exists and no rc.14 soak has been started. Historical
rc.13/rc.12/rc.11/rc.10/rc.9/rc.8 and earlier evidence applies only to its own
artifact/object and does not transfer. No rc.14 tag, package, published
artifact or qualification record is claimed; production remains
**`NOT QUALIFIED`**.

## RC.14 current-artifact qualification campaign addendum — 2026-12-31

**Decision remains `NOT QUALIFIED`.** This append-only addendum records the
current Release Candidate 14 artifact/object and a new dated result; it
preserves every addendum and historical record above unchanged. The version
remains `0.1.0-rc.14` (unpublished, untagged, unqualified). Historical records
for earlier artifacts, including the superseded rc.14 `8d7a2ddc…` binary and
`25208d21…`/`aa3449fd…` pair, must not be carried forward as qualification of
the current Release Candidate 14 object.

The current artifact is an unpublished, unqualified portable candidate binary
built once from this tree with Zig 0.14.1 targeting glibc 2.34 (highest
required symbol `GLIBC_2.34`; dynamically linked only to `libc.so.6` and
`libm.so.6`): `target/release/warden`, 11,553,976 bytes, SHA-256
`71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2`,
reporting `warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a
7cc7028511f5bce3)`. It embeds the verifier-fix BPF object, 2,190,632 bytes,
SHA-256 `78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90`,
FNV-1a `7cc7028511f5bce3`, source digest
`140beb3c2180e15e2c9e5528fea42fae9d34e85db5efb2ca953b8dd9cc0e5867`; 84
program sections / 90 program symbols / 75 logical programs (32 observational
sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
`cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
variants and 9 `fentry` trampolines; 42 maps including per-CPU array
`egress_pkt_scratch`).

On this exact artifact/object the 2026-12-31 campaign and standalone rows
recorded: full five-kernel guest matrix `PASS` 5/5 (252 PASS / 0 FAIL / 0
BLOCKED per guest; 1,260 PASS / 0 FAIL / 0 BLOCKED total;
`evidence/rc14-kernel-matrix-71248152/`), standalone exhaustive egress `PASS`
96/0/0, standalone kill-responder edge matrix `PASS` 49/0/0, bare-host `PASS`
57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot, synthetic 24 h soak `PASS`
15/15 pre-registered criteria (`evidence/rc14-soak-24h-rebuilt/`; plan
`docs/release/RC14_SOAK_PLAN_REBUILT.md` SHA-256
`8acfbbab21c951aa86fd85895a20ed3fb4c4e204f648f0ca996d07f0a8f50242`
unchanged), Phase 1 runtime `PASS` 3/3, Phase 2 posture/CIS `PASS` 5/5,
Phase 3 remote actions `PASS` 51/51, Wave-5 hardening `PASS` 28/28, and the
Phase 4 bounded local harness `PASS` smoke 47/47 and full 141/141 (3 repeats,
0 blocked, 0 mismatches, cleanup/pins PASS; official adjudication and external
SENTINEL `NOT_RUN`).

**Phase 2 containment is a genuine product `FAIL`** (`164 PASS / 2 FAIL / 0
BLOCKED`, exit 1, 1 retained note, cleanup PASS;
`evidence/rc14-qualification-campaign/phase2-containment/`):
`contain.egress.tcp4_lifeline` and `contain.egress.tcp6_lifeline` failed
because an operator extra `lifeline_cidrs` egress destination returned `EPERM`
instead of `OK` while containment was armed; ingress and cloud exact-tuple
lifelines passed. Raw attempts 1–3 and `AMENDMENT_PHASE2_CONTAINMENT.md` are
preserved; no threshold or assertion was weakened. Fixing the behavior changes
the artifact/object/source identity and requires a new artifact/object and
full requalification.

Live production WardenCloud/SENTINEL delivery, E-09 forced `map_full` live
insert refusal, official Phase 4 TP/FN/TN/FP adjudication, 24 h
real-environment false-positive/availability measurement, the explicit
per-guest `lsm.socket_create.containment_armed_denied` check (5 total) and the
standalone/bare-host thirty-hook BPF-LSM matrix remain `NOT_RUN` on the current
Release Candidate 14 object. Historical rc.13/rc.12/rc.11/rc.10/rc.9/rc.8 and
superseded rc.14 evidence applies only to its own artifact/object and does not
transfer. No rc.14 tag, package, published artifact or qualification record is
claimed; production remains **`NOT QUALIFIED`**.

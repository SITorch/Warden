# WARDEN — Public Release Candidate 8 Release Notes (`v0.1.0-rc.8`)

> **Legacy path notice:** this filename is retained to preserve historical PRQ and inbound links. The Release Candidate 7, Release Candidate 6, Release Candidate 5, Release Candidate 4, Release Candidate 2, Release Candidate 1, and Beta 2 notes are retained as historical record below.

> **Current candidate is not published.** `v0.1.0-rc.8` exists only as an
> unpublished source tree: there is no tag, no published package, no published
> binary asset, and no qualification artifact. The candidate integrates the
> Wave-3 through Wave-8 hardening packages and rebuilds the embedded eBPF object to
> **82 program sections / 88 program symbols** (73 logical programs, including
> 32 observational sensors and twenty-eight BPF-LSM hooks, plus 6 cross-kernel
> ABI variants and 9 `fentry` fast-path trampolines) and fixes the issues
> raised across the Wave 1 through Wave 8 review series: guarded mount and
> pivot-root boundaries, kernel BPF-map write protection, taint propagation,
> container `AF_PACKET`/`AF_XDP`/`SOCK_RAW` socket blocking, `lsm/task_kill`,
> dual-arity `lsm/bpf`, xattr and `file_ioctl` guards, self-cgroup pinning and
> drift detection, `file_receive` FD-passing guards, fail-closed guard merging,
> bounded TCP DNS reassembly, transactional XDP allowlist updates, fail-visible
> runtime-config and containment cleanup, read-only OS hardening posture,
> dm-verity systemd fail-closed boundaries, coalesced SIGHUP handling,
> fail-closed kernel executable binding, anonymous executable tainting, canonical
> XDP allowlist and shun boundaries, isolated priority spool channels, and
> nested-cgroup protected-PID freeze refusal. **No release binary is built for
> this rebuilt object**; the prior Wave-4 local binary `99fcaf4e…` is superseded
> and not paired with it. **No privileged qualification has been run against this
> object**: the five guest-kernel rows, bare-host row, armed egress and per-hook
> BPF-LSM matrices, exhaustive egress matrix, kill-responder matrix, real host
> containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09
> forced insert refusal, clean-host row and 24 h soak are all `NOT_RUN`, so the
> candidate is explicitly unqualified. Historical Release Candidate 7 and 6
> evidence belongs only to its own artifacts and objects and must not be
> carried forward. The last published pre-release is `v0.1.0-rc.2`.

These notes describe the `v0.1.0-rc.8` source candidate: an **experimental,
observe-first** Linux host sensor with optional, off-by-default enforcement. It
is **not production-qualified** and has not been published. The candidate
integrates the Wave-3 through Wave-8 source fixes on the source lineage that carries the Wave 2
and Wave 1 hardening, the rc.6 cgroup attach fix, the rc.5 realtime Cloud
control plane, host containment, deep remote actions and Phase 2 posture agent,
plus the rc.4 ring fix.

## Status (Release Candidate 8)

| Item | State |
|---|---|
| Version | `0.1.0-rc.8` (unpublished candidate; not tagged, not published) |
| Dependency basis | `Cargo.toml` and `Cargo.lock` at `0.1.0-rc.8` |
| eBPF object | 2,469,968 bytes, SHA-256 `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`; 82 program sections / 88 program symbols (73 logical programs: 32 observational, 6 `fexit`, twenty-eight BPF-LSM including `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/task_alloc`, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl` and the mount guards, 4 cgroup, 2 `cgroup_skb`, 1 XDP; plus 6 ABI variants and 9 `fentry` trampolines) |
| Local binary | Not built for this rebuilt object; the prior Wave-4 local binary `99fcaf4e…` (9,780,744 bytes) is superseded and not paired with it |
| Provenance stamp | `bpf/.built-from` source digest `bc74aeb7…` paired with the object above |
| Qualification artifact | None recorded; unpublished source candidate with no tag or packaged artifact |
| Five-kernel harness | `NOT_RUN` on this object |
| Armed egress attach | `NOT_RUN` on this object |
| Exhaustive egress matrix | `NOT_RUN` on this object |
| Live cloud E2E | `NOT_RUN` on this object (no authorized endpoint, tenant, credential or permission) |
| Bare-host row | `NOT_RUN` on this object (requires user interactive sudo) |
| Per-hook BPF-LSM armed matrix | `NOT_RUN` on this object (twenty-eight hooks including optional `lsm/inode_rmdir`, `lsm/inode_link`, `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/task_alloc`, `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`, `lsm/file_ioctl` and the mount guards) |
| Kill-responder edge matrix | `NOT_RUN` on this object |
| Clean-host install/service/reload/deadman | `NOT_RUN` on this object |
| Host containment (live) | `NOT_RUN` on this object |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` on this object |
| 24 h soak | `NOT_RUN` on this object; rc.2 `soak.cpu` FAIL and rc.3 `soak.ring_drops` FAIL are retained for their own objects only |
| Tag / GitHub Release | None for `v0.1.0-rc.8`; `v0.1.0-rc.2` remains the last published pre-release |
| Production qualification | Not achieved (`NOT QUALIFIED`) |

## What changed in Release Candidate 8

- **Added: guarded mount boundaries.** `lsm/sb_mount`, `lsm/move_mount` and
  `lsm/sb_umount` deny writes to guarded mount points with the same
  shadow/armed, root and `authorized_uid` semantics as the file guards, and
  record the attempted `(dev, ino)` identity.
- **Added: kernel BPF-map protection and attribute-read guarding.**
  `lsm/bpf_map` denies foreign writers to Warden's own maps while the agent is
  registered; `lsm/inode_getattr` covers metadata-only reads of guarded inodes.
- **Added: taint propagation and container socket blocking.**
  `lsm/task_alloc`, `lsm/bprm_committing_creds` and `lsm/ptrace_access_check`
  propagate taint across task, exec and ptrace edges; `lsm/socket_create`
  blocks `AF_PACKET` sockets inside a contained cgroup.
- **Fixed: fail-closed guard merging.** Auto-guarding an `authorized_exe` inode
  and its ancestor directories clears any prior `authorized_uid` grant and
  `ALLOW_ROOT`, and stale guarded keys are retained when a tracked path now
  resolves to a wanted key on another device so overmount detection stays
  effective.
- **Fixed: critical LSM attach rollback.** Missing critical additive LSM
  programs and partial attach failures now fail as `endpoint:self_degraded` and
  roll back every attached critical and base link instead of continuing.
- **Fixed: runtime-config tamper detection and containment cleanup.** Applied
  state covers every runtime slot, SIGHUP setter errors are logged, and failed
  enforcement/XDP cleanup during containment lift is reported as
  `endpoint:self_degraded` instead of discarded. XDP allowlist updates are
  transactional on failure.
- **Fixed: bounded TCP DNS stream reassembly.** The reassembler keys streams by
  direction, accepts full 65,535-byte RFC 1035 frames, resynchronizes after
  malformed length prefixes and enforces per-stream and aggregate memory
  budgets. UDP sendmsg telemetry is emitted only for UDP datagrams while every
  socket type is still judged by egress policy.
- **Fixed: RASA-006 explanation consistency.** The detector no longer emits an
  explanation that contradicts the recorded decision.
- **Added: Wave-4 post-audit hardening.**
  - **Fail-closed kernel executable binding and taint.** Host-root executable
    binding now fails closed when kernel `(dev, ino)` is unavailable, and
    anonymous RWX and RW-to-RX transitions taint the task through
    kprobe/fentry.
  - **XDP and containment validation.** XDP allowlist/shun lookups walk
    canonical prefix boundaries with 4096-bucket miss tracking, and lifeline
    validation rejects broad and IPv4-mapped-overlapping IPv6 CIDRs with a
    bounded extra-CIDR list.
  - **Priority delivery and eviction.** Critical/SelfTamper/SelfDegraded events
    use a bounded priority spool channel, priority alerts displace lower
    priority pending alerts, and artifact/stage eviction preserves the
    highest-severity queued findings.
  - **Process and remote-action enforcement.** PID identity is refreshed on PID
    reuse and re-verified after pidfd pinning; freeze requests refuse any
    cgroup, including descendants, containing init, Warden, a supervisor, a
    protected process or a live-protected process.
  - **Fail-closed CIS authorization.** Missing or unreadable `/etc/shadow`
    state reports `Unknown` instead of `Pass`.
  - **Wave-4 regression coverage.** Added tests for BPF taint, buckets and shun
    boundaries, lifeline CIDR validation, taint priority eviction, CIS shadow
    handling, nested-cgroup freeze refusal, priority spool isolation and
    fail-closed host-root binding.
- **Added: Wave-6, Wave-7 and Wave-8 hardening.**
  - **Wave-6 LSM self-defense.** `lsm/task_kill`, `lsm/sb_pivotroot`,
    dual-arity xattr guards and `lsm/file_ioctl` including
    `FS_IOC_ENABLE_VERITY`; dual 3-arg/4-arg `lsm/bpf` selected from the kernel
    BTF prototype; the systemd unit keeps `PrivateDevices=true` and grants no
    `/dev/mapper/control` access, so dm-verity fails closed to `unknown`.
  - **Wave-7 containment/preflight.** `WARDEN_GUARD_ALLOW_INIT`, automatic
    guarding of Warden's own `cgroup.kill`/`cgroup.freeze`, a
    `BPF_MAP_FREEZE` gate with `WARDEN_BPFLOAD` telemetry before
    `enforce_armed()`, BTF arity preflight for xattr hooks, and coalesced
    SIGHUP rate limiting (`SIGHUP_MIN_INTERVAL`).
  - **Wave-8 self-cgroup/FD hardening.** `self_cgroup_control_paths()` includes
    `cgroup.procs` and is pinned in `guarded_inode_storage`; cgroup drift emits
    `endpoint:self_tamper: Warden cgroup path drifted`; `socket_create` blocks
    `AF_PACKET`, `AF_XDP` (44) and `SOCK_RAW` (3) during containment; and
    `file_receive` enforces `guard_inode` plus full `anon_inode:[io_uring]`
    matching.
  - **Wave-6/7/8 regression coverage.** Added self-defense, hardening and
    dual-arity BTF-selection tests.
- **Inventory and regression coverage.** The rebuilt object contains **82
  program sections / 88 program symbols**: **73 logical CO-RE eBPF
  programs**—32 observational sensors, 6 `fexit` volume counters, twenty-eight
  BPF-LSM guarded-file/process-hardening programs, 4 cgroup egress gates, 2
  `cgroup_skb` wire taps and 1 optional XDP shield—plus 6 cross-kernel ABI
  variants and 9 `fentry` fast-path trampolines. Added regression coverage for
  guard merging, TCP DNS reassembly, XDP rollback, runtime-config applied
  state, sendmsg gating, containment cleanup and the Wave-4 through Wave-8
  hardening boundaries.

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
delivery is production-qualified by this Release Candidate 8.

## What is included in this candidate

- 73 logical CO-RE eBPF programs in an 82-section / 88-symbol object: 32
  observational sensors (including the six `set*id` entry/return
  credential-attempt probes, the `io_uring` ring-creation sensor, and both
  in-memory exec guards), 6 volume counters, twenty-eight BPF-LSM
  file/process-hardening guards (including the optional `lsm/inode_link`,
  `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`,
  `lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`,
  `lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`,
  `lsm/inode_removexattr`, `lsm/file_ioctl` and `lsm/socket_create`), 4 optional
  cgroup egress hooks, 2 `cgroup_skb` wire taps, and 1 optional XDP ingress
  shield. The remaining symbols are 6 cross-kernel ABI compatibility variants
  (`warden_guard_inode_setattr_legacy`, `warden_vol_udp_in_legacy`,
  `warden_vol_udp6_in_legacy`, `warden_guard_inode_setxattr_legacy`,
  `warden_guard_inode_removexattr_legacy`, and `warden_guard_bpf_kernel`) plus 9
  `fentry` fast-path trampolines for existing hooks.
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

No published `v0.1.0-rc.8` binary, `SHA256SUMS`, or published SBOM asset
exists; no release binary is built for the rebuilt object, and the prior
Wave-4 local binary `99fcaf4e…` is superseded and not paired with it. The
candidate has not been tagged and is not a release. When assets are
published, verify them with `sha256sum -c SHA256SUMS` before use.

## Honest status and known limitations

- Repository publication: `PUBLIC` — `https://github.com/SITorch/Warden`.
- GitHub Release / version tag: none for `v0.1.0-rc.8`; `v0.1.0-rc.2` remains
  the last published GitHub **pre-release** (2026-12-12).
- Production: `NOT QUALIFIED`.
- Release Candidate 8 has **not been requalified**: the five-kernel
  compatibility matrix, bare-host row, armed egress and per-hook BPF-LSM
  matrices, exhaustive egress matrix, kill-responder edge matrix, real host
  containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery, E-09
  forced insert refusal, clean-host install/service/reload/deadman row and the
  24 h soak are all `NOT_RUN` on object `1885a842…`.
- Historical Release Candidate 7 (artifact `a5c297e8…` / object `5cec550c…`,
  64 entries) and Release Candidate 6 (artifact `80828fb0…` / object
  `241dd44b…`, 63 entries) evidence is retained below for those prior objects
  only; that evidence does not transfer to rc.8.
- 24 h soak: `NOT_RUN` on the rc.8 object. The rc.3 6 h short soak passed 15 of
  16 criteria but **failed `soak.ring_drops`** (329 startup events lost with the
  256 KiB ring); the rc.2 24 h soak **FAILED** the pre-registered `soak.cpu`
  bound (mean 18.45 %, p95 20.18 %, bound 15 %). Both failures are retained for
  their own objects and are not rc.8 results.
- Real SENTINEL/cloud delivery is not qualified and not run on rc.8.
  `contain_host` can lock out an operator whose management path is outside the
  configured lifeline; validate on a disposable VM with console access before
  enabling remote commands.
- Private vulnerability reporting: enabled (API-verified); notification delivery
  and one harmless end-to-end report remain `NOT_TESTED`.
- Not a complete EDR, host firewall, or intrusion-prevention system.

Read the [authoritative Release Candidate 8 limitations](WARDEN_FINAL_KNOWN_LIMITATIONS.md)
before evaluating. `WARDEN_KNOWN_LIMITATIONS.md` is retained as a historical
PRQ-01 snapshot and is not the current authority. Historical VM cases are not
current-object qualification; no host-wide containment, full-matrix denial,
production stability, real backend delivery, or zero-risk claim is made.

## Superseded — Release Candidate 7 (unpublished, historical)

> **Historical record only.** Release Candidate 7 was an unpublished,
> unqualified candidate: artifact `a5c297e8…` / rebuilt object `5cec550c…`
> (2,063,088 bytes, 64 entries / 52 logical programs / 9 BPF-LSM hooks). Its
> privileged qualification rows were all `NOT_RUN`, and its evidence does not
> apply to `v0.1.0-rc.8`.

## Superseded — Release Candidate 6 (unpublished, historical)

> **Historical record only.** The material below describes `v0.1.0-rc.6`,
> artifact `80828fb0…` / object `241dd44b…` (63 entries). It does not apply to
> `v0.1.0-rc.8` and must not be carried forward as qualification of the current
> Release Candidate 8 object.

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
enforcement. It is kept for lineage only. RC.1 was **not production-qualified**.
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
enforcement. It is kept for lineage only. Beta 2 was **not production-qualified**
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

# WARDEN-PRQ-01 — Phase 5 Kernel / Distribution Compatibility Matrix

status=`NOT_QUALIFIED — RC.8 qualification build not executed: five guest rows, bare-host row, armed egress, exhaustive egress, twenty-eight-hook armed matrix, kill-responder matrix, containment, remote actions, live Cloud/SENTINEL delivery, E-09 and 24 h soak all NOT_RUN; historical rc.6/rc.7 evidence applies only to its own artifacts/objects`

version warden 0.1.0-rc.8

The current candidate is `warden 0.1.0-rc.8`, an **unpublished** qualification
candidate. Its rebuilt embedded eBPF object is 2,469,968 bytes, object SHA-256
`1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`,
FNV-1a `d12ae3a702f080f5` (82 program sections / 88 program symbols: 73
logical programs, 6 cross-kernel ABI variants, 9 `fentry` trampolines; 32
observational sensors, 6 `fexit` volume counters, twenty-eight BPF-LSM
guarded-file/process-hardening hooks including the optional `lsm/inode_link`,
`lsm/inode_getattr`, `lsm/bpf_map`, `lsm/bprm_committing_creds`,
`lsm/task_alloc`, `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_umount`,
`lsm/sb_pivotroot`, `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`,
`lsm/inode_removexattr`, `lsm/file_ioctl` and `lsm/socket_create`, 4 cgroup
egress gates, 2 `cgroup_skb` wire taps and 1 optional XDP shield). Its
`bpf/.built-from` source digest is `bc74aeb7…`; no release binary is built for
this rebuilt object (the prior Wave-4 local binary `99fcaf4e…` is superseded).
It carries the Wave 1 through Wave 8 source fixes: BPF lifecycle authorization,
kernelfs mount exemptions, verified sticky-origin and ancestor name
classification, atomic staged quarantine with rollback cleanup,
`lsm/inode_getattr` metadata guard, unified network canonicalization, guarded
mount and pivot-root boundaries, kernel BPF-map write protection, taint
propagation, bounded TCP DNS stream reassembly, transactional XDP allowlist
updates, fail-visible runtime-config/containment cleanup, anonymous RWX/RX
tainting via kprobe/fentry, 4096-bucket XDP miss tracking, canonical XDP
shun-boundary checks, isolated priority spool channel, fail-closed `CIS-AUTH-1`,
protected-PID verification across nested cgroups before remote freeze, guarded
init exemption and own-cgroup kill/freeze handling, `BPF_MAP_FREEZE` gating with
`WARDEN_BPFLOAD` telemetry, BTF arity preflight, coalesced SIGHUP handling,
pinned self-cgroup control paths with drift detection, container
`AF_PACKET`/`AF_XDP`/`SOCK_RAW` socket blocking, `file_receive` FD-passing
guards, read-only OS hardening posture, and the dm-verity systemd fail-closed
boundary.

**No privileged qualification has been run on this object.** Every qualification
row below is `NOT_RUN`, and the candidate is explicitly **not qualified**.
Historical Release Candidate 6 evidence (artifact `80828fb0…` / object
`241dd44b…`) and Release Candidate 7 evidence (artifact `a5c297e8…` / object
`5cec550c…`) are retained for those prior objects only and must not be
carried forward as qualification of the current Release Candidate 8 object.

## 1. Release Candidate 8 candidate (unpublished qualification build; every privileged qualification row NOT_RUN)

### 1.1 Method and harness boundary

The current Release Candidate 8 embedded eBPF object is 2,469,968 bytes,
SHA-256 `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`,
FNV-1a `d12ae3a702f080f5` (82 sections / 88 symbols / 73 logical programs / 28
BPF-LSM hooks). No release binary is built for this rebuilt object; the prior
Wave-4 local binary `99fcaf4e…` is superseded and not paired with it.
The harness and pre-registered soak plans in the repository are pinned to the
historical rc.6 or rc.7 artifacts and have not been executed against rc.8.
Reusing the same scripts on the rc.8 object requires an explicit run and
review; no row result transfers by similarity of source or object shape.

### 1.2 Qualification rows on this object

| Qualification row | Status on Release Candidate 8 object | Boundary |
|---|---|---|
| Five guest-kernel compatibility rows (Debian 13, Debian 12, Rocky Linux 9.9, Ubuntu 22.04, Ubuntu 24.04) | `NOT_RUN` | No rc.8 artifact has been booted, loaded or attached on any guest kernel |
| Bare-host row (Ubuntu 26.04.1, `7.0.0-15-generic`) | `NOT_RUN` | Requires user interactive sudo; rc.8 was not executed on the host |
| Armed egress enforcement matrix (4 hooks) | `NOT_RUN` | Not executed against the rc.8 artifact |
| Exhaustive cgroup egress matrix | `NOT_RUN` | Not executed against the rc.8 artifact |
| Per-hook BPF-LSM armed matrix (twenty-eight hooks including `inode_link`, `inode_getattr`, `bpf_map`, `task_alloc`, `sb_pivotroot`, `task_kill`, `bpf`, `inode_setxattr`, `inode_removexattr`, `file_ioctl` and the mount guards) | `NOT_RUN` | Not executed against the rc.8 artifact |
| Kill-responder edge matrix | `NOT_RUN` | Not executed against the rc.8 artifact |
| Real host containment (`contain_host` / `lift_containment`) on a disposable VM | `NOT_RUN` | Not executed against the rc.8 artifact |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `NOT_RUN` | Not executed against the rc.8 artifact |
| Phase 2 posture upload and `set_posture` / `scan_posture` | `NOT_RUN` | Not executed against the rc.8 artifact |
| Live WARDEN Cloud / SENTINEL delivery | `NOT_RUN` | No authorized endpoint, tenant, credential or permission; not executed against the rc.8 artifact |
| E-09 forced `map_full` live insert refusal | `NOT_RUN` | Capacity guards make a natural full-map insert unreachable on this object |
| 24 h soak | `NOT_RUN` | No soak has run on the rc.8 object; the rc.6/rc.7 plans are historical |

`NOT_RUN`, `BLOCKED` and `SKIP` are never reported as `PASS`. The current
candidate remains `NOT_QUALIFIED`.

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
compatibility evidence for one Ubuntu 26.04.1 host kernel, not production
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
| Five guest-kernel rows on this object | `PASS` (655 PASS / 0 FAIL / 0 BLOCKED; 131 per guest) | See §1.2; includes eight-hook matrix 74/74 on each guest; compatibility evidence, not production qualification |
| Armed egress enforcement on this object | `PASS` on five guest kernels (14/14 each) | Only the five-guest, single-profile matrix; see the eight-hook row below |
| Exhaustive cgroup egress matrix on this object | `PASS` on five guest kernels (96/96 each; 480 PASS / 0 FAIL / 0 BLOCKED standalone) | `scripts/qualification/egress_matrix_live.py` uses one throwaway loopback-only network namespace and three throwaway cgroup v2 leaves (primary, extra, sibling). Covers direct TCP4/UDP4/TCP6/UDP6; `SIGHUP` shadow→armed and armed→shadow with counter proof; rule change while armed with generation advance 2→3; `extra_cgroups`; sibling/unattached confinement; non-matching port, protocol and address controls in both families; `cgroup_path` change classified C with restart-required warning, old cgroups disarmed/cleared and new path not enforced, then a restart that enforces the new path and detaches the old cgroups. Boundary: loopback-only traffic; at most two attached cgroups plus one sibling; one `cgroup_path` change/restart cycle; `pkt_arm` stayed false so no established-connection cutoff test; E-09 `map_full` forced insert still `NOT_RUN` (a live probe showed over-capacity configs are refused at `--check` before attach, and the insert path evicts dynamic entries first, so no natural full-map insert is reachable on this object); a policy summary reports 8 exact keys for 4 deny rules (specific-port plus port=0 companion keys); not run on the bare host and not a soak |
| Kill-responder edge matrix on this object | `PASS` on five guest kernels (49/49 each; 245 PASS / 0 FAIL / 0 BLOCKED standalone) | `scripts/qualification/kill_responder_matrix_live.py`: safe defaults with all `respond.kill_*` false, repeated takedown at one anchored victim, unprotected control, protected-sender `action=refused`, `SIGHUP` disarm/re-arm proven by behaviour, and live `process_creation`/`network_connect`/`privilege_change`/`file_tamper` kills. PID-reuse, self/init and unproven/unverifiable identity branches remain unit-test-only; loopback-only traffic; not run on the bare host and not a soak |
| Bare-host row | `PASS` on Ubuntu 26.04.1, `7.0.0-15-generic` (57 PASS / 0 FAIL / 0 BLOCKED with host config isolated) | See §1.2.1: the raw host-config attempt was 57 PASS / 1 FAIL (`selftest.exit` on the host's pre-existing invalid `/etc/warden/warden.toml`) and is preserved, not counted as PASS; the eight-hook matrix was not run on the bare host; compatibility evidence for one host kernel, not production qualification |
| Eight-hook armed-enforcement matrix on this object | `PASS` on five guest kernels (74/74 each); `NOT_RUN` on the bare host | Seven required BPF-LSM hooks plus the optional `inode_rmdir` hook independently exercised for shadow allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid allow, unrelated control allow, and `SIGHUP` disarm + shadow finding; plus artifact identity, config checks, loader attachment rows and `SIGHUP` reload arm=true/arm=false. `inode_rmdir` reports the `unlink` hook by design. Not a soak or real-environment proof |
| Host containment (`contain_host` / `lift_containment`) on a disposable VM | `PASS` on one Debian 13 disposable VM (`6.12.121+deb13-amd64`): 168 PASS / 0 FAIL / 0 BLOCKED (`scripts/qualification/containment_live.py`); `NOT_RUN` on the bare host | Real daemon, real cgroup v2 egress hooks, native XDP on a throwaway veth pair and real WardenCloud mTLS/SSE; covered lifeline reachability, non-lifeline TCP4/UDP4/TCP6/UDP6 `EPERM`, XDP ingress drop, map catchalls, signed findings ingest, diagnostics while contained, armed denial counter, session severing, lift/map/state cleanup, restart rehydration and fail-open detach, `SIGHUP` reapply, `auto_lift_secs` deadline, `emergency_disarm` latch and no-hooks refusal. One VM/kernel/profile, not a soak or production proof; after local auto-lift the cloud node `contained` flag stays `true` until `lift_containment` |
| Deep remote actions (`kill_process`, `freeze_cgroup`, `thaw_cgroup`, `quarantine_file`, `fetch_forensics`) | `PASS` (live on Debian 13; freezer kernel path also `PASS` on five guests) | `kill_process`, `quarantine_file` and `fetch_forensics` **PASS** live on Debian 13; the real signed `freeze_cgroup`/`thaw_cgroup` round-trip stopped and resumed a real disposable cgroup v2 workload and ACKed read-back summaries on WardenCloud, with a reserved `init.scope` target ACKed `FAILED` and kernel state unchanged. The live cloud tests execute the shipped executors and ACK path in the test process against real WardenCloud, not a long-running daemon deployment; freezer-kernel interaction with the armed matrix and soak is unmeasured |
| Phase 2 posture upload and `set_posture` / `scan_posture` | `PASS` (live, Debian 13) | One live Agent ↔ WardenCloud run; no qualified production deployment or soak |
| 24 h soak on this object | `NOT_RUN` | Deferred to a dedicated server; no soak has run on the rc.6 artifact |
| Live SENTINEL / WARDEN Cloud delivery | `NOT_RUN` | No authorized endpoint, tenant, credential, or permission |

A `SKIP`, `BLOCKED`, or `NOT_RUN` is never reported as a `PASS`. The five guest
rows, the bare-host row and the single-VM containment run do not qualify the
object for production; the unrun 24 h soak, the remaining kill-responder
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
| Five guest-kernel rows on this object | `PASS` (harness) | 93 PASS / 0 FAIL / 2 SKIP; see the table above. This is compatibility evidence, not production qualification |
| Bare-host row | `BLOCKED` | No root path on the Ubuntu 26.04 host; recorded as `BLOCKED`, never as `PASS` |
| 24 h soak on this object | `NOT_RUN` | A 6 h short soak (a deviation) ran: 15 of 16 criteria `PASS`, `soak.ring_drops` `FAIL` (329 startup events lost with the 256 KiB ring). It cannot satisfy the 24 h criterion; see `RC3_SHORT_SOAK_DEVIATION.md` and `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.2 |
| Armed-enforcement qualification on this object | `NOT_RUN` | The matrix runs the armed guard, guarded-file denial and takedown probes, but the full eight-hook allowed/event/disarm matrix is still open |
| Live SENTINEL / WARDEN Cloud delivery | `BLOCKED / NOT_RUN` | No authorized endpoint, tenant, credential, or permission; none invented |

A `SKIP`, `BLOCKED`, or `NOT_RUN` is never reported as a `PASS`. The guest
matrix does not qualify the object for production, and the missing bare-host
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
`NOT_QUALIFIED` (§1). The rc.2 result is **not** a production qualification:
the harness is not a soak, the 24 h soak completed with a `soak.cpu` **FAIL**
(mean 18.45 % > 15 %), and operational sign-off has not happened. See
`PRQ_07_TEST_AND_PERFORMANCE_REPORT.md` §3.1 and
`WARDEN_PRODUCTION_QUALIFICATION.md` for the production gate.

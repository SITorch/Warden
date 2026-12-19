# WARDEN-PRQ-01 — Phase 6 Enforcement Qualification Status

> **Release Candidate 8 boundary (2026-12-19):** the current candidate is
> `0.1.0-rc.8` (no release binary built for the rebuilt object; object
> `1885a842…`, 2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, 82 sections / 88
> symbols / 73 logical programs / 28 BPF-LSM hooks, carrying Wave 1 through
> Wave 8 source fixes). The prior Wave-4 local binary `99fcaf4e…` is superseded
> and must not be paired with this rebuilt object. It has **not been
> requalified**: every enforcement qualification row is
> `NOT_RUN` on the current object. The executed rc.6 rows, status token and the
> dated rc.7 boundary below are retained as historical record only and do not
> transfer to Release Candidate 8.

> **Release Candidate 7 boundary (2026-12-17):** the executed rows in this
> report belong to the historical Release Candidate 6 artifact `80828fb0…` /
> object `241dd44b…`. Release Candidate 7 (`0.1.0-rc.7`, artifact `a5c297e8…`,
> object `5cec550c…`, 2,063,088 bytes) has **not been requalified**: every
> enforcement qualification row is `NOT_RUN` on the current object. The rc.6
> status token and evidence below are retained as historical record only and do
> not transfer to Release Candidate 7.


status=`EXECUTED on five guest kernels, the Ubuntu 26.04 bare host, and one Debian 13 disposable VM for Release Candidate 6 (guest rows 655 PASS / 0 FAIL / 0 BLOCKED, including eight-hook 74/74 each and exhaustive egress 96/96 each; bare-host row 57 PASS / 0 FAIL / 0 BLOCKED with host config isolated; real host containment 168 PASS / 0 FAIL / 0 BLOCKED on Debian 13 disposable VM); not a production qualification`

The three enforcement axes now each have live, armed evidence on the rc.6
artifact `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b`
(object `241dd44b…`), on five guest kernels and on the Ubuntu 26.04.1 bare
host (`7.0.0-15-generic`, host config isolated); the five guest rows also run
the per-hook eight-hook armed matrix (74/74 on each kernel). A standalone
exhaustive cgroup egress matrix, `scripts/qualification/egress_matrix_live.py`,
also passed 96 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels
(480 PASS total). This document records what ran, what the kernel actually
did, and what remains open. It
supersedes the previous `NOT_RUN` state of this file, which described
rc.1/rc.2/rc.5.

rc.5 must not be cited for enforcement: its agent could not attach a single
cgroup hook (see §1.1), so its armed egress row was a failure even though the
non-attach checks in the same run passed.

## 1. The three enforcement axes

| Axis | Mechanism | Default | Current status (rc.6) |
|---|---|---|---|
| File/inode denial | Six `lsm/*` programs; needs active `bpf` LSM, attach, populated `guarded_inodes`, `CFG_ENFORCE_ARM=1` | `[enforce] arm = false` | `PASS` — armed `-EPERM` for read, write and unlink; authorised uid still allowed; `SIGHUP` disarm restores access (16/16 on five kernels); eight-hook per-hook matrix PASS (74/74 on five guest kernels) |
| Egress denial | Four `cgroup/sock_addr` programs plus `cgroup_skb/egress` and `cgroup_skb/ingress`; needs `[egress] enabled=true`, attach to an isolated cgroup, `arm=true`, exact rule | `[egress] enabled=false, arm=false` | `PASS` — live `ARMED` attach with `hooks 4/4`, armed TCP4 / UDP4 / TCP6 denial, armed denial counter, unblocked port allowed (14/14 on five kernels); exhaustive cgroup egress matrix `PASS` 96/96 on each of the five guest kernels (480 PASS total) |
| Kill responder | Userspace signal to a judged process; multiple `kill_*` flags | All false; `mode="observe"` | `PASS` — anchored uid-65534 victim survived an outside `SIGTERM`, responder killed the sender via `pidfd_send_signal`, unprotected control still died (9/9 on five kernels) |

Detection findings, including C2 cadence, **never** acquire kill intent and
never block traffic (`wants_kill: false`, `traffic_blocked: false`).

### 1.1 The rc.5 egress defect this run exists to close

aya 0.13 forwards `CgroupAttachMode` as `bpf_link_create.flags`. The kernel's
cgroup link path rejects any non-zero flags with `EINVAL` and installs links
with `BPF_F_ALLOW_MULTI` internally, so `AllowMultiple` made every
`cgroup/sock_addr`, `cgroup_skb/egress` and `cgroup_skb/ingress` attach fail.
The agent logged an attach error and enforced nothing.

rc.6 requests `CgroupAttachMode::Single` (flags 0) at all three attach sites
(`src/loader.rs`: `attach_one_cgroup_refs`, `warden_egress_pkt`,
`warden_wire_ingress`). The object bytes did not change; only the userspace
attach mode did. The harness now also fails unless the agent reports
`egress enforcement: ARMED` with `hooks 4/4`, so a silent no-op attach cannot
be mistaken for enforcement again.

### 1.2 Method

Per guest, `scripts/qualification/run_guest_matrix.sh` runs:

| Harness | Checks | Axis / purpose |
|---|---|---|
| `scripts/phase6_privileged_validation.sh` | 14 | egress: config refusals, no-agent baseline, client cgroup confinement, shadow allow + shadow counter + `SHADOW` statement, live `ARMED` attach `hooks 4/4`, armed TCP4/UDP4/TCP6 denial, armed denial counter, allowed non-blocked port |
| `scripts/qualification/inode_guard_live.sh` | 16 | file/inode: shadow allow + medium finding + no HIGH record, armed read/write/unlink `-EPERM`, inode intact, authorised uid 65534 allowed, HIGH denial records, `SIGHUP` disarm restores access |
| `scripts/qualification/kill_responder_live.sh` | 9 | kill responder: cgroup leaf, anchored victim, absorbed outside `SIGTERM`, sender killed by the responder, unprotected control dies |
| `scripts/qualification/kill_responder_matrix_live.py` | 49 | standalone kill-responder edge matrix (not part of the 131-check guest-row total), run on each of the five guests: safe defaults with every `respond.kill_*` false, repeated takedown at one anchored uid-65534 victim, unprotected control, protected-sender `action=refused`, `SIGHUP` disarm/re-arm proven by behaviour, and live `process_creation`/`network_connect`/`privilege_change`/`file_tamper` kills |
| `scripts/qualification/eight_hook_matrix.py` | 74 | file/inode per-hook matrix: all eight BPF-LSM hooks (`file_open`, `mmap_file`, `inode_unlink`, `inode_rename`, `inode_setattr`, `file_permission`, `file_mprotect`, optional `inode_rmdir`) individually exercised for shadow allow + medium finding, armed `-EPERM` + HIGH finding, authorised uid allow, unrelated control allow and `SIGHUP` disarm allow + shadow finding; plus artifact identity, config checks, loader attachment rows, `SIGHUP` reload arm=true/false and pre-opened fd content intactness |
| `scripts/qualification/guest_row.sh` | 18 | artifact identity, self-test, profiles, live observe attach, persistence detection, four privileged kernel tests (incl. `freeze_thaw_privileged` and `xdp_cgroup_privileged`) |
| `scripts/qualification/egress_matrix_live.py` | 96 | standalone exhaustive egress matrix (not part of the 131-check guest-row total), run on each of the five guests: direct TCP4/UDP4/TCP6/UDP6, `SIGHUP` shadow→armed, rule change while armed with generation advance, disarm back to shadow with counter proof, `extra_cgroups`, sibling confinement, non-matching port/protocol/address controls, and `cgroup_path` change/classification plus restart detachment |

A `BLOCKED` or `SKIP` line is never counted as `PASS`. Counts are taken from
`CLASSIFICATION:` lines, one line per check, and written per guest to
`RESULT.txt`.

### 1.3 Results

| Kernel / distribution | Egress | Inode guard | Eight-hook | Kill responder | Row total |
|---|---|---|---|---|---|
| Debian 13, `6.12.121+deb13-amd64` | 14/14 | 16/16 | 74/74 | 9/9 | 131 PASS |
| Debian 12, `6.1.0-58-amd64` | 14/14 | 16/16 | 74/74 | 9/9 | 131 PASS |
| Rocky Linux 9.9, `5.14.0-741.34.1.el9_9.x86_64` | 14/14 | 16/16 | 74/74 | 9/9 | 131 PASS |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 14/14 | 16/16 | 74/74 | 9/9 | 131 PASS |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 14/14 | 16/16 | 74/74 | 9/9 | 131 PASS |

Totals: **655 checks, 655 PASS, 0 FAIL, 0 BLOCKED**. Every row had an active
`bpf` LSM and `io_uring_disabled=0`, so no check was skipped.

Standalone exhaustive egress matrix (`scripts/qualification/egress_matrix_live.py`,
not counted in the 655): **96 PASS / 0 FAIL / 0 BLOCKED on each of the five
guest kernels, 480 PASS total**, exit 0, with cleanup verified on every guest
(no leftover agent, network namespace or throwaway cgroup). It uses one
throwaway loopback-only network namespace and three throwaway cgroup v2 leaves
(primary, extra, sibling). On each kernel it exercised direct TCP4/UDP4/TCP6/UDP6
traffic; `SIGHUP` reload from `SHADOW` to `ARMED` with kernel-verified writes and
`hooks 4/4`; a rule change while armed that removed one rule, added another and
advanced policy generation 2→3 with unchanged rules still enforced; `SIGHUP`
disarm back to `SHADOW` with traffic allowed and the shadow counter resuming;
`extra_cgroups` denial; sibling/unattached cgroup confinement; non-matching
port, protocol and address controls in both families; and a `cgroup_path` change
classified C with a restart-required warning, live hooks disarmed/cleared on the
old cgroups while the new path was not enforced, followed by a real daemon
restart that enforced the new cgroup (`cgroups=1`) and detached the old cgroups.
Boundary: loopback-only traffic; two attached cgroups plus one sibling; one
`cgroup_path` change/restart cycle; `pkt_arm` stayed false, so no
established-connection cutoff test; E-09 `map_full` forced insert remains
`NOT_RUN` (a live probe showed the config loader refuses over-capacity
policies at `--check` before attach, and the insert path bounds the desired set
and evicts dynamic entries first, so no natural full-map insert is reachable on
this object); 4 deny rules appear as 8 exact keys (specific-port plus port=0
companion); not run on the bare host and not a soak.

The standalone kill-responder edge matrix
(`scripts/qualification/kill_responder_matrix_live.py`, not counted in the 655)
passed **49 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels, 245
PASS total**, exit 0, with cleanup verified on every guest. On each kernel it
proved that safe defaults observe the four classes without killing anyone;
repeated outside `SIGTERM`s leave an anchored uid-65534 victim alive and kill
each sender; an unprotected control's sender survives while the control dies; a
protected uid-65534 sender gets `action=refused` and neither process is killed;
`SIGHUP` disarm stops new kills and `SIGHUP` re-arm restores them; and the
`process_creation`, `network_connect`, `privilege_change` and `file_tamper`
classes all reach `action=killed` through the real daemon. Boundary: one
anchored victim per phase, loopback-only traffic, one disarm/re-arm cycle, and
PID-reuse/self/init/unproven/unverifiable identity branches are unit-test-only;
not run on the bare host and not a soak.

The bare-host row also ran on Ubuntu 26.04.1 (`7.0.0-15-generic`) with the
same artifact and harnesses: egress 14/14, inode guard 16/16, kill responder
9/9 and `guest_row.sh` 18/18, for **57 PASS / 0 FAIL / 0 BLOCKED** in
clean-config isolation; the eight-hook matrix was not run on the bare host, so
that row remains the 57-check set. The initial execution against the live host
config was 57 PASS / 1 FAIL / 0 BLOCKED: `selftest.exit` failed because the
host's pre-existing `/etc/warden/warden.toml` is rejected by `--config-validate`
(`authorized_uid = 0` with `allow_root = false`, legacy schema); that raw run
is preserved and is **not** counted as PASS. The clean-config execution of
`guest_row.sh` ran in a private mount namespace with `/etc/warden` masked,
matching the five guests' absence of an installed config; the host file was
verified unchanged. See `PRQ_05` §1.2.1.

Concrete kernel observations, on every one of the five guests:

- `egress enforcement: ARMED` with `hooks 4/4` attached, and the client process
  confined to the throwaway cgroup;
- `connect()` to the blocked TCP4 port returned `EPERM`, `sendto()` on UDP4
  returned `EPERM`, and `connect()` over TCP6 returned `EPERM`;
- `connect()` to the same host on an unblocked port returned success;
- `egress_stats` recorded both the shadow match and the armed denial;
- in shadow mode the guarded file read succeeded and produced a medium
  (would-deny) finding with no HIGH denial record;
- armed, read/write/unlink of the guarded inode returned `-EPERM`, the file
  survived the refused unlink, uid 65534 still read it, HIGH denials were
  recorded, and `SIGHUP` with `arm=false` restored access;
- the kill responder killed the process that sent `SIGTERM` at an anchored
  victim, while an unprotected control victim died as the kernel normally does;
- the kill-responder edge matrix additionally proved safe defaults, repeated
  takedown, protected-sender refusal, `SIGHUP` disarm/re-arm and live kills for
  the shell-exec, unsanctioned-connect, privilege-raise and watched-file classes
  (49/49 on each of the five kernels);
- for each of the eight BPF-LSM hooks the agent reported the loader attachment
  row (`warden_guard_inode_rmdir` attached on `lsm/inode_rmdir`), and `SIGHUP`
  reloads reported `arm=true` and `arm=false`;
- in shadow mode every hook allowed its unauthorised operation (the
  `inode_rmdir` case reached the filesystem and returned `ENOTEMPTY`) and
  emitted a medium `endpoint:access_denied` finding with
  `denied=false`, `reason=guarded_access_shadow` and the matching hook,
  guarded `(dev, ino)` and intent;
- armed, every hook denied with `EPERM` and emitted a HIGH finding with
  `denied=true`, `reason=guarded_access_denied`; file and metadata state stayed
  intact, and the pre-opened `file_permission` fd returned its original
  content;
- authorised uid 65534 and an unrelated control operation were allowed in every
  hook row, and the final `SIGHUP` disarm returned to shadow mode, allowing the
  operation and recording a shadow finding.

The signed cloud `freeze_cgroup`/`thaw_cgroup` round-trip also passed live on
Debian 13 (`tests/live_cloud_freeze_thaw.rs`) against the real WardenCloud
binary and a disposable cgroup v2 leaf: the signed `freeze_cgroup` command set
`cgroup.freeze=1` and stalled the workload while WardenCloud recorded the ACK
with the read-back summary; the signed `thaw_cgroup` command set
`cgroup.freeze=0` and the workload resumed; and a signed command naming the
reserved `init.scope` target was refused by the product, ACKed `FAILED`, and
left kernel state unchanged.

Real host containment was executed separately on the Debian 13 disposable VM
(`6.12.121+deb13-amd64`) with `scripts/qualification/containment_live.py`
against the rc.6 artifact, the real WardenCloud binary and a throwaway cgroup
v2 leaf plus native XDP on a throwaway veth pair: **168 PASS / 0 FAIL / 0
BLOCKED** (exit 0). It verified baseline TCP4/UDP4/TCP6/UDP6 traffic; signed
`contain_host` ACK/node state/persisted state file; lifeline TCP4/TCP6 and cloud
reachability; non-lifeline TCP4/UDP4/TCP6/UDP6 egress `EPERM`; XDP ingress
allow/drop; real `bpftool` map catchalls; signed findings ingest (26 accepted);
`collect_diagnostics` while contained; the kernel `armed_denied` counter;
`kill_sessions` severing one PTY holder while daemon and non-PTY control
survived; `lift_containment` restoration and map/state cleanup; restart
rehydration and fail-open detach; `SIGHUP` reapply; `auto_lift_secs=60` deadline
log, state removal and traffic restoration; `emergency_disarm` node clear,
sticky `SIGHUP` latch and re-contain/lift; and no-hooks `contain_host` refusal
ACKed `FAILED` with no state file.

Boundary: one disposable VM, one kernel, one profile, one veth pair; not run on
the bare host and not a soak. After a local `auto_lift_secs` deadline the
WardenCloud node `contained` flag stays `true` until an operator sends
`lift_containment`, because the agent has no command to ACK for a
deadline-driven lift; local kernel state and traffic are restored.

### 1.4 What this does not prove

- Not a production qualification: the guest rows ran in disposable Incus VMs
  and the bare-host row ran on one Ubuntu 26.04.1 host with host config
  isolated, with a single profile per axis.
- The eight-hook per-hook matrix PASS is on the five disposable guest kernels
  (74/74 each); it has not been run on the bare host, and it is not a soak or a
  real-environment false-positive measurement.
- The exhaustive cgroup egress matrix PASS is on the five disposable guest
  kernels (96/96 each, 480 PASS total standalone, loopback-only throwaway
  namespaces); it has not been run on the bare host. `pkt_arm` remained false
  (no established-connection cutoff test), only one `cgroup_path` change/restart
  cycle ran, and E-09 `map_full` forced insert remains `NOT_RUN`: the shipped
  capacity guards refuse over-capacity configs before attach and evict dynamic
  entries before inserting, so the refusal path is unreachable without a
  smaller-map object or an injected fault.
- The kill-responder edge matrix PASS is on the five disposable guest kernels
  (49/49 each, 245 PASS total standalone); it has not been run on the bare host,
  uses loopback-only traffic and one anchored victim per phase, and leaves
  PID-reuse, self/init and unproven/unverifiable identity branches to unit tests.
  It is not a soak or a real-environment false-positive measurement.
- Real host containment through cgroup egress/XDP maps passed on one Debian 13
  disposable VM (`6.12.121+deb13-amd64`, 168 PASS / 0 FAIL / 0 BLOCKED) via
  `scripts/qualification/containment_live.py`, using a real cgroup v2 leaf,
  native XDP on a throwaway veth pair and the real WardenCloud binary over
  loopback mTLS/SSE. It was not run on the bare host, and it is not a soak or a
  production proof. After a local `auto_lift_secs` deadline the cloud node
  `contained` flag stays `true` until an operator sends `lift_containment`
  because the agent has no command to ACK for a deadline-driven lift.
- The bare-host row proves one Ubuntu 26.04.1 host kernel (`7.0.0-15-generic`)
  with host config isolated (57 PASS / 0 FAIL / 0 BLOCKED; the raw host-config
  attempt was 57 PASS / 1 FAIL, preserved); it does not include the eight-hook
  matrix, host containment was not run on the bare host, and the 24 h soak
  remains `NOT_RUN`.
- The live cloud freezer round-trip executes the shipped product executor and
  ACK path in the test process against the real WardenCloud server and a real
  disposable cgroup v2 leaf; the freezer syscall path also ran live at kernel
  level on all five guests, but no long-running daemon deployment or soak has
  measured its interaction with the armed matrix.

## 2. Test-integrity fix (the PRQ enforcement-adjacent change)

The old `tests/preopened_fd_guard.rs` printed `SKIP` and returned normally when
root/`CAP_BPF`/`bpf` LSM were absent; Cargo counted that as `ok`, so an
unprivileged run could appear to prove in-kernel `-EPERM`. PRQ changed this:

- the runtime case is `#[ignore]`d — default `cargo test` reports it as
  `ignored`, never `ok`;
- any unmet precondition **when the test is explicitly invoked** is a hard
  failure (`assert_eq!(geteuid(), 0)`, `unwrap_or_else(panic!)` for object load
  and BTF);
- a regression test asserts the `#[ignore]` annotation stays after `#[test]`;
- `scripts/test-privileged.sh` checks root, `CAP_BPF` (bit 39), active `bpf`
  LSM, and object presence, then runs the ignored test with `--ignored`.

Exit convention: **0 = PASS, 1 = FAIL, 77 = SKIP**. On the unprivileged dev host
the runner returned `SKIP ... exit 77` — explicitly **not** a pass.

Evidence: `evidence/prq/PRQ_02_TEST_SEMANTICS_FIX.txt`.

## 3. Misleading-success fix in arming

Before PRQ, `set_enforce_arm(true)` with no LSM attached logged a warning but
still wrote `CFG_ENFORCE_ARM=1` and returned `Ok(())`, so telemetry could say
`arm=true` while nothing would deny. It now fails closed (see
`PRQ_02_SECURITY_REVIEW.md` §2). This makes it harder for an operator to believe
enforcement is active when it is not — but it does not itself qualify
enforcement.

## 4. What a real qualification must capture

For each axis, in a fresh disposable VM:

1. kernel release, active `lsm=` list, capability set, BTF availability;
2. build digest / SHA-256 of the exact object loaded;
3. program attach IDs and per-hook attachment success/failure;
4. arm state read back from the kernel (not the requested value);
5. policy/map contents actually installed;
6. a positive test (denial occurs, syscall returns `-EPERM`) and a negative test
   (non-matching operation allowed);
7. shadow-mode behaviour (would-deny counted, operation allowed);
8. reload transitions A–E and rollback on injected failures;
9. cleanup verification (no leftover programs, maps, cgroups, or processes);
10. explicit final status from `scripts/test-privileged.sh` (0/1/77) — a `77`
    is recorded as `SKIP`, never folded into a passing count.

## 5. Safety rules

- Never run on the active host or a production system.
- Always use a disposable VM with console/out-of-band recovery.
- Kill-responder tests use throwaway processes only.
- Capture rollback evidence before declaring any enforcement test complete.

## 6. Decision

| Axis | Status |
|---|---|
| File/inode LSM denial | `PASS` on five guest kernels (16/16 each); eight-hook per-hook matrix `PASS` (74/74 each) |
| cgroup egress denial | `PASS` on five guest kernels (14/14 each) — first armed evidence in this line; rc.5 could not attach |
| Kill responder | `PASS` on five guest kernels (9/9 baseline each; edge matrix 49/49 each, 245/0/0 standalone) |
| Privileged test harness honesty | `PASS` |
| Eight-hook armed matrix | `PASS` on five guest kernels (74/74 each); `NOT_RUN` on the bare host |
| Exhaustive cgroup egress matrix | `PASS` on five guest kernels (96/96 each; 480/0/0 standalone) — loopback-only; `pkt_arm=false`; E-09 forced insert `NOT_RUN` (blocked by the capacity guards; over-capacity configs are refused at `--check`); `NOT_RUN` on the bare host |
| Bare-host row | `PASS` on Ubuntu 26.04.1, `7.0.0-15-generic` (57/0/0 with host config isolated; raw host-config run 57 PASS / 1 FAIL preserved) |
| Host containment (live) | `PASS` on one Debian 13 disposable VM (`6.12.121+deb13-amd64`): 168/0/0 via `scripts/qualification/containment_live.py`; `NOT_RUN` on the bare host |
| 24 h soak | `NOT_RUN` (deferred) |
| Overall enforcement qualification | `PARTIAL` → production blocker remains |

The three axes have live armed evidence on the rc.6 object, the five guest
kernel rows include the per-hook eight-hook matrix, and real host containment
passed 168/168 on one Debian 13 disposable VM. What keeps the overall status at
`PARTIAL` is breadth, not a failing check: host containment has not run on the
bare host or as a soak, the 24 h soak has not run, the eight-hook matrix has not
run on the bare host, and the default-safety, clean-host and E-09 rows in
`WARDEN_FINAL_KNOWN_LIMITATIONS.md` remain
unpromised. None of them may be reported as `PASS` on the strength of the five
guest rows, the bare-host row, the exhaustive egress matrix or the single
containment VM run.

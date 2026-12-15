# WARDEN-PRQ-01 — Phase 6 Enforcement Qualification Status

status=`EXECUTED on five guest kernels and the Ubuntu 26.04 bare host for Release Candidate 6 (guest rows 285 PASS / 0 FAIL / 0 BLOCKED; bare-host row 57 PASS / 0 FAIL / 0 BLOCKED with host config isolated); not a production qualification`

The three enforcement axes now each have live, armed evidence on the rc.6
artifact `80828fb077787ab90f0c238cdd838e3d94fe15059b95e7aa20724dcc7fb8bf4b`
(object `241dd44b…`), on five guest kernels and on the Ubuntu 26.04.1 bare
host (`7.0.0-15-generic`, host config isolated). This document records what
ran, what the kernel actually did, and what remains open. It supersedes the previous
`NOT_RUN` state of this file, which described rc.1/rc.2/rc.5.

rc.5 must not be cited for enforcement: its agent could not attach a single
cgroup hook (see §1.1), so its armed egress row was a failure even though the
non-attach checks in the same run passed.

## 1. The three enforcement axes

| Axis | Mechanism | Default | Current status (rc.6) |
|---|---|---|---|
| File/inode denial | Six `lsm/*` programs; needs active `bpf` LSM, attach, populated `guarded_inodes`, `CFG_ENFORCE_ARM=1` | `[enforce] arm = false` | `PASS` — armed `-EPERM` for read, write and unlink; authorised uid still allowed; `SIGHUP` disarm restores access (16/16 on five kernels) |
| Egress denial | Four `cgroup/sock_addr` programs plus `cgroup_skb/egress` and `cgroup_skb/ingress`; needs `[egress] enabled=true`, attach to an isolated cgroup, `arm=true`, exact rule | `[egress] enabled=false, arm=false` | `PASS` — live `ARMED` attach with `hooks 4/4`, armed TCP4 / UDP4 / TCP6 denial, armed denial counter, unblocked port allowed (14/14 on five kernels) |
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
| `scripts/qualification/guest_row.sh` | 18 | artifact identity, self-test, profiles, live observe attach, persistence detection, four privileged kernel tests (incl. `freeze_thaw_privileged` and `xdp_cgroup_privileged`) |

A `BLOCKED` or `SKIP` line is never counted as `PASS`. Counts are taken from
`CLASSIFICATION:` lines, one line per check, and written per guest to
`RESULT.txt`.

### 1.3 Results

| Kernel / distribution | Egress | Inode guard | Kill responder | Row total |
|---|---|---|---|---|
| Debian 13, `6.12.121+deb13-amd64` | 14/14 | 16/16 | 9/9 | 57 PASS |
| Debian 12, `6.1.0-58-amd64` | 14/14 | 16/16 | 9/9 | 57 PASS |
| Rocky Linux 9.9, `5.14.0-741.34.1.el9_9.x86_64` | 14/14 | 16/16 | 9/9 | 57 PASS |
| Ubuntu 22.04.5, `5.15.0-208-generic` | 14/14 | 16/16 | 9/9 | 57 PASS |
| Ubuntu 24.04.5, `6.8.0-155-generic` | 14/14 | 16/16 | 9/9 | 57 PASS |

Totals: **285 checks, 285 PASS, 0 FAIL, 0 BLOCKED**. Every row had an active
`bpf` LSM and `io_uring_disabled=0`, so no check was skipped.

The bare-host row also ran on Ubuntu 26.04.1 (`7.0.0-15-generic`) with the
same artifact and harnesses: egress 14/14, inode guard 16/16, kill responder
9/9 and `guest_row.sh` 18/18, for **57 PASS / 0 FAIL / 0 BLOCKED** in
clean-config isolation. The initial execution against the live host config was
57 PASS / 1 FAIL / 0 BLOCKED: `selftest.exit` failed because the host's
pre-existing `/etc/warden/warden.toml` is rejected by `--config-validate`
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
  victim, while an unprotected control victim died as the kernel normally does.

The signed cloud `freeze_cgroup`/`thaw_cgroup` round-trip also passed live on
Debian 13 (`tests/live_cloud_freeze_thaw.rs`) against the real WardenCloud
binary and a disposable cgroup v2 leaf: the signed `freeze_cgroup` command set
`cgroup.freeze=1` and stalled the workload while WardenCloud recorded the ACK
with the read-back summary; the signed `thaw_cgroup` command set
`cgroup.freeze=0` and the workload resumed; and a signed command naming the
reserved `init.scope` target was refused by the product, ACKed `FAILED`, and
left kernel state unchanged.

### 1.4 What this does not prove

- Not a production qualification: the guest rows ran in disposable Incus VMs
  and the bare-host row ran on one Ubuntu 26.04.1 host with host config
  isolated, with a single profile per axis.
- The eight-hook armed matrix (per-hook allow/event/disarm coverage) is
  `NOT_RUN`; rc.6 arms four egress hooks, the inode guard and the responder.
- Real host containment through cgroup egress/XDP maps on a real host is
  `NOT_RUN`; the cloud `contain_host` test uses simulated maps.
- The bare-host row proves one Ubuntu 26.04.1 host kernel (`7.0.0-15-generic`)
  with host config isolated (57 PASS / 0 FAIL / 0 BLOCKED; the raw host-config
  attempt was 57 PASS / 1 FAIL, preserved); it does not replace the eight-hook
  matrix, real containment or the 24 h soak, which is `NOT_RUN`.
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
| File/inode LSM denial | `PASS` on five guest kernels (16/16 each) |
| cgroup egress denial | `PASS` on five guest kernels (14/14 each) — first armed evidence in this line; rc.5 could not attach |
| Kill responder | `PASS` on five guest kernels (9/9 each) |
| Privileged test harness honesty | `PASS` |
| Eight-hook armed matrix | `NOT_RUN` |
| Bare-host row | `PASS` on Ubuntu 26.04.1, `7.0.0-15-generic` (57/0/0 with host config isolated; raw host-config run 57 PASS / 1 FAIL preserved) |
| 24 h soak | `NOT_RUN` (deferred) |
| Overall enforcement qualification | `PARTIAL` → production blocker remains |

The three axes have live armed evidence on the rc.6 object. What keeps the
overall status at `PARTIAL` is breadth, not a failing check: the per-hook
eight-hook matrix, real host containment and the 24 h soak have not run. None
of them may be reported as `PASS` on the strength of the five guest rows or
the bare-host row.

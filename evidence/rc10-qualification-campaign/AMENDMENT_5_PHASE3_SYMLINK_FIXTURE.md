# Amendment 5 — Phase 3 symlink-component live fixture

Date (UTC): 2026-12-24
Affected artifact/object: **none** — `target/release/warden` remains
SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`;
BPF object `bpf/warden.bpf.o` remains
SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(FNV-1a `c05189a4cf75ef6d`). WardenCloud fixture binary remains
SHA-256 `cc63412976aa85c5b631a8e2985fd79e08a220ef94787a0e98b7780476a1a516`.
This is a qualification-harness-only amendment; no product code or original
evidence was removed or rewritten.

## 1. Original execution (retained)

The original Phase 3 remote-actions run on the unchanged rc.10 artifact is
preserved verbatim under
`evidence/rc10-qualification-campaign/phase3-remote-actions/`. On Debian 13
kernel `6.12.122+deb13-amd64` it produced **50 PASS / 0 FAIL / 1 BLOCKED**
(`PARTIAL`; cleanup PASS).

The sole blocked row was `freeze.refusal.symlink_component`: the original
driver tried to construct the symlink component directly under the real cgroup
v2 hierarchy (`/sys/fs/cgroup`), but cgroupfs/sysfs cannot contain a symlink,
so the precondition could not be created in this VM.

## 2. Harness change

File: `evidence/rc10-qualification-campaign/drivers/phase3_remote_actions.py`

- Before (HEAD `a488c8b`): SHA-256
  `387d6a583ba763a21eac94169894be2de0841b5e7494d58eb3bf69fece3d272f`
- After: SHA-256
  `280dce65e9bdc61c66ca467219a55b6d2e75bfb1f7d6ddc9590a4fe127e3b56e`

Changes:

1. Preflight now also requires `unshare` and `mount`; if either is missing the
   phase is blocked before running.
2. Removed the hardcoded BLOCKED row from `freeze_cases()`.
3. Added a live fixture at the end of `fixture_cases()` that exercises the
   exact real daemon refusal path:
   - launches a dedicated fixture daemon inside a private mount namespace
     (`unshare -m --propagation private`) with a tmpfs mounted over
     `/sys/fs/cgroup` and a symlink
     `/sys/fs/cgroup/warden_p3_symlink_<pid> -> /tmp`;
   - verifies from outside the namespace that the host `/sys/fs/cgroup` is
     untouched (no symlink created; `cgroup.controllers` still present);
   - issues a signed v2 `freeze_cgroup` command `fixture-symlink-0005` and
     requires a FAILED ACK with summary containing `is not a real directory`;
   - requires the daemon log to show the executed command and the daemon to
     remain alive.

The host `/sys/fs/cgroup` is never modified. No artifact/object change was
made.

## 3. Final execution result

- VM: disposable Debian 13, kernel `6.12.122+deb13-amd64`
- Command exit code: `0` (`phase3-run.rc`)
- Summary: `total=51 pass=51 cleanup=PASS overall=PASS`
- Raw evidence: `evidence/rc10-qualification-campaign/phase3-remote-actions-closeout/`
  (`run/results.json`, `run/summary.txt`, `run/cleanup.json`,
  `phase3-run.log`, fixture daemon logs including
  `run/warden-fixture-symlink-ns.log`)
- Live symlink row details from `results.json` / `phase3-run.log`:
  - `daemon_ready`: fixture daemon entered event loop in private mount
    namespace
  - `namespace_symlink_fixture`: `ns_symlink=True
    host_cgroupfs_untouched=True`
  - `ack_failed`: `succeeded=False`, summary
    `freeze_cgroup refused: cgroup component /sys/fs/cgroup/warden_p3_symlink_1512 is not a real directory`
  - `daemon_log`: `executed remote command fixture-symlink-0005`
  - `daemon_alive`: `poll=None`
- Cleanup PASS. Existing fixture cleanup messages (`did not exit in 6s;
  sending SIGKILL`) are the driver's pre-existing timeout-based fixture
  shutdown behavior, not a test failure.

## 4. Effect on qualification status

The Phase 3 remote-actions live row on the frozen rc.10 artifact/object is now
`PASS` (51/51, cleanup PASS) in
`evidence/rc10-qualification-campaign/phase3-remote-actions-closeout/`.
Evidence is bounded to one disposable Debian 13 VM guest using the local
WardenCloud fixture and default v2 signature policy; it does not represent a
production endpoint and is not official Phase 4 TP/FN/TN/FP evidence.

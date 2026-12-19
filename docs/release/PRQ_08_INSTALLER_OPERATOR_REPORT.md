# WARDEN-PRQ-01 — Phase 8 Installer & Operator Experience Report

> **Release Candidate 8 boundary (2026-12-19):** the current candidate is
> `0.1.0-rc.8` (no release binary built for the rebuilt object; object
> `1885a842…`, 2,469,968 bytes, FNV-1a `d12ae3a702f080f5`, 82 sections / 88
> symbols / 73 logical programs / 28 BPF-LSM hooks, carrying Wave 1 through
> Wave 8 source fixes). The prior Wave-4 local binary `99fcaf4e…` is superseded
> and must not be paired with this rebuilt object. Its clean-host
> install/service/reload/deadman row and all other qualification
> rows are `NOT_RUN` on the current object. The rc.6 installer evidence and the
> dated rc.7 boundary below apply only to their own historical artifacts and do
> not transfer to Release Candidate 8.

> **Release Candidate 7 boundary (2026-12-17):** the current candidate is
> `0.1.0-rc.7` (artifact `a5c297e8…`, object `5cec550c…`, 2,063,088 bytes). Its
> clean-host install/service/reload/deadman row and all other qualification
> rows are `NOT_RUN` on the current object. The rc.6 installer evidence below
> applies only to artifact `80828fb0…` / object `241dd44b…` and does not
> transfer.


status=`PASS_WITH_LIMITATIONS` for the packaged CLI/installer; `NOT_RUN` for a
real installation on a production or staging host.

## 1. Installation paths shipped

WARDEN keeps **one** installation mechanism (no second config engine, no
rewritten installer). Two entry points exist on top of the same binary, sample
config, and systemd units:

| Entry point | Behaviour | Default posture |
|---|---|---|
| `make install` | Installs `target/release/warden` to `/usr/local/sbin/warden`, sample policy to `/etc/warden/warden.toml` (mode `0640`; existing policy preserved as `warden.toml.sample`), two systemd units to `/etc/systemd/system`, and README + the two machine-checked docs to `/usr/local/share/doc/warden`. Does not enable or start the service. | Observe-only sample; no bridge, no denial, no kill |
| `make install-wizard PROFILE=balanced` → `scripts/install_wizard.sh` | Guided, idempotent preview-first installer. Without `--yes`/`--unattended` it writes nothing. Supports `--prefix`, `--config-dir`, `--unit-dir`, `--doc-dir`, `--replace-config`, `--enable-service`, `--self-test`, `--uninstall`, and `--test-mode`. | Preview-first; existing config preserved; no secret printed |
| `scripts/test-privileged.sh` | Explicit 0=PASS / 1=FAIL / 77=SKIP runner for the ignored in-kernel BPF-LSM case. Disposable VMs only. | `SKIP` unless root + `CAP_BPF` + `bpf` LSM + object all present |

`--test-mode` refuses any target outside `/tmp` (`warden-install: ERROR:
--test-mode targets must all be under /tmp: /usr/local` when invoked without
explicit temp targets) — a deliberate guard against accidental writes.

## 2. Operator CLI surface (read-only by default)

| Command | What it actually does | Boundary it states |
|---|---|---|
| `--check [--strict]` | Validates config, prints what policy would cover; writes nothing, loads no BPF, one resolver lookup at most. | Never claims an attach |
| `--doctor` | Adds this host's kernel release, BTF, cgroup v2, perf gate, and per-fexit-hook presence. | Hook *presence* is not attach; three evidence levels are named |
| `--health [--json]` | `/proc`-only view of a running agent; one evidence word per claim; `cannot see/…` lines for kernel state. | No `bpf()` call, no map read, no privilege |
| `--version` | Version + FNV-1a of the object compiled into **this** binary. | Not the object a running agent loaded |
| `--self-test [--json]` | Read-only installation report with `PASS`/`FAIL`/`UNKNOWN`/`NOT_RUN`/`NOT_APPLICABLE`. | Never loads BPF, starts services, or contacts SENTINEL |
| `--profile NAME` / `--profile-list` | Generates or describes one of `essential|balanced|advanced|hardened|custom`. | No kill/denial armed by any profile |
| `--config-validate` / `--config-plan` | Strict field/consequence validator; simulation of sensor/privilege/service actions. | Plan makes no `bpf()` call and claims no attach |
| `--config-baseline` / `--config-drift` / `--config-rollback` | Secret-free state baseline, honest drift comparison, atomic restore of a validated backup. | Rollback refuses backups that arm kill/denial |
| `--explain KIND --event k=v` | Asks what this config *would* say about an event that is not happening. | Names the deciding knob; loads nothing |
| `--socket-snapshot` | One `/proc/net` snapshot attributed per policy. | World-readable file; no privilege; samples, not a stream |
| `--replay-quarantine` | Re-appends SENTINEL-refused findings from the archived dead-letter file. | Refuses to run while the service is active |

## 3. Self-test results on this host

Two runs were captured, both from the current checkout:

| Run | Result |
|---|---|
| `warden --self-test` with no `--config` (uses `/etc/warden/warden.toml`) | **exit 1** — `configuration FAIL`: the operational sample does not validate on this host; every other check passes/skips honestly |
| `warden --self-test --config config/warden.example.toml` | **exit 0** — `configuration PASS_WITH_WARNINGS` (empty app cgroup), `configuration_permissions PASS` (mode `0640`) |

Both runs report `artifact_integrity PASS` for the public Alpha object (1,243,656
bytes, FNV-1a `0xbc288747047b4edb`), `NOT_RUN` for kernel sensor load, runtime
startup, and local event pipeline, and `NOT_APPLICABLE` for SENTINEL
connectivity (no bridge configured). This is a useful honesty property: an
unconfigured host is not reported as a healthy deployment.

Note for operators: the historical in-repository `config/warden.toml` is an
operational sample, not a safe starting policy. Its permissions were corrected
from `0664` to `0640` in PRQ, but its contents are host-specific. The public
example is `config/warden.example.toml`.

## 4. Shipped service units

| Unit | Role | Notable property |
|---|---|---|
| `systemd/warden.service` | Main agent | Drops privileges, seccomp filter, `AmbientCapabilities`, resource limits; `Documentation=` points at shipped docs; `Wants=`/`After=` the tracefs grant unit and a pre-start `check` that fails loudly if the grant was reset |
| `systemd/warden-tracefs.service` | Scoped tracefs read grant | One-shot remount of `/sys/kernel/tracing` with `gid=warden,mode=0750`; runs after `systemd-sysusers.service`, re-applied via `PartOf=sys-kernel-tracing.mount` and `PartOf=warden.service`; `ExecStop` restores the recorded pre-grant owner/mode; no DAC capability is granted |
| `systemd/warden-deadman@.service` | Optional watchdog | Operators must understand its restart contract before use; not enabled by the installer |

`make install` installs all three units with mode `0644` plus the grant helper
at `/usr/local/libexec/warden/warden-tracefs-grant` (`0755`), but does **not**
run `systemctl enable`/`start`. Enabling is an explicit operator action
(`--enable-service` on the wizard, or manual `systemctl`). The grant unit is
static (no `[Install]` section): it is pulled in by `warden.service`, so
enabling the guardian is sufficient and the operator never has to enable the
grant separately.

## 5. Evidence

| Evidence | Result |
|---|---|
| `scripts/tests/test_config_engine_cli.sh` | exit 0 `PASS` (gate evidence `PRQ_03_BUILD_GATES.txt`) |
| `scripts/tests/test_install_wizard.sh` | exit 0 `PASS` (same gate evidence) |
| `warden --config-validate --strict` on both configs | exit 0 `PASS_WITH_WARNINGS` |
| `--self-test` with public example | exit 0, statuses shown above |
| `--self-test` with default operational sample | exit 1, `configuration FAIL` — truthful, not hidden |

## 6. Limitations

| Limitation | Status |
|---|---|
| Installation to a clean/staging system | `PASS` on the rc.6 object for a clean Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257) that had never seen Warden before the shipped wizard ran (§10); earlier clean-VM smoke tests on Debian 12, Ubuntu 22.04 and Rocky Linux 9.9 were package-only (§8) |
| Service enable/start, SIGHUP reload, and deadman restart behaviour were not exercised live | `PASS` on the rc.6 object with the shipped units, including the `warden-tracefs.service` group grant: start, armed denial, `SIGHUP` disarm and re-arm, rejected invalid reload with the old armed policy preserved, invalid restart `exit-code` plus four deadman alerts, recovery, and a real VM reboot (§10). The earlier `FAIL` on the pre-grant unit is preserved in §9 and is not a pass |
| Uninstall was exercised only in the script's own tests, not on a host | `PARTIAL` |
| Privileged runtime qualification via the shipped runner | `SKIP` (exit 77) on this host |
| `--self-test` cannot see attach state, ring counters, or in-memory policy | `PASS` (it says so explicitly) |
| Reading a guarded `0600` application file as `warden` | `NOT_SATISFIED` — the tracefs grant is scoped to tracefs and does not supply the broader DAC read; the claim stays open in `WARDEN_FINAL_KNOWN_LIMITATIONS.md` |

## 7. Decision

The installer and operator CLI are contributor- and operator-ready for a public
Alpha: safe defaults, preview-first writes, no invented success states, and
honest `NOT_RUN`/`SKIP` statuses. Live deployment qualification is a separate,
still-open activity.

## 8. Addendum — 2026-12-12: candidate packages

`packaging/` now wraps the qualified RC.2 portable artifact into a candidate
`.deb`, `.rpm` and portable tarball. The packages install to `/usr/sbin`,
`/etc/warden`, `/usr/lib/systemd/system` and `/usr/share/doc/warden`, create the
`warden` system account, and still do **not** enable or start the service.
Three disposable VMs (Debian 12, Ubuntu 22.04, Rocky Linux 9.9) were used for
install/remove smoke tests, so the §6 "no installation to a clean system" row is
now narrowed to production/staging hosts; enable/start, SIGHUP and deadman
behaviour remain `NOT_RUN`. Package hashes and test details are in
`RC2_CANDIDATE_PACKAGES.md`. The packages are **unsigned** and were published
only as the `v0.1.0-rc.2` GitHub **pre-release** on 2026-12-12; production
qualification is still not achieved.

## 9. Addendum — 2026-12-15: rc.6 clean-host install/service row

A fresh disposable Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257) was
prepared with artifact `80828fb0…` and the shipped `systemd/warden.service`,
`systemd/warden-deadman@.service` and a `root:warden 0640` policy that arms one
guarded inode. The installation itself succeeded (`--check` exit 0,
`systemctl enable` created the `multi-user.target.wants` link), but the service
**failed to start**: every `ExecStart` attempt exited 1 at attach with
`tracefs not found`, and the start limiter tripped after eight attempts. The
`OnFailure=` deadman unit fired an alert on every failed attempt, so the alert
half worked; the agent half did not.

Root cause, reproduced outside systemd: `/sys/kernel/tracing` is mode `0700
root:root` and `/sys/kernel/debug` is `0700 root:root` on a stock Debian 13
kernel. aya 0.13's `find_tracefs_path()` requires `read_dir()` on one of those
paths, and a process running as `warden` is denied by DAC. The shipped unit
deliberately omits `CAP_DAC_READ_SEARCH`, so the daemon cannot attach any
tracepoint before it loads the first sensor.

Diagnostic (not a qualification): a drop-in adding `CAP_DAC_READ_SEARCH` to
`AmbientCapabilities` and `CapabilityBoundingSet` made the same artifact and
unit configuration start, arm (`guarding … arm=true`), deny a root write to the
guarded inode, apply `SIGHUP` disarm and re-arm, reject an invalid reload while
keeping the old armed policy, fail a restart with a deadman alert on the invalid
configuration, and — after a real VM reboot — auto-start enabled and armed with
the guarded write still denied. That isolates the failure to the missing
capability; it does **not** qualify the shipped unit, because the drop-in changes
the documented security posture (the unit comment explicitly rejects
`CAP_DAC_READ_SEARCH` and offers no tracefs alternative).

Evidence: `/tmp/opencode/qual/rc6-evidence/cleanhost-fail/raw.txt` (shipped-unit
failure, full journal, tracefs permissions, `runuser -u warden` denial) and
`/tmp/opencode/qual/rc6-evidence/cleanhost-diagnostic/run.txt` (candidate
drop-in lifecycle, post-reboot `arm=true` and denied write). This is an open
release blocker: either the unit must gain a scoped tracefs/DAC grant and the
row must be rerun, or the attach path must stop requiring tracefs `read_dir()`
(a code change that would produce a new artifact and require requalification).
The clean-host row is **FAIL** for rc.6, and rc.6 remains **NOT QUALIFIED**.

## 10. Addendum — 2026-12-16: rc.6 clean-host row `PASS` via a scoped tracefs group grant

The §9 failure is closed without changing the artifact or the eBPF object.
Artifact `80828fb0…` (8,731,536 B) and object `241dd44b…` (1,744,440 B) are the
same bytes that §9 ran against; only the unit set and the installer changed.

**Mechanism.** A new oneshot unit, `systemd/warden-tracefs.service`, remounts
`/sys/kernel/tracing` with `gid=warden,mode=0750`. The mount option makes the
service group the owner of every tracefs inode — including tracepoints that
appear after boot — so the kernel's existing `0440 root:root` `id` files become
`0440 root:warden` and the existing `0755` subdirectories become group-
traversable without becoming world-readable. `mode=0750` relaxes only the root
directory, which is what `read_dir()` needs. `warden.service` gained
`Wants=`/`After=warden-tracefs.service`, deliberately not `Requires=`: a failed
grant must still let the guardian start and fail loudly so `OnFailure=` reaches
an operator.

Why this is not `CAP_DAC_READ_SEARCH`, and why not a
`sys-kernel-tracing.mount` drop-in, is recorded in the unit's own comments:
`sys-kernel-tracing.mount` runs `Before=sysinit.target` with no ordering against
`systemd-sysusers.service`, and the kernel rejects `gid=<name>` for a group that
does not exist yet (`EINVAL`, reproduced in the lab VM). A mount-unit drop-in
could therefore fail the mount itself and take tracefs down host-wide.

**Portability of the mechanism.** Measured directly against the mounted
filesystem, not inferred: Debian 13.8 (`6.12.121+deb13-amd64`), Debian 12
(`6.1.0-58-amd64`) and Ubuntu 22.04 (`5.15.0-208-generic`) all mount tracefs
`0700 root:root` with `0440 root:root` leaf `id` files, and all three accept
`remount,gid=warden,mode=0750` and then let `warden` read a tracepoint id while
still denying `/etc/shadow`.

**Row result — `PASS`.** Fresh Debian 13.8 VM (`w-clean2`, `6.12.121+deb13-amd64`,
systemd 257, one vCPU), artifact `80828fb0…`, installed by the shipped
`scripts/install_wizard.sh --yes` from a minimal shipped tree, then enabled and
started as the shipped units:

| Check | Observed |
|---|---|
| Installer | exit 0; installed `warden.service` (`149a8048…`), `warden-tracefs.service` (`a13c0e66…`), `warden-deadman@.service` (`54ad8297…`), binary and docs; service **not** enabled by the wizard |
| Unit syntax | `systemd-analyze verify` clean for both `warden.service` and `warden-tracefs.service` |
| `--check` | exit 0 as root **and** as `warden` on the installed `root:warden 0640` policy |
| Start | `ARM_OBSERVED`, `EVENT_LOOP_OBSERVED`, `GUARD_RESOLVED`; `warden.service` and `warden-tracefs.service` both `active`; guardian `enabled`, grant `static` |
| Grant applied | `/sys/kernel/tracing` = `750 root:warden`; `events` = `755 root:warden`; `events/syscalls/sys_enter_execve/id` = `440 root:warden`; mount options include `gid=989,mode=750`; grant unit `Result=success`, `ExecMainStatus=0` |
| Capability boundary | `CapEff/CapBnd/CapAmb = 000000c000281020`; bounding set `cap_kill cap_net_admin cap_sys_ptrace cap_sys_admin cap_perfmon cap_bpf` — **no** `CAP_DAC_READ_SEARCH`, no `CAP_DAC_OVERRIDE` |
| Read boundary as `warden` | tracefs root listing and tracepoint `id` read succeed; `/etc/shadow`, `/proc/1/mem` and `/root` remain `Permission denied` |
| Armed denial | root write to the guarded inode denied (`Operation not permitted`); SHA-256 unchanged before/after |
| `SIGHUP` disarm | applied in 3,061 ms (1-vCPU loop, `POLL_SLICE_MS = 500`); write then **allowed** |
| `SIGHUP` re-arm | applied in 2,070 ms; write then **denied** |
| Invalid reload | rejected (`config reload failed (parse), keeping old`); service stayed `active`; write still **denied** |
| Invalid restart | `Result=exit-code`; four `warden-deadman` alerts this boot (`Triggering OnFailure=` on each attempt) |
| Recovery | valid policy restored, `reset-failed`, start → `REARMED`; write **denied**, SHA unchanged |
| Real reboot | new boot id `6a72ea3f-80c9-4c4a-bb86-cafd05ba4e85`; both units enabled/active, grant re-applied (`750 root:warden`, `440 root:warden`), `arm=true`, guarded write denied with unchanged SHA; zero deadman alerts on that boot |

Evidence: `/tmp/opencode/qual/rc6-evidence/cleanhost-tracefs-grant/run.txt` (row)
and `.../postboot.txt` (post-reboot half), driven by
`/tmp/opencode/qual/cleanhost-grant-run.sh` and
`/tmp/opencode/qual/cleanhost-grant-postboot.sh`. The driver waits on journal
cursors rather than sleeping, because a reload reads the config file when it is
processed and a fixed sleep can attribute the previous reload's log line to the
new one.

**Scope of this PASS.** It is one clean VM, one kernel, one vCPU and one armed
guarded inode. It says the shipped units install, start, arm, deny, reload,
disarm, re-arm, fail loudly, recover and auto-start after reboot on a stock
Debian 13 kernel with the shipped capability set. It does not say the default
safety row is complete, that the 24 h soak passed, that SENTINEL is integrated,
or that a real environment has been measured. It also does not satisfy the
separate open claim to read guarded `0600` application files as `warden`; the
grant is scoped to tracefs and intentionally leaves that claim open. rc.6
remains **NOT QUALIFIED** overall.


## 11. Addendum — 2026-12-16: reversible grant lifecycle and clean-host re-run

§10 records the first `PASS` on `warden-tracefs.service` `a13c0e66…`. That unit
made the tracefs read work, but it had no reversal: `ExecStop` was absent, so a
stop left `gid=warden` on the mount until reboot, and uninstall only deleted
files. It also relied on `PartOf=sys-kernel-tracing.mount`, so
`systemctl restart warden` did not re-run it after an unrelated remount; the
first symptom would have been an opaque aya attach error. This addendum records
the fix and a fresh row. §10 is preserved unchanged as the evidence for the
unit it actually ran.

**Changes.**

- `scripts/warden-tracefs-grant.sh` (installed at
  `/usr/local/libexec/warden/warden-tracefs-grant`, mode `0755`) owns the
  lifecycle. `apply` records the pre-grant tracefs root `uid/gid/mode` once in
  `/run/warden-tracefs-grant.state` (mode `0600`) and remounts with
  `gid=warden,mode=0750`; it verifies the resulting gid and mode and is
  idempotent. `restore` remounts the recorded owner/mode, verifies it, and
  removes the state file. `check` runs as the service account, verifies the
  gid/mode and that tracefs and its `events` directory are readable, and exits
  non-zero with an actionable message if a remount reset the grant.
- `systemd/warden-tracefs.service` now runs `apply` / `restore` and carries
  `PartOf=warden.service` in addition to `PartOf=sys-kernel-tracing.mount`.
  A `systemctl restart warden` therefore stops the grant (restoring the
  original owner/mode) and starts it again (re-applying the grant) before the
  guardian starts.
- `systemd/warden.service` runs
  `ExecStartPre=/usr/local/libexec/warden/warden-tracefs-grant check` before
  its config pre-check. It runs as `warden`, so it tests exactly the DAC access
  the loader will use; a missing/reset grant fails loudly and reaches
  `OnFailure=` instead of surfacing as an attach failure.
- `make uninstall` and `scripts/install_wizard.sh --uninstall` stop the units
  (which triggers `ExecStop`), then call `restore` directly as a fallback
  before removing the helper and unit files. This matters when the unit was
  already unloaded, or the `warden` user/group is being removed: a deleted and
  recycled gid must not inherit tracefs read access.
- `scripts/generate_evidence_manifest.py` includes the helper; the manifest
  hashes below are the new values. Artifact `80828fb0…` and object
  `241dd44b…` are unchanged.

**New unit and helper hashes.** `systemd/warden.service` `53a33484…`
(13,115 B), `systemd/warden-tracefs.service` `1a082a02…` (3,573 B),
`scripts/warden-tracefs-grant.sh` `a98ffdad…` (6,829 B).

**Row result — `PASS` on grant lifecycle.** Fresh Debian 13.8 VM (`w-clean3`,
`6.12.121+deb13-amd64`, systemd 257, one vCPU), artifact `80828fb0…`, installed
from the shipped tree with the shipped wizard (`--profile custom`, an enforcing
policy with one guarded file, `arm=true`) and the shipped units:

| Check | Observed |
|---|---|
| Install | wizard exit 0; `warden.service` `53a33484…`, `warden-tracefs.service` `1a082a02…`, helper `a98ffdad…` installed; service not enabled by the wizard |
| Unit syntax | `systemd-analyze verify warden.service warden-tracefs.service` exit 0 |
| `--check` | exit 0 as root **and** as `warden` on the installed `root:warden 0640` policy |
| Start | both units `active`; tracefs `750 root:warden`; grant state present; `warden` can list tracefs and read `events/syscalls/sys_enter_execve/id` |
| Capability boundary | `CapEff/CapBnd/CapAmb = 000000c000281020`; no DAC capability |
| Armed denial | after `arm=true (ARMED)`, a root append to the guarded inode failed `EPERM`; SHA-256 unchanged (`f0b245…`) |
| Stop restores | `systemctl stop warden.service` → grant inactive, tracefs `700 root:root`, state absent |
| Restart re-applies | `systemctl start warden.service` → `750`; an external `mount -o remount,mode=0700,gid=0` reset it to `700`; `systemctl restart warden.service` re-applied `750` with both units `active` |
| Direct grant stop | `systemctl stop warden-tracefs.service` → `700`, state absent; restarting it re-applied `750` and a subsequent warden restart passed the pre-start check |
| Reboot | new boot id `c8c41081-84f5-48e1-8357-5c8a2c0a3423`; both units up, tracefs `750 root:warden`, state present; after `ARMED`, a root append was denied and the SHA-256 stayed unchanged. At five seconds the unit was still `activating`; a write in that pre-`ARMED` window was allowed, which is the documented shadow-to-arm startup window, not a denial result. The row waits for `ARMED` before asserting the denial |
| Uninstall | from an active grant, `install_wizard.sh --unattended --uninstall` stopped both units, restored `700 root:root`, removed the state file, binary, units and helper, and kept `/etc/warden/warden.toml` |
| Reset diagnostic | on a Debian 13 guest, after `mount -o remount,mode=0700,gid=0`, `check` exited 1 with `tracefs grant is not active: root gid is 0, expected 989 …`; a subsequent `apply` restored `750` and `check` passed |

Evidence: `/tmp/opencode/qual/rc6-evidence/cleanhost-grant-lifecycle/run.txt`,
`postboot.txt`, `uninstall.txt` and `verify.txt`, driven by
`/tmp/opencode/qual/cleanhost-lifecycle.sh`,
`/tmp/opencode/qual/cleanhost-postboot-check.sh` and
`/tmp/opencode/qual/cleanhost-uninstall.sh`.

**Residual risk.** While the grant is active, `warden` and every other member
of the `warden` group can read kernel trace data. That data can expose kernel
internals useful for a KASLR bypass. The grant is removed on stop/uninstall and
resets at reboot, and the unit now restores it, but it is deliberately soft:
an unrelated remount can reset it while the daemon is running, and the next
start detects that with `check` rather than silently attaching without tracefs.
Keep group membership limited to the service account. This is recorded in
`WARDEN_FINAL_KNOWN_LIMITATIONS.md` row 50.

**Scope.** One clean VM, one kernel, one vCPU, one armed guarded inode. It does
not close the 24 h soak, SENTINEL, E-09, real-environment false-positive
measurement, Rocky 10.3, or the bare-host rows. rc.6 remains **NOT QUALIFIED**.

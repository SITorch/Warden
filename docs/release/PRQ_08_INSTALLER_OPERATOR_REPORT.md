# WARDEN-PRQ-01 — Phase 8 Installer & Operator Experience Report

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
| `systemd/warden.service` | Main agent | Drops privileges, seccomp filter, `AmbientCapabilities`, resource limits; `Documentation=` points at shipped docs |
| `systemd/warden-deadman@.service` | Optional watchdog | Operators must understand its restart contract before use; not enabled by the installer |

`make install` installs both units with mode `0644` but does **not** run
`systemctl enable`/`start`. Enabling is an explicit operator action
(`--enable-service` on the wizard, or manual `systemctl`).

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
| No installation to a clean/staging system was performed | `PARTIAL` on the rc.6 object: a clean Debian 13.8 VM was installed, but the shipped `warden.service` failed to start (see §9) |
| Service enable/start, SIGHUP reload, and deadman restart behaviour were not exercised live | `FAIL` on the rc.6 object for the shipped unit: `tracefs not found` under `User=warden`; a diagnostic drop-in adding `CAP_DAC_READ_SEARCH` makes the same lifecycle pass, which isolates the blocker to the unit's capability set (see §9) |
| Uninstall was exercised only in the script's own tests, not on a host | `PARTIAL` |
| Privileged runtime qualification via the shipped runner | `SKIP` (exit 77) on this host |
| `--self-test` cannot see attach state, ring counters, or in-memory policy | `PASS` (it says so explicitly) |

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

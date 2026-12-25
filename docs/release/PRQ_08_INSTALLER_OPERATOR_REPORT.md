# WARDEN-PRQ-01 — Phase 8 Installer & Operator Experience Report

> **Release Candidate 10 current addendum (2026-12-23):** the current
> unpublished, untagged, unqualified candidate is `0.1.0-rc.10`; its embedded
> object is unchanged at 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d`, source digest
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`. An
> unpublished, unqualified portable candidate binary was built once from the
> tree at `9068737` plus harness-only changes with Zig targeting glibc 2.34
> (`target/release/warden`, 11,155,672 bytes, SHA-256
> `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, reporting
> `warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)`);
> it is not a qualification artifact. **The current rc.10 object has not been
> requalified as a whole**, and production remains `NOT QUALIFIED`. Executed
> on this exact rc.10 artifact/object, the clean-host installer/operator row
> `PASS`ed **84 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED** (preboot 61 + postboot
> 23 across reboot boot IDs `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` →
> `2f773b37-1ff8-435b-b74f-51d449238642`) on a fresh disposable Debian 13 VM
> (`6.12.122+deb13-amd64`, systemd 257); see §13 below and `PRQ_05` §0.4. The
> five guest-kernel rows also `PASS`ed 253/0/0 each (1,265 PASS total), as did
> the standalone egress (96/96) and kill-responder (49/49) matrices on one
> Debian 13 guest, and the bare-host row (57/0/0/0, host config unchanged);
> `evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0 blocked=0`
> (1,265 + 96 + 49 + 57 + 84). Preserved raw failed
> intermediate attempts are excluded from PASS totals and documented in
> `evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md` with harness-only
> `AMENDMENT-001`/`AMENDMENT-002`. The rc.10 qualification campaign closed out
> on this exact artifact/object with harness-only amendments 4–7 and no byte
> change: Phase 1 live WardenCloud E2E 3/3 rc=0; Phase 2 containment original
> `PARTIAL` (156 PASS / 0 FAIL / 4 BLOCKED, retained) and final closeout
> `PASS` 163 PASS / 0 FAIL / 0 BLOCKED, cleanup PASS, 1 retained note; Phase 3
> remote actions original `PARTIAL` (50 PASS / 0 FAIL / 1 BLOCKED, retained)
> and final closeout `PASS` 51/0, cleanup PASS; focused posture/CIS attempt 1
> preserved and final `PASS` 5/5 cleanup PASS; Wave-5 OS hardening and tracefs
> `PASS` 27/27 cleanup PASS on one disposable UEFI Debian 13 VM; Phase 4 FPFN
> 141/141 units, 0 blocked, 0 mismatch (bounded harness execution evidence
> only, not official Phase 4 TP/FN/TN/FP evidence). The 24 h soak completed
> **`FAIL`** on this exact rc.10 artifact/object, solely on `soak.memory`
> (**+27.4%** against the unchanged ≤25% bound: baseline 56,484 KB → final
> 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; other 14 criteria `PASS`,
> 1,441 samples, actual 86,499 s; raw evidence under
> `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; raw `RESULT.txt`
> retains the shared analyzer's stale legacy `=== RC.2 SOAK RESULT ===` header;
> no threshold changed; rc.10 frozen/unqualified).
> Live production WardenCloud/SENTINEL delivery, E-09 forced insert refusal,
> official Phase 4 TP/FN/TN/FP adjudication and 24 h real-environment
> false-positive/availability measurement remain `NOT_RUN` on current Release
> Candidate 10 object. The closeout `PASS` rows are bounded to their recorded
> disposable Debian 13 VM(s), local loopback fixture and one-kernel
> conditions; they are not production qualification. Frozen rc.9 clean-host
> `FAIL` evidence and all dated blocks below are historical for their own
> artifacts/objects and do not transfer to rc.10.

> **Release Candidate 8 boundary (2026-12-20):** the current candidate is
> `0.1.0-rc.8` (unpublished, unqualified portable candidate binary built from
> `main` at `bb90fb6` inside an Ubuntu 22.04.5 container (highest required
> symbol `GLIBC_2.34`): `target/release/warden`, 9,897,368 bytes, SHA-256
> `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a`, reporting
> `warden 0.1.0-rc.8 — eBPF object 2321824 bytes (fnv-1a a0bc87a7299d31ab)`;
> final object `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`,
> 2,321,824 bytes, FNV-1a `a0bc87a7299d31ab`, `bpf/.built-from` source digest
> `709f8c8cf2067a60682a97e6017a26da33f20282bdd606b7316c44edcdbeb449`, 82
> sections / 88 symbols / 73 logical programs / 28 BPF-LSM hooks, carrying Wave
> 1 through Wave 8 source fixes). Five guest-kernel rows were executed on this
> exact final artifact/object and passed 253 PASS / 0 FAIL / 0 BLOCKED each
> (1,265 PASS total), but the clean-host
> install/service/reload/deadman row, bare-host row and all other
> qualification rows beyond those five guest rows are `NOT_RUN` on this final
> object. All earlier rc.8 builds and objects — including the Wave-4 local
> binary `99fcaf4e…` / object `9dab3b20…`, the host-built candidate `a66ac5a5…`
> (10,050,080 bytes, `GLIBC_2.39`, never qualified), loader-rejected `86608833…`,
> verifier-rejected `dcf413fb…` / object `1885a842…` and the other intermediates
> in `PRQ_05` §1.2.1 — are superseded and must not be paired with the final
> object. The rc.6 installer evidence and the dated rc.7 boundary below apply
> only to their own historical artifacts and do not transfer to Release
> Candidate 8. Production remains `NOT QUALIFIED`.

> **Release Candidate 9 rebuilt-object addendum (2026-12-22):** the `v0.1.0-rc.9`
> working tree carries the final rebuilt, unqualified embedded eBPF object:
> 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d`, `bpf/.built-from` source digest
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84 program
> sections / 90 program symbols / 75 logical programs (32 observational sensors,
> 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates, 2
> `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
> variants and 9 `fentry` trampolines). The tree also includes the P0/P1/P2
> master-audit fixes, pinned `rustls`/`ring` TLS replacing OpenSSL linkage, the
> Phase 1c fixed-verb broker boundary, and the phase-decomposed
> `warden_egress_pkt` implementation that fixes the kernel-7.0 verifier failure.
> **This rebuilt object has not been requalified** as a whole, and production
> remains `NOT QUALIFIED`. The five rc.9 guest-kernel rows were separately
> executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265
> PASS total) with all 30 BPF-LSM hooks attached on every kernel; the standalone
> egress matrix `PASS` (96/96) and the standalone kill-responder edge matrix
> `PASS` (49/49) ran on one Debian 12 guest; the bare-host row `PASS`ed
> 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED with host config unchanged on host
> kernel `7.0.0-15-generic`; and the clean-host installer/operator row
> `FAIL`ed its pre-reboot phase on a fresh disposable Debian 13 VM
> (`6.12.122+deb13-amd64`, systemd `257 (257.13-1~deb13u1)`) with
> 57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED (`verdict=FAIL`, post-reboot
> `NOT_RUN`). `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records
> `pass=1524 fail=4 blocked=0` across the v3 rows. The rebuilt object's
> `warden_egress_pkt` program passed a kernel-7.0 verifier-load diagnostic
> (`LOAD OK: warden_egress_pkt`, `processed 42774 insns`; not a qualification
> row). The remaining unexecuted privileged qualification rows are `NOT_RUN` on
> the current Release Candidate 9 object. The five guest-kernel rows described
> in the 2026-12-20 block above are frozen runtime evidence for artifact
> `034c7517…` / historical object `de280808…` only and must not be carried
> forward as qualification of the rebuilt object. An unpublished, unqualified
> portable candidate binary was built from this tree with Zig targeting glibc
> 2.34 (`target/release/warden`, 11,158,400 bytes, SHA-256
> `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, highest
> required symbol `GLIBC_2.34`, no `libssl`/`libcrypto` linkage); it embeds the
> rebuilt object and is not a qualification artifact. The qualification
> harnesses and 24 h soak plan were repinned to this final rc.9 artifact/object
> (`PRQ_05` §0.3, `docs/release/RC9_SOAK_PLAN.md`); repinning is preparation
> only. The rc.9 clean-host row failed on all four `systemctl reload` checks
> because the armed self-cgroup guard blocks systemd's reload helper cgroup
> attach (`status=219/CGROUP`); see §12 and `PRQ_05` §0.4.2. No rc.9 tag,
> package, published artifact or qualification record is claimed. Evidence for
> the executed rc.9 rows is under `evidence/rc9-kernel-matrix-v3/` and
> summarized in `PRQ_05` §0.4.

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
| Installation to a clean/staging system | `PASS` on the rc.6 object for a clean Debian 13.8 VM (`6.12.121+deb13-amd64`, systemd 257) that had never seen Warden before the shipped wizard ran (§10); earlier clean-VM smoke tests on Debian 12, Ubuntu 22.04 and Rocky Linux 9.9 were package-only (§8). On the current rc.9 artifact/object the clean-host pre-reboot row reached install/service/armed-denial/restart recovery PASS (57 checks) but **`FAIL`ed** on four `systemctl reload` checks (`verdict=FAIL`, §12) |
| Service enable/start, SIGHUP reload, and deadman restart behaviour were not exercised live | `PASS` on the rc.6 object with the shipped units, including the `warden-tracefs.service` group grant: start, armed denial, `SIGHUP` disarm and re-arm, rejected invalid reload with the old armed policy preserved, invalid restart `exit-code` plus four deadman alerts, recovery, and a real VM reboot (§10). The earlier `FAIL` on the pre-grant unit is preserved in §9 and is not a pass. On the current rc.9 artifact/object, start, armed denial, invalid-restart `Result=exit-code` with 8 deadman alerts, and valid restart recovery `PASS`ed, but `systemctl reload` **`FAIL`ed** with `status=219/CGROUP` because the armed self-cgroup guard denies the reload helper's `cgroup.procs` attach (§12); post-reboot is `NOT_RUN` |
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

## 12. Addendum — 2026-12-22: rc.9 clean-host installer/operator row `FAIL`

A fresh disposable Debian 13 VM (`w-clean-rc9`, `6.12.122+deb13-amd64`,
systemd `257 (257.13-1~deb13u1)`, glibc 2.41,
`lsm=lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm`) was
used to run the rc.9 clean-host installer/operator row against the final
artifact/object `93456cbe…` / `c050b2e6…` and the shipped tree. The artifact
SHA-256/version/no-libssl checks, policy generation/check, installer preview
and `--test-mode` guards, unattended install exit 0, all five installed units
byte-identical to the shipped units, helper/config `0640 root:warden`,
`broker-ids.env` `0640 root:warden` matching account ids, broker units
installed-but-not-enabled, default `warden.service` local attach,
`systemd-analyze verify`, service active/enabled/ARMED, tracefs grant
`0 989 750`, grant state `0600`, warden tracefs read and `/etc/shadow` denial,
`CapEff=0000008000080020`/`CapBnd=000000c000281020`/`CapAmb=0`, `--check` as
root and `warden`, `--self-test`, armed root read/write/unlink `EPERM`,
authorized uid 65534 read, unchanged guarded-file SHA-256
`fae5f000ac7b66c76de192e4a2a5b76e3ae144fe4e30af9278dea43ce56c41ea`, HIGH
denial record, invalid restart `Result=exit-code` with 8 deadman alerts, and
valid restart recovery ARMED/denies all passed.

**Row result — `FAIL`.** Pre-reboot classification was
`57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED` (`verdict=FAIL`); post-reboot is
`NOT_RUN` because the pre-reboot row failed. The failing checks were
`cleanhost.reload.disarm_applied`,
`cleanhost.reload.disarm_restores_access`,
`cleanhost.reload.rearm_applied` and `cleanhost.reload.valid_restored`. Every
`systemctl reload warden.service` failed in systemd before `/bin/kill` ran:

```
warden.service: Failed to attach to cgroup /system.slice/warden.service: Operation not permitted
warden.service: Failed at step CGROUP spawning /bin/kill: Operation not permitted
warden.service: Control process exited, code=exited, status=219/CGROUP
warden.service: Reload failed for warden.service
```

Root cause is an rc.9 regression in the armed self-cgroup guard:
`src/guard.rs enroll_self_cgroup_control_guards()` pins Warden's own
`cgroup.kill`, `cgroup.freeze` and `cgroup.procs` with `deny_intents=WRITE` and
`WARDEN_GUARD_ALLOW_INIT`; `bpf/warden.bpf.c guard_inode_decide()` honours
`ALLOW_INIT` only when the writing task's tgid is host PID 1 or matches
Warden's own tgid. `systemd/warden.service` uses
`ExecReload=/bin/kill -HUP $MAINPID`, and systemd first attaches its reload
helper child to `/system.slice/warden.service/cgroup.procs`; the helper's tgid
is neither 1 nor Warden's, so the guard returns `-EPERM`. A direct root write
of its own pid to that `cgroup.procs` while armed returned `EPERM` (`rc=2`),
and the journal recorded `high endpoint:access_denied action=observed
pid=1135`. SIGHUP was never delivered, so the adjacent nominal PASS checks
(`rearm_denies`, `invalid_rejected`, `invalid_stays_active`,
`invalid_keeps_guard`) do not prove reload handling.

Evidence is under `evidence/rc9-kernel-matrix-v3/clean-host-rc9/`:
`cleanhost.log`, `RESULT.txt`, `HOST.txt`, `ARTIFACT.txt`, `FAILURE.txt`,
`raw/reload-*.out`, `raw/preboot-journal.txt`, `raw/preboot-systemctl.txt`,
`raw/reload-rootcause.txt`, `raw/capabilities.txt`, and the driver scripts
under `drivers/`. The VM was deleted after evidence capture. Fixing the
regression requires a new object/artifact and full requalification. rc.9
remains **NOT QUALIFIED**.


## 13. Addendum — 2026-12-23: rc.10 clean-host installer/operator row `PASS`

The rc.10 clean-host installer/operator row was executed from scratch on a
fresh disposable Debian 13 VM (`w-rc10v1-clean`, kernel
`6.12.122+deb13-amd64`, systemd 257) using the exact rc.10 artifact/object
(`9a08ad49…` / `c050b2e6…`). Result: **84 PASS / 0 FAIL / 0 BLOCKED /
0 SKIPPED**, `verdict=PASS`; preboot 61 PASS / 0 FAIL / 0 BLOCKED and postboot
23 PASS / 0 FAIL / 0 BLOCKED. Reboot changed boot ID
`0dc68e70-7e1f-416e-9c09-45f1a9ece01a` → `2f773b37-1ff8-435b-b74f-51d449238642`.
The shipped wizard installed the exact artifact and all shipped units; the
service was enabled/active, tracefs grant re-applied `0 989 750`, current-boot
journal reported `ARMED`, root read denied, authorized uid 65534 allowed,
guarded file SHA-256 unchanged, no deadman alert, `Result=success`, and
uninstall restored tracefs `700 root:root`, removed units/binary/helper and
kept policy and accounts. Evidence: `evidence/rc10-kernel-matrix/clean-host-rc10/`
(drivers, hashes, `cleanhost.log`, `postboot.log`, `RESULT.txt`, `HOST.txt`,
`ARTIFACT.txt`, `raw/`). The historical rc.9 pre-reboot `FAIL` in §12 remains
preserved for rc.9 only and does not transfer. Preserved raw rc.10 failed
attempts (attempt 1 BLOCKED pre-install on staging path; attempt 2 postboot
22 PASS / 1 FAIL on a `journalctl | grep -q` `pipefail` false failure, fixed by
harness-only `AMENDMENT-002`; attempt 3 preboot 59 PASS / 2 FAIL from staging
directory mode `0775`, fixed by harness-only staging metadata correction) are
excluded from PASS totals and documented in
`evidence/rc10-kernel-matrix/EXCLUDED-ATTEMPTS.md`; no artifact/object byte
changed. Boundary: one fresh VM, one kernel and the rc.10 manifest; this is
not production qualification, and production remains `NOT QUALIFIED`.
